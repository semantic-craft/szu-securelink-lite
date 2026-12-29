//! Safe bounded/unbounded MPSC/MPMC channel primitives (`#![forbid(unsafe_code)]`).
//!
//! Replaces `gpui_kit::base::async_util` so the pure-Rust core library and tunnel actor
//! have zero dependency on custom GPU canvas frameworks.

#![forbid(unsafe_code)]

use std::collections::VecDeque;
pub use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug)]
struct ChannelInner<T> {
    queue: VecDeque<T>,
    senders: usize,
}

/// Cloneable multi-producer channel sender.
#[derive(Debug)]
pub struct Sender<T> {
    inner: Arc<(Mutex<ChannelInner<T>>, Condvar)>,
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        let (lock, _) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.senders += 1;
        drop(guard);
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<T> Drop for Sender<T> {
    fn drop(&mut self) {
        let (lock, cv) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.senders = guard.senders.saturating_sub(1);
        if guard.senders == 0 {
            cv.notify_all();
        }
    }
}

impl<T> Sender<T> {
    /// Appends `item` to the channel queue and wakes one waiting receiver.
    pub fn try_send(&self, item: T) -> Result<(), T> {
        let (lock, cv) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.queue.push_back(item);
        cv.notify_one();
        Ok(())
    }
}

/// Error returned when a channel receive operation cannot produce an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecvError;

/// Cloneable multi-consumer channel receiver.
#[derive(Clone, Debug)]
pub struct Receiver<T> {
    inner: Arc<(Mutex<ChannelInner<T>>, Condvar)>,
}

impl<T> Receiver<T> {
    /// Pops the next queued item immediately if available.
    pub fn try_recv(&self) -> Result<T, RecvError> {
        let (lock, _) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.queue.pop_front().ok_or(RecvError)
    }

    /// Waits up to `timeout` for an item, draining queued items even after disconnect.
    pub fn recv_timeout(&self, timeout: Duration) -> Result<T, RecvTimeoutError> {
        let start = Instant::now();
        let (lock, cv) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(item) = guard.queue.pop_front() {
                return Ok(item);
            }
            if guard.senders == 0 {
                return Err(RecvTimeoutError::Disconnected);
            }
            // Spurious wakeups and competing receivers share the original budget.
            let remaining = timeout.saturating_sub(start.elapsed());
            if remaining.is_zero() {
                return Err(RecvTimeoutError::Timeout);
            }
            (guard, _) = cv
                .wait_timeout(guard, remaining)
                .unwrap_or_else(|e| e.into_inner());
        }
    }

    /// Blocks the current thread until an item arrives or all [`Sender`]s are dropped.
    pub fn recv_blocking(&self) -> Result<T, RecvError> {
        let (lock, cv) = &*self.inner;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(item) = guard.queue.pop_front() {
                return Ok(item);
            }
            if guard.senders == 0 {
                return Err(RecvError);
            }
            guard = cv.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }
}

/// Creates an unbounded multi-producer, multi-consumer channel pair.
#[must_use]
pub fn unbounded<T>() -> (Sender<T>, Receiver<T>) {
    let inner = Arc::new((
        Mutex::new(ChannelInner {
            queue: VecDeque::new(),
            senders: 1,
        }),
        Condvar::new(),
    ));
    (
        Sender {
            inner: Arc::clone(&inner),
        },
        Receiver { inner },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recv_timeout_expires_with_live_sender_and_allows_retry() {
        let (tx, rx) = unbounded();
        assert_eq!(
            rx.recv_timeout(Duration::from_millis(1)),
            Err(RecvTimeoutError::Timeout)
        );
        tx.try_send(42).unwrap();
        assert_eq!(rx.recv_timeout(Duration::ZERO), Ok(42));
    }

    #[test]
    fn recv_timeout_drains_queue_before_reporting_disconnect() {
        let (tx, rx) = unbounded();
        tx.try_send(1).unwrap();
        tx.try_send(2).unwrap();
        drop(tx);
        assert_eq!(rx.recv_timeout(Duration::ZERO), Ok(1));
        assert_eq!(rx.recv_timeout(Duration::ZERO), Ok(2));
        assert_eq!(
            rx.recv_timeout(Duration::ZERO),
            Err(RecvTimeoutError::Disconnected)
        );
    }

    #[test]
    fn recv_timeout_receives_from_another_thread() {
        let (tx, rx) = unbounded();
        let sender = std::thread::spawn(move || tx.try_send(7).unwrap());
        let received = rx.recv_timeout(Duration::from_secs(5));
        sender.join().unwrap();
        assert_eq!(received, Ok(7));
    }
}
