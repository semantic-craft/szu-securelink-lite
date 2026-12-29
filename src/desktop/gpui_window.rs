//! Main-thread AppKit lifecycle and native callback registration.

pub use super::window::{GUIDE_URL, WorkbenchWindow};
use super::gpui_workbench::WorkbenchViewModel;
use super::host_api::{build_native_snapshot, dispatch_window_request, ok_envelope};
use super::tray_bridge::{MenuBarBridge, TrayAction};
use crate::async_util::{self, Receiver};
use crate::tunnel_actor::{SessionCommand, SessionEvent, TunnelHandle};
use serde_json::json;
use std::cell::RefCell;
use std::rc::Rc;
use szu_host_macos::{NativeHostCallbacks, run_native_macos_app};

/// Launches the native macOS AppKit desktop application (`NSApplication` + `NSWindow` + `NSStatusItem`)
/// driven by [`WorkbenchWindow`] and the versioned JSON host contract in [`crate::host_api`].
pub fn run_desktop_app(actor: TunnelHandle, events: Receiver<SessionEvent>) {
    let (ui_tx, ui_rx) = async_util::unbounded::<SessionEvent>();
    let fwd_tx = ui_tx.clone();
    std::thread::spawn(move || {
        while let Ok(evt) = events.recv_blocking() {
            let _ = fwd_tx.try_send(evt);
        }
    });

    let win_cell: Rc<RefCell<Option<WorkbenchWindow>>> = Rc::new(RefCell::new(None));
    let init_cell = Rc::clone(&win_cell);
    let init_actor = actor.clone();
    let init_tx = ui_tx;

    let dispatch_cell = Rc::clone(&win_cell);
    let poll_cell = Rc::clone(&win_cell);
    let shutdown_cell = Rc::clone(&win_cell);

    let callbacks = NativeHostCallbacks {
        init_on_main_thread: Box::new(move || {
            let vm = WorkbenchViewModel::new();
            let bridge = MenuBarBridge::spawn(init_tx.clone(), &vm);
            let mut win = WorkbenchWindow::with_bridge(init_actor.clone(), bridge);
            win.vm = vm;
            let auto_check = win.vm.sparkle_config.automatic_checks
                && std::env::var_os("SZU_SECURELINK_DISABLE_AUTO_UPDATE_CHECK").is_none();
            if auto_check {
                let auto_actor = init_actor.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_secs(3));
                    auto_actor.send(SessionCommand::CheckForUpdates);
                });
            }
            let snap = build_native_snapshot(&win);
            *init_cell.borrow_mut() = Some(win);
            ok_envelope(snap)
        }),
        dispatch: Box::new(move |request_bytes| {
            let mut borrow = dispatch_cell.borrow_mut();
            let Some(win) = borrow.as_mut() else {
                return "{\"ok\":false,\"error\":\"WindowNotInitialized\"}".to_string();
            };
            dispatch_window_request(win, request_bytes)
        }),
        poll_events: Box::new(move || {
            let mut borrow = poll_cell.borrow_mut();
            let win = borrow.as_mut()?;
            let mut changed = false;
            let mut show_window = false;
            let mut quit = false;
            while let Ok(evt) = ui_rx.try_recv() {
                changed = true;
                match &evt {
                    SessionEvent::TrayAction(TrayAction::Quit) => {
                        quit = true;
                        break;
                    }
                    SessionEvent::TrayAction(
                        TrayAction::ShowWindow | TrayAction::OpenSettings | TrayAction::CheckUpdates,
                    ) => {
                        show_window = true;
                    }
                    _ => {}
                }
                win.apply_session_event(evt);
            }
            if !changed {
                return None;
            }
            Some(
                json!({
                    "ok": true,
                    "quit": quit,
                    "show_window": show_window,
                    "value": build_native_snapshot(win),
                })
                .to_string(),
            )
        }),
        shutdown: Box::new(move || {
            if let Some(win) = shutdown_cell.borrow_mut().take() {
                win.tray_bridge.shutdown();
                win.actor.send(SessionCommand::Shutdown);
            }
        }),
    };

    run_native_macos_app(callbacks);
}
