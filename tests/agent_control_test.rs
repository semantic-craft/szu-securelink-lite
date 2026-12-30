#![forbid(unsafe_code)]

mod common;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;
use szu_securelink_rs::async_util;
use szu_securelink_rs::agent_control::{
    CliInvocation, ControlBroker, ControlCommand, ControlResponse, TunnelPhase, TunnelSnapshot,
    apply_event_to_snapshot, parse_cli_args, reconcile_utun_probe, send_socket_request,
    spawn_control_daemon_at, try_acquire_gui_instance_lock_at,
};
use szu_securelink_rs::tunnel_actor::{
    EngineActiveNotice, GenerationId, SessionCommand, SessionEvent, TunnelHandle,
};
use wait_timeout::ChildExt;

fn vec_args(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_string()).collect()
}

#[test]
fn cli_argument_parsing_covers_subcommands_and_flags() {
    assert_eq!(parse_cli_args(&vec_args(&[])), Ok(CliInvocation::Gui));
    assert_eq!(parse_cli_args(&vec_args(&["-psn_0_12345"])), Ok(CliInvocation::Gui));
    assert_eq!(
        parse_cli_args(&vec_args(&["status", "--json"])),
        Ok(CliInvocation::Cli {
            command: ControlCommand::Status,
            json: true,
        })
    );
    assert_eq!(
        parse_cli_args(&vec_args(&["ensure", "--timeout", "15", "--json"])),
        Ok(CliInvocation::Cli {
            command: ControlCommand::Ensure { timeout_secs: 15 },
            json: true,
        })
    );
    assert_eq!(
        parse_cli_args(&vec_args(&["open-sso", "library", "--json"])),
        Ok(CliInvocation::Cli {
            command: ControlCommand::OpenSso {
                shortcut_id: "library".to_string(),
                timeout_secs: 20,
                open_browser: true,
            },
            json: true,
        })
    );
    assert_eq!(
        parse_cli_args(&vec_args(&["shortcuts", "--json"])),
        Ok(CliInvocation::Cli {
            command: ControlCommand::Shortcuts,
            json: true,
        })
    );
    assert_eq!(
        parse_cli_args(&vec_args(&["callback", "securelink://callback?ticket=ST-1"])),
        Ok(CliInvocation::Callback {
            raw_url: "securelink://callback?ticket=ST-1".to_string(),
        })
    );
    assert!(parse_cli_args(&vec_args(&["status", "--unknown-flag"])).is_err());
}

#[test]
fn snapshot_reducer_and_reconcile_preserve_connected_state() {
    let mut snap = TunnelSnapshot::default();
    apply_event_to_snapshot(
        &mut snap,
        &SessionEvent::ConnectingPhase {
            generation: GenerationId(1),
            phase: "negotiating".to_string(),
        },
        100,
    );
    assert_eq!(snap.phase, TunnelPhase::Connecting);
    assert!(!snap.connected);

    let notice = EngineActiveNotice {
        interface: "utun4".to_string(),
        virtual_ipv4: "1.1.96.100".to_string(),
        dns_server: "192.168.247.6".to_string(),
    };
    apply_event_to_snapshot(
        &mut snap,
        &SessionEvent::TunnelActive {
            generation: GenerationId(1),
            notice,
        },
        105,
    );
    assert_eq!(snap.phase, TunnelPhase::Connected);
    assert!(snap.connected);
    assert!(snap.route_ready);
    assert_eq!(snap.active_since_epoch_secs, Some(105));

    apply_event_to_snapshot(
        &mut snap,
        &SessionEvent::ConnectingPhase {
            generation: GenerationId(1),
            phase: "late connecting line".to_string(),
        },
        106,
    );
    assert_eq!(snap.phase, TunnelPhase::Connected);
    assert!(snap.connected);

    reconcile_utun_probe(&mut snap, None, 110);
    assert_eq!(snap.phase, TunnelPhase::Disconnected);
    assert!(!snap.connected);
    assert!(!snap.route_ready);

    reconcile_utun_probe(&mut snap, Some(("utun6".to_string(), "1.1.105.99".to_string())), 120);
    assert_eq!(snap.phase, TunnelPhase::Connected);
    assert!(snap.connected);
    assert_eq!(snap.interface.as_deref(), Some("utun6"));
}

#[test]
fn concurrent_ensure_coalesces_into_single_actor_connect() {
    let (handle, rx) = TunnelHandle::channel();
    let broker = ControlBroker::with_opener(handle, Arc::new(|_| Ok(())));

    let start = Arc::new(Barrier::new(2));
    let ensure = || {
        let broker = broker.clone();
        let start = start.clone();
        thread::spawn(move || {
            start.wait();
            broker.handle_command(ControlCommand::Ensure { timeout_secs: 5 })
        })
    };
    let t1 = ensure();
    let t2 = ensure();

    let first = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("concurrent ensure did not issue Connect within 5s");
    assert!(matches!(first, SessionCommand::Connect { .. }));
    broker.ingest_event(&SessionEvent::ConnectingPhase {
        generation: GenerationId(1),
        phase: "connecting".to_string(),
    });
    broker.ingest_event(&SessionEvent::TunnelActive {
        generation: GenerationId(1),
        notice: EngineActiveNotice {
            interface: "utun4".to_string(),
            virtual_ipv4: "1.1.96.100".to_string(),
            dns_server: "192.168.247.6".to_string(),
        },
    });

    let r1 = t1.join().unwrap();
    let r2 = t2.join().unwrap();
    assert!(r1.ok && r1.snapshot.connected);
    assert!(r2.ok && r2.snapshot.connected);

    let mut connect_count = 1; // Already received and checked the first Connect.
    while let Ok(cmd) = rx.try_recv() {
        if matches!(cmd, SessionCommand::Connect { .. }) {
            connect_count += 1;
        }
    }
    assert_eq!(connect_count, 1);
}

#[test]
fn open_sso_waits_for_tunnel_and_opens_target_once() {
    let (handle, rx) = TunnelHandle::channel();
    let opened_urls: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let urls_ref = opened_urls.clone();
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_ref = calls.clone();

    let broker = ControlBroker::with_opener(
        handle,
        Arc::new(move |url| {
            calls_ref.fetch_add(1, Ordering::SeqCst);
            urls_ref.lock().unwrap().push(url.to_string());
            Ok(())
        }),
    );

    let b_open = broker.clone();
    let waiter = thread::spawn(move || {
        b_open.handle_command(ControlCommand::OpenSso {
            shortcut_id: "library".to_string(),
            timeout_secs: 5,
            open_browser: true,
        })
    });

    let command = rx
        .recv_timeout(Duration::from_secs(5))
        .expect("open-sso did not issue Connect within 5s");
    assert!(matches!(command, SessionCommand::Connect { .. }));
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    broker.ingest_event(&SessionEvent::TunnelActive {
        generation: GenerationId(1),
        notice: EngineActiveNotice {
            interface: "utun4".to_string(),
            virtual_ipv4: "1.1.96.100".to_string(),
            dns_server: "192.168.247.6".to_string(),
        },
    });

    let resp = waiter.join().unwrap();
    assert!(resp.ok);
    assert_eq!(resp.target_url.as_deref(), Some("https://www.lib.szu.edu.cn"));
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    let reimb = broker.handle_command(ControlCommand::OpenSso {
        shortcut_id: "reimbursement".to_string(),
        timeout_secs: 5,
        open_browser: true,
    });
    assert!(reimb.ok);
    assert_eq!(
        reimb.target_url.as_deref(),
        Some("https://ehall.szu.edu.cn/new/index.html")
    );
    assert_eq!(
        *opened_urls.lock().unwrap(),
        vec![
            "https://www.lib.szu.edu.cn".to_string(),
            "https://ehall.szu.edu.cn/new/index.html".to_string(),
        ]
    );

    let bad = broker.handle_command(ControlCommand::OpenSso {
        shortcut_id: "no-such-shortcut".to_string(),
        timeout_secs: 5,
        open_browser: true,
    });
    assert!(!bad.ok);
    assert_eq!(bad.error_code.as_deref(), Some("unknown_shortcut"));

    for (alias, expected_id, expected_url) in [
        ("lwxt", "szu-lwxt", "https://ehall.szu.edu.cn/lwxt/sys/homeapp/index.do"),
        ("ehall", "szu-ehall", "https://ehall.szu.edu.cn/new/index.html"),
        ("cnki", "szu-cnki-sso", szu_securelink_rs::shortcuts::CNKI_SZU_URL),
        ("reimburse", "szu-reimburse-system", "http://172.31.134.31/wsyy/frame_container.aspx"),
    ] {
        for id in [alias, expected_id] {
            let invocation = parse_cli_args(&vec_args(&["open-sso", id, "--no-open", "--json"])).unwrap();
            let CliInvocation::Cli { command, json: true } = invocation else {
                panic!("expected JSON open-sso invocation");
            };
            let response = broker.handle_command(command);
            assert!(response.ok);
            assert_eq!(response.shortcut_id.as_deref(), Some(expected_id));
            assert_eq!(response.target_url.as_deref(), Some(expected_url));
        }
    }
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn unix_socket_roundtrip_and_permissions() {
    let dir = common::test_dir();
    let sock = dir.join("control.sock");

    let (handle, _cmd_rx) = TunnelHandle::channel();
    let (evt_tx, evt_rx) = async_util::unbounded::<SessionEvent>();
    let ui_rx = spawn_control_daemon_at(handle, evt_rx, sock.clone());

    assert!(sock.exists());
    let mode = fs::metadata(&sock).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let active = SessionEvent::TunnelActive {
        generation: GenerationId(1),
        notice: EngineActiveNotice {
            interface: "utun5".to_string(),
            virtual_ipv4: "1.1.105.88".to_string(),
            dns_server: "192.168.247.6".to_string(),
        },
    };
    evt_tx.try_send(active.clone()).unwrap();
    let forwarded = ui_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("control daemon did not forward TunnelActive to the UI within 5s");
    assert_eq!(forwarded, active);

    let resp = send_socket_request(&sock, &ControlCommand::Status).unwrap();
    assert!(resp.ok);
    assert_eq!(resp.action, "status");
    assert!(resp.snapshot.connected);
    let roundtrip = ControlResponse::from_json_line(&resp.to_json()).unwrap();
    assert_eq!(roundtrip, resp);

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn gui_instance_lock_blocks_second_holder_until_drop() {
    let dir = common::test_dir();
    let lock_path = dir.join("gui.lock");

    let first = try_acquire_gui_instance_lock_at(&lock_path)
        .expect("first lock acquisition should not error")
        .expect("first holder should acquire exclusive GUI lock");
    let mode = fs::metadata(&lock_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    let second = try_acquire_gui_instance_lock_at(&lock_path)
        .expect("contended lock check should not error");
    assert!(second.is_none(), "second holder must be blocked while first holds lock");

    drop(first);

    let third = try_acquire_gui_instance_lock_at(&lock_path)
        .expect("post-drop lock acquisition should not error");
    assert!(third.is_some(), "lock must be re-acquirable after first guard drops");
    drop(third);

    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn gui_binary_exits_cleanly_when_instance_lock_is_held() {
    let dir = common::test_dir();
    let lock_path = dir.join("gui.lock");
    let sock_path = dir.join("control.sock");

    let guard = try_acquire_gui_instance_lock_at(&lock_path)
        .expect("lock acquisition should succeed")
        .expect("test should hold exclusive GUI lock");

    let mut child = Command::new(env!("CARGO_BIN_EXE_szu-securelink"))
        .env("SZU_SECURELINK_INSTANCE_LOCK", &lock_path)
        .env("SZU_SECURELINK_CONTROL_SOCKET", &sock_path)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn szu-securelink GUI binary");

    let exit = child.wait_timeout(Duration::from_secs(5));
    if !matches!(exit, Ok(Some(_))) {
        child.kill().expect("kill second GUI process");
        child
            .wait_timeout(Duration::from_secs(1))
            .expect("reap second GUI process")
            .expect("second GUI process did not exit after kill");
    }
    drop(guard);
    fs::remove_dir_all(dir).unwrap();

    let status = exit
        .expect("wait for GUI process")
        .expect("second GUI process did not exit within 5s while lock was held");
    assert!(status.success(), "expected exit status 0, got {status}");
}

#[test]
fn worker_disconnect_completes_waiters_before_the_connection_deadline() {
    let (handle, rx) = TunnelHandle::channel();
    let broker = ControlBroker::with_opener(handle, Arc::new(|_| panic!("failed SSO must not open")));
    let timeout_secs = 55;
    let open_sso = ControlCommand::OpenSso { shortcut_id: "library".into(), timeout_secs, open_browser: true };
    for (index, (command, structured)) in [
        (ControlCommand::Ensure { timeout_secs }, true),
        (ControlCommand::Repair { timeout_secs }, true),
        (open_sso, true),
        (ControlCommand::Ensure { timeout_secs }, false),
    ].into_iter().enumerate() {
        let client = broker.clone();
        let (tx, result) = std::sync::mpsc::channel();
        let waiter = thread::spawn(move || tx.send(client.handle_command(command)).unwrap());
        let issued = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(matches!(issued, SessionCommand::Connect { .. } | SessionCommand::Repair));
        let generation = GenerationId(index as u64 + 1);
        if structured {
            broker.ingest_event(&SessionEvent::FailureDiagnostic {
                generation, code: "route_failed".into(), message: "路由配置失败".into(),
            });
            let status = broker.handle_command(ControlCommand::Status);
            assert_eq!(status.snapshot.detail.as_deref(), Some("路由配置失败"));
            assert_eq!(status.snapshot.status_line, "路由配置失败");
        }
        broker.ingest_event(&SessionEvent::Disconnected { generation, reason: "worker ended".into() });
        let response = result.recv_timeout(Duration::from_secs(5)).expect("still waiting after disconnect");
        waiter.join().unwrap();
        assert!(!response.ok);
        assert_eq!(response.snapshot.phase, TunnelPhase::Disconnected);
        assert_eq!(response.error_code.as_deref(), Some(if structured { "route_failed" } else { "disconnected" }));
        assert_eq!(response.message, if structured { "路由配置失败" } else { "worker ended" });
        assert_eq!(response.snapshot.last_error_code.as_deref(), structured.then_some("route_failed"));
        assert_eq!(ControlResponse::from_json_line(&response.to_json()).unwrap(), response);
    }
}

#[test]
fn disconnect_followed_immediately_by_ensure_ignores_stale_disconnect_event() {
    let (handle, rx) = TunnelHandle::channel();
    let broker = ControlBroker::with_opener(handle, Arc::new(|_| Ok(())));
    let disc = broker.handle_command(ControlCommand::Disconnect);
    assert!(disc.ok);
    assert_eq!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), SessionCommand::Disconnect);

    let client = broker.clone();
    let waiter = thread::spawn(move || client.handle_command(ControlCommand::Ensure { timeout_secs: 5 }));
    assert!(matches!(rx.recv_timeout(Duration::from_secs(2)).unwrap(), SessionCommand::Connect { .. }));

    // Stale Disconnected from the preceding Disconnect finishes after Ensure started waiting.
    broker.ingest_event(&SessionEvent::Disconnected { generation: GenerationId(0), reason: "已断开校园网隧道".into() });
    assert_eq!(broker.handle_command(ControlCommand::Status).snapshot.phase, TunnelPhase::Connecting);

    // New Connect succeeds; Ensure must complete with Connected instead of stale Disconnected.
    broker.ingest_event(&SessionEvent::ConnectingPhase { generation: GenerationId(2), phase: "connecting".into() });
    broker.ingest_event(&SessionEvent::TunnelActive {
        generation: GenerationId(2),
        notice: EngineActiveNotice { interface: "utun5".into(), virtual_ipv4: "10.6.1.2".into(), dns_server: "192.168.247.6".into() },
    });
    let resp = waiter.join().unwrap();
    assert!(resp.ok && resp.snapshot.connected);
    assert_eq!(resp.snapshot.interface.as_deref(), Some("utun5"));
}
