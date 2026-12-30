#![forbid(unsafe_code)]

use serde_json::{Value, json};
use szu_securelink_rs::gpui_window::WorkbenchWindow;
use szu_securelink_rs::host_api::{build_native_snapshot, dispatch_window_request};
use szu_securelink_rs::tunnel_actor::{
    ActorTunnelState, EngineActiveNotice, GenerationId, SessionCommand, SessionEvent, TunnelHandle,
    parse_worker_failure_line, step_liveness_check, step_worker_activated,
};

fn notice() -> EngineActiveNotice {
    EngineActiveNotice {
        interface: "utun4".into(),
        virtual_ipv4: "1.1.96.100".into(),
        dns_server: "192.168.247.6".into(),
    }
}

#[test]
fn failure_parser_preserves_unicode_and_splits_only_the_first_separator() {
    assert_eq!(
        parse_worker_failure_line("  FAILURE: cas_2-denied\t  认证失败: try again  \r\n"),
        Some(("cas_2-denied".into(), "认证失败: try again".into()))
    );
    assert_eq!(parse_worker_failure_line("FAILURE: x y"), Some(("x".into(), "y".into())));
    let code = "a".repeat(64);
    let message = "错".repeat(256);
    assert_eq!(
        parse_worker_failure_line(&format!("FAILURE: {code} {message}")),
        Some((code, message))
    );
}

#[test]
fn failure_parser_rejects_malformed_or_unbounded_fields() {
    for line in [
        "FAILURE:code text", "PHASE: code text", "log FAILURE: code text",
        "FAILURE:  empty code", "FAILURE: code", "FAILURE: code   ",
        "FAILURE: BAD text", "FAILURE: x.y text", "FAILURE: 错 text",
        "FAILURE: code\u{3000}text", "FAILURE: x a\nb", "FAILURE: x a\tb",
        "FAILURE: x a\0b", "FAILURE: x a\u{7f}b", "FAILURE: x a\u{80}b",
        &format!("FAILURE: {} text", "a".repeat(65)),
        &format!("FAILURE: code {}", "错".repeat(257)),
    ] {
        assert_eq!(parse_worker_failure_line(line), None, "{line:?}");
    }
}

#[test]
fn liveness_reports_loss_and_readoption_once_per_transition() {
    let generation = GenerationId(9);
    let mut state = ActorTunnelState::Connected(notice());
    assert_eq!(step_liveness_check(&mut state, generation, Some(notice())), None);
    assert_eq!(
        step_liveness_check(&mut state, generation, None),
        Some(SessionEvent::Disconnected {
            generation,
            reason: "校园网隧道已离线（休眠唤醒或网络切换），请重新连接".into(),
        })
    );
    assert_eq!(state, ActorTunnelState::Disconnected);
    assert_eq!(step_liveness_check(&mut state, generation, None), None);
    assert_eq!(
        step_liveness_check(&mut state, generation, Some(notice())),
        Some(SessionEvent::TunnelActive { generation, notice: notice() })
    );
    assert_eq!(state, ActorTunnelState::Connected(notice()));
}

#[test]
fn liveness_leaves_route_setup_to_the_watchdog() {
    for watchdog_spawned in [false, true] {
        let mut state = ActorTunnelState::Connecting { watchdog_spawned };
        for probe in [None, Some(notice())] {
            assert_eq!(step_liveness_check(&mut state, GenerationId(1), probe), None);
            assert_eq!(state, ActorTunnelState::Connecting { watchdog_spawned });
        }
    }
}

#[test]
fn worker_activated_resyncs_actor_after_renewal_liveness_drop_and_rejects_stale_gen() {
    let generation = GenerationId(4);
    let mut state = ActorTunnelState::Connected(notice());
    assert!(step_liveness_check(&mut state, generation, None).is_some());
    assert_eq!(state, ActorTunnelState::Disconnected);
    assert_eq!(step_worker_activated(&mut state, GenerationId(3), generation, notice()), None);
    assert_eq!(state, ActorTunnelState::Disconnected);
    let mut renewed = notice();
    renewed.interface = "utun7".into();
    assert_eq!(
        step_worker_activated(&mut state, generation, generation, renewed.clone()),
        Some(SessionEvent::TunnelActive { generation, notice: renewed.clone() })
    );
    assert_eq!(state, ActorTunnelState::Connected(renewed));
}

fn failure(id: u64) -> SessionEvent {
    SessionEvent::FailureDiagnostic {
        generation: GenerationId(id),
        code: "cas_denied".into(),
        message: "认证失败".into(),
    }
}

#[test]
fn host_shows_current_failure_until_reconnected() {
    let (handle, _) = TunnelHandle::channel();
    let mut win = WorkbenchWindow::new(handle);
    let generation = GenerationId(2);
    win.apply_session_event(failure(2));
    assert_eq!(win.generation, generation);
    win.apply_session_event(SessionEvent::Disconnected { generation, reason: "worker exited".into() });
    let status = &build_native_snapshot(&win)["status"];
    assert_eq!(status["last_error"], json!({"code": "cas_denied", "message": "认证失败"}));
    assert_eq!(status["inline_detail"], "认证失败");
    win.apply_session_event(SessionEvent::TunnelActive { generation, notice: notice() });
    win.apply_session_event(failure(1));
    let status = &build_native_snapshot(&win)["status"];
    assert_eq!(status["kind"], "connected");
    assert_eq!(status.get("last_error"), Some(&Value::Null));
}

#[test]
fn retry_clears_failure_but_a_late_phase_in_the_same_attempt_does_not() {
    let (handle, _) = TunnelHandle::channel();
    let mut win = WorkbenchWindow::new(handle);
    win.apply_session_event(failure(1));
    let phase = SessionEvent::ConnectingPhase { generation: GenerationId(2), phase: "retry".into() };
    win.apply_session_event(phase.clone());
    assert!(win.vm.last_error.is_none());
    win.apply_session_event(failure(2));
    win.apply_session_event(phase);
    assert_eq!(win.vm.last_error.as_ref().unwrap().code, "cas_denied");
    win.apply_session_event(SessionEvent::Disconnected { generation: GenerationId(2), reason: "ended".into() });
    win.on_shortcut_clicked("szu-lwxt");
    assert!(win.vm.last_error.is_none());
}

#[test]
fn host_queues_wake_and_async_diagnostics_and_decodes_the_completion() {
    let (handle, commands) = TunnelHandle::channel();
    let mut win = WorkbenchWindow::new(handle);
    let wake: Value = serde_json::from_str(&dispatch_window_request(&mut win, br#"{"op":"system_did_wake"}"#)).unwrap();
    assert_eq!(wake["ok"], true);
    assert_eq!(commands.try_recv(), Ok(SessionCommand::SystemDidWake));
    let request = br#"{"op":"run_diagnostics"}"#;
    let started: Value = serde_json::from_str(&dispatch_window_request(&mut win, request)).unwrap();
    assert_eq!(started["value"]["diagnostics_running"], true);
    assert_eq!(started["value"].get("diagnostics"), Some(&Value::Null));
    assert_eq!(commands.try_recv(), Ok(SessionCommand::RunDiagnostics));
    let _ = dispatch_window_request(&mut win, request);
    assert!(commands.try_recv().is_err());
    let diagnostics = json!({"network_ok":false, "warnings":["dns"]});
    win.apply_session_event(SessionEvent::DiagnosticsFinished(diagnostics.to_string()));
    let snapshot = build_native_snapshot(&win);
    assert_eq!(snapshot["diagnostics_running"], false);
    assert_eq!(snapshot["diagnostics"], diagnostics);
    win.apply_session_event(SessionEvent::DiagnosticsFinished("invalid".into()));
    assert_eq!(build_native_snapshot(&win)["diagnostics"], Value::Null);
}
