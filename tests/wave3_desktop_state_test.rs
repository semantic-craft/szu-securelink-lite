#![forbid(unsafe_code)]

mod common;

use serde_json::{Value, json};
use std::fs;
use szu_securelink_rs::gpui_window::WorkbenchWindow;
use szu_securelink_rs::gpui_workbench::{
    DEFAULT_MENU_BAR_PIN_IDS, MenuBarIconGeometry, PersistedCustomShortcut, WorkbenchRoute,
    WorkbenchStateStore, WorkbenchViewModel, load_workbench_state_from, parse_workbench_state,
    save_workbench_state_to, serialize_workbench_state,
};
use szu_securelink_rs::host_api::dispatch_window_request;
use szu_securelink_rs::shortcuts::ShortcutCategory;
use szu_securelink_rs::tray_bridge::{TrayAction, build_lychee_template_icon_for, lychee_template_rgba};
use szu_securelink_rs::tunnel_actor::{SessionCommand, SessionEvent, TunnelHandle};

const URL: &str = "https://example.org/lab";

#[test]
fn state_roundtrips_including_empty_collapsed_list_and_unicode() {
    let dir = common::test_dir();
    let path = dir.join("workbench-state.json");
    let state = WorkbenchStateStore {
        menu_bar_pins: ["szu-oa", "custom-lab", "szu-ehall", "szu-library"].map(String::from).to_vec(),
        collapsed_categories: vec![],
        custom_shortcuts: vec![PersistedCustomShortcut {
            id: "custom-lab".into(), name: "实验室".into(), subtitle: "Lab \"A\"".into(), url: URL.into(),
        }],
    };
    assert_eq!(parse_workbench_state(&serialize_workbench_state(&state)), state);
    save_workbench_state_to(&path, &state).unwrap();
    assert_eq!(load_workbench_state_from(&path), state);
    let vm = WorkbenchViewModel::with_state_path(Some(path.clone()));
    assert!(vm.collapsed_categories.is_empty());
    assert_eq!(vm.menu_bar_shortcuts()[1].name, "实验室");
    fs::write(&path, "broken").unwrap();
    assert_eq!(load_workbench_state_from(&path).menu_bar_pins, DEFAULT_MENU_BAR_PIN_IDS);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn load_drops_invalid_custom_entries_and_repairs_only_invalid_slots() {
    let dir = common::test_dir();
    let path = dir.join("workbench-state.json");
    let entry = |id: &str, name: &str, url: &str| json!({"id":id,"name":name,"subtitle":"","url":url});
    let mut items = vec![
        entry("custom-bad", "Bad", "javascript:alert(1)"),
        entry("custom-", "Empty", URL), entry("szu-oa", "Impostor", URL),
        entry("custom-long", &"名".repeat(65), URL), entry("custom-blank", " ", URL),
        entry("custom-1", "First", URL), entry("custom-1", "Duplicate", URL),
    ];
    items.extend((2..=20).map(|i| entry(&format!("custom-{i}"), "Lab", URL)));
    fs::write(&path, json!({
        "custom_shortcuts": items,
        "collapsed_categories": ["custom", "unknown", "custom"],
        "menu_bar_pins": ["custom-bad", "custom-1", "custom-1", "szu-reimburse-system", "szu-oa"]
    }).to_string()).unwrap();
    let state = load_workbench_state_from(&path);
    assert_eq!(state.custom_shortcuts.len(), 18);
    assert_eq!(state.custom_shortcuts[0].name, "First");
    assert_eq!(state.custom_shortcuts[17].id, "custom-18");
    assert_eq!(state.collapsed_categories, ["custom"]);
    assert_eq!(state.menu_bar_pins, ["szu-finance-sso", "custom-1", "szu-cnki-sso", "szu-reimburse-system"]);
    let mut vm = WorkbenchViewModel::with_state_path(Some(path));
    assert!(!vm.add_custom_shortcut("Overflow", "", URL));
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn deleting_a_pin_preserves_other_slots_and_surviving_ids_across_restarts() {
    let dir = common::test_dir();
    let path = dir.join("workbench-state.json");
    let restart = || WorkbenchViewModel::with_state_path(Some(path.clone()));
    let mut vm = restart();
    vm.toggle_category(ShortcutCategory::CampusAffairs);
    assert!(restart().is_category_collapsed(ShortcutCategory::CampusAffairs));
    assert!(!vm.add_custom_shortcut(&"名".repeat(65), "", URL));
    assert!(vm.add_custom_shortcut(&"名".repeat(64), "", URL));
    assert!(vm.add_custom_shortcut("Second", "", URL));
    let custom = vm.shortcuts_in_category(ShortcutCategory::Custom);
    let first = custom[0].id.clone();
    let second = custom[1].id.clone();
    assert!(vm.pin_to_menu_bar(1, &first));
    assert_eq!(restart().menu_bar_pins[1], first);
    assert!(vm.toggle_menu_bar_pin("szu-oa"));
    let mut vm = restart();
    assert_eq!(vm.menu_bar_pins[0], first);
    vm.activate_shortcut(&first).unwrap();
    assert!(vm.remove_custom_shortcut(&first));
    assert!(vm.pending_open_shortcut_id.is_none());
    let mut vm = restart();
    assert_eq!(vm.menu_bar_pins, ["szu-reimburse-system", "szu-cnki-sso", "szu-ehall", "szu-oa"]);
    assert_eq!(vm.menu_bar_shortcuts().len(), 4);
    assert!(vm.add_custom_shortcut("Third", "", URL));
    assert_ne!(vm.shortcuts.last().unwrap().id, second);
    assert_eq!(restart().shortcuts.last().unwrap().name, "Third");
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn moving_an_existing_pin_swaps_slots_without_duplicates() {
    let mut vm = WorkbenchViewModel::with_state_path(None);
    assert!(vm.pin_to_menu_bar(0, "szu-ehall"));
    assert_eq!(vm.menu_bar_pins, ["szu-ehall", "szu-finance-sso", "szu-cnki-sso", "szu-reimburse-system"]);
}

#[test]
fn tray_raster_distinguishes_outline_dots_and_solid() {
    use MenuBarIconGeometry::*;
    let [outline, pulse, solid] = [DisconnectedOutline, ConnectingPulse, ConnectedSolid].map(|g| {
        let _ = build_lychee_template_icon_for(g);
        let rgba = lychee_template_rgba(g);
        assert_eq!(rgba.len(), 36 * 36 * 4);
        rgba
    });
    assert_ne!(outline, pulse);
    assert_ne!(pulse, solid);
    assert_ne!(outline, solid);
    let alpha = |pixels: &[u8], x: usize, y: usize| pixels[(36 * y + x) * 4 + 3];
    assert_eq!(alpha(&outline, 18, 16), 0);
    assert_eq!(alpha(&solid, 18, 16), 255);
    for x in [10, 18, 26] {
        assert_eq!(alpha(&pulse, x, 29), 255);
    }
    for x in [14, 22] {
        assert_eq!(alpha(&pulse, x, 29), 0);
    }
}

fn request(win: &mut WorkbenchWindow, req: Value) -> Value {
    serde_json::from_str(&dispatch_window_request(win, req.to_string().as_bytes())).unwrap()
}

#[test]
fn diagnostics_route_reuses_results_but_tray_refreshes_once() {
    let (handle, commands) = TunnelHandle::channel();
    let mut win = WorkbenchWindow::with_view_model(handle, WorkbenchViewModel::with_state_path(None));
    let route = json!({"op":"set_route","route":"diagnostics"});
    let reply = request(&mut win, route.clone());
    assert_eq!(reply["value"]["route"], "diagnostics");
    assert_eq!(reply["value"]["diagnostics_running"], true);
    assert_eq!(commands.try_recv(), Ok(SessionCommand::RunDiagnostics));
    request(&mut win, route.clone());
    assert!(commands.try_recv().is_err());
    win.apply_session_event(SessionEvent::DiagnosticsFinished(r#"{"network_ok":true}"#.into()));
    assert_eq!(request(&mut win, route)["value"]["diagnostics"]["network_ok"], true);
    assert!(commands.try_recv().is_err());
    request(&mut win, json!({"op":"set_route","route":"settings"}));
    for token in ["ACT:OPEN_DIAGNOSTICS", "OPEN_DIAGNOSTICS"] {
        let action = TrayAction::parse_line(token).unwrap();
        assert_eq!(action, TrayAction::OpenDiagnostics);
        win.apply_session_event(SessionEvent::TrayAction(action));
    }
    assert_eq!(win.vm.route, WorkbenchRoute::Diagnostics);
    assert_eq!(commands.try_recv(), Ok(SessionCommand::RunDiagnostics));
    assert!(commands.try_recv().is_err());
}

#[test]
fn host_expands_custom_category_and_rejects_builtin_or_missing_deletes() {
    let (handle, _) = TunnelHandle::channel();
    let mut win = WorkbenchWindow::with_view_model(handle, WorkbenchViewModel::with_state_path(None));
    assert!(win.vm.is_category_collapsed(ShortcutCategory::Custom));
    request(&mut win, json!({"op":"set_search_query","query":"Westlaw"}));
    let added = request(&mut win, json!({"op":"add_custom_shortcut","name":"Lab","url":URL}));
    assert_eq!(added["value"]["custom_shortcut_count"], 1);
    let custom = &added["value"]["categories"][2];
    assert_eq!(custom["collapsed"], false);
    assert_eq!(custom["items"][0]["name"], "Lab");
    assert_eq!(custom["items"][0]["is_built_in"], false);
    let id = custom["items"][0]["id"].as_str().unwrap();
    let remove = |id: &str| json!({"op":"remove_custom_shortcut","id":id});
    assert_eq!(request(&mut win, remove("szu-oa"))["ok"], false);
    assert_eq!(request(&mut win, remove(id))["value"]["custom_shortcut_count"], 0);
    assert_eq!(request(&mut win, remove(id))["ok"], false);
}
