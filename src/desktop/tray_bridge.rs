//! macOS menu bar icon and action bridge.

pub use super::preferences::{
    AppPreferences, ShellPresence, is_launch_at_login_enabled, migrate_legacy_launch_agent_if_present,
    remove_legacy_launch_agent_at, set_launch_at_login, should_bootout_legacy_agent,
};
use super::gpui_workbench::{ConnectionStatus, MenuBarIconGeometry, UiLocale, WorkbenchViewModel};
use crate::async_util::Sender;
use crate::session::SessionEvent;
pub use crate::session::TrayAction;
use std::cell::RefCell;
use std::rc::Rc;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

/// Rasterizes a 36x36 (@2x of 18x18 pt) macOS template RGBA icon matching the peeking-lychee silhouette.
#[must_use]
pub fn build_lychee_template_icon(connected: bool) -> Icon {
    build_lychee_template_icon_for(if connected {
        MenuBarIconGeometry::ConnectedSolid
    } else {
        MenuBarIconGeometry::DisconnectedOutline
    })
}

#[must_use]
pub fn build_lychee_template_icon_for(geometry: MenuBarIconGeometry) -> Icon {
    Icon::from_rgba(lychee_template_rgba(geometry), 36, 36).expect("valid 36x36 RGBA icon")
}

/// Template images use only alpha, leaving the tint to AppKit.
#[must_use]
pub fn lychee_template_rgba(geometry: MenuBarIconGeometry) -> Vec<u8> {
    let (w, h) = (36u32, 36u32);
    let mut rgba = vec![0u8; (w * h * 4) as usize];
    for y in 0..h as i32 {
        for x in 0..w as i32 {
            let (fx, fy) = (x as f32 + 0.5, y as f32 + 0.5);
            let (dx, dy) = ((fx - 18.0) / 11.5, (fy - 17.5) / 8.8);
            let dome = dx * dx + dy * dy;
            let ear_l = ((fx - 9.8).powi(2) + (fy - 11.2).powi(2)).sqrt();
            let ear_r = ((fx - 26.2).powi(2) + (fy - 11.2).powi(2)).sqrt();
            let inside_head = (fy <= 24.5 && dome <= 1.0) || ear_l <= 3.6 || ear_r <= 3.6;
            let eye_l = ((fx - 14.0).powi(2) + (fy - 18.5).powi(2)).sqrt();
            let eye_r = ((fx - 22.0).powi(2) + (fy - 18.5).powi(2)).sqrt();
            let head_hit = if geometry == MenuBarIconGeometry::ConnectedSolid {
                inside_head && eye_l > 2.2 && eye_r > 2.2
            } else {
                let on_border = inside_head
                    && ((22.2..=24.5).contains(&fy)
                        || (dome >= 0.72 && fy <= 24.5)
                        || ((2.1..=3.6).contains(&ear_l) && dome > 0.78)
                        || ((2.1..=3.6).contains(&ear_r) && dome > 0.78));
                on_border || eye_l <= 2.1 || eye_r <= 2.1
            };
            let indicator = if geometry == MenuBarIconGeometry::ConnectingPulse {
                [10.0, 18.0, 26.0].into_iter().any(|cx| (fx - cx).powi(2) + (fy - 29.0).powi(2) <= 2.25_f32.powi(2))
            } else {
                let wave_y = 28.5 + 1.4 * ((fx - 6.0) * 0.35).sin();
                (5.0..=31.0).contains(&fx) && (fy - wave_y).abs() <= 1.25
            };
            if head_hit || indicator {
                rgba[((y as u32 * w + x as u32) * 4 + 3) as usize] = 255;
            }
        }
    }
    rgba
}

/// In-process macOS `NSStatusItem` controller bound to the main AppKit thread.
#[derive(Clone, Default)]
pub struct MenuBarBridge {
    tray: Rc<RefCell<Option<TrayIcon>>>,
}

impl MenuBarBridge {
    /// Creates the macOS `NSStatusItem` on the main thread and forwards menu clicks into `evt_tx`.
    #[must_use]
    pub fn spawn(evt_tx: Sender<SessionEvent>, initial_vm: &WorkbenchViewModel) -> Self {
        MenuEvent::set_event_handler(Some(move |event: MenuEvent| {
            if let Some(action) = TrayAction::parse_line(event.id.as_ref()) {
                let _ = evt_tx.try_send(SessionEvent::TrayAction(action));
            }
        }));
        let tray = TrayIconBuilder::new()
            .with_menu(Box::new(build_tray_menu(initial_vm)))
            .with_tooltip("荔连 · SZU SecureLink")
            .with_icon_templated(build_lychee_template_icon_for(initial_vm.menu_bar_icon_geometry()))
            .build()
            .ok();
        if let Some(ref t) = tray {
            let _ = t.set_visible(initial_vm.shell_presence.shows_menu_bar());
        }
        Self { tray: Rc::new(RefCell::new(tray)) }
    }

    /// Updates the macOS Menu Bar icon, visibility, and dropdown menu items from `vm`.
    pub fn sync_from_vm(&self, vm: &WorkbenchViewModel) {
        if let Some(tray) = self.tray.borrow().as_ref() {
            let _ = tray.set_icon_templated(Some(build_lychee_template_icon_for(vm.menu_bar_icon_geometry())));
            let _ = tray.set_visible(vm.shell_presence.shows_menu_bar());
            tray.set_menu(Some(Box::new(build_tray_menu(vm))));
        }
    }

    /// Removes the status item on quit.
    pub fn shutdown(&self) {
        let _ = self.tray.borrow_mut().take();
    }
}

fn failure_summary(vm: &WorkbenchViewModel) -> Option<String> {
    if vm.status != ConnectionStatus::Disconnected { return None; }
    let err = vm.last_error.as_ref()?;
    let message = err.message.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = if message.is_empty() { err.code.chars() } else { message.chars() };
    let mut summary: String = chars.by_ref().take(48).collect();
    if chars.next().is_some() { summary.push('…'); }
    Some(format!("⚠ {summary}"))
}

fn build_tray_menu(vm: &WorkbenchViewModel) -> Menu {
    let en = vm.locale == UiLocale::EnUs;
    let (status_title, toggle_title) = match &vm.status {
        ConnectionStatus::Disconnected => (
            if en { "荔连 · Not Connected".to_string() } else { "荔连 · 未连接校园网".to_string() },
            if en { "Connect Campus Network" } else { "立即连接校园网" },
        ),
        ConnectionStatus::Connecting { .. } => (
            if en { "荔连 · Connecting…".to_string() } else { "荔连 · 正在连接中…".to_string() },
            if en { "Cancel Connecting" } else { "取消连接" },
        ),
        ConnectionStatus::Connected { virtual_ipv4, .. } => (
            if en { format!("荔连 · Connected ({virtual_ipv4})") } else { format!("荔连 · 已连接 ({virtual_ipv4})") },
            if en { "Disconnect Campus Network" } else { "断开校园网连接" },
        ),
    };
    let menu = Menu::new();
    let _ = menu.append(&MenuItem::with_id("STATUS", status_title, false, None));
    if let Some(summary) = failure_summary(vm) {
        let _ = menu.append(&MenuItem::with_id("ERROR", summary, false, None));
    }
    let _ = menu.append(&MenuItem::with_id("ACT:TOGGLE_CONNECT", toggle_title, true, None));
    let _ = menu.append(&MenuItem::with_id("ACT:REPAIR", if en { "Auto Repair Network" } else { "自动修复网络" }, true, None));
    let _ = menu.append(&MenuItem::with_id("ACT:OPEN_DIAGNOSTICS", if en { "Network Diagnostics…" } else { "网络与共存诊断…" }, true, None));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::with_id("PIN_HDR", if en { "Pinned Campus Services" } else { "常用校内服务直达" }, false, None));
    for (idx, pin) in vm.menu_bar_shortcuts().into_iter().enumerate() {
        let _ = menu.append(&MenuItem::with_id(format!("ACT:PIN:{}", pin.id), format!("{}. {}", idx + 1, pin.name), true, None));
    }
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::with_id("ACT:SHOW_WINDOW", if en { "Open Main Workbench" } else { "打开主工作台窗口" }, true, None));
    let _ = menu.append(&MenuItem::with_id("ACT:OPEN_SETTINGS", if en { "Settings…" } else { "偏好设置…" }, true, None));
    let _ = menu.append(&MenuItem::with_id("ACT:CHECK_UPDATES", if en { "Check for Updates…" } else { "检查更新…" }, true, None));
    let _ = menu.append(&CheckMenuItem::with_id("ACT:TOGGLE_DOCK", if en { "Show Dock Icon" } else { "显示 Dock 栏图标" }, true, vm.shell_presence.shows_dock(), None));
    let _ = menu.append(&CheckMenuItem::with_id("ACT:TOGGLE_MENUBAR", if en { "Show Menu Bar Icon" } else { "显示菜单栏图标" }, true, vm.shell_presence.shows_menu_bar(), None));
    let _ = menu.append(&PredefinedMenuItem::separator());
    let _ = menu.append(&MenuItem::with_id("ACT:QUIT", if en { "Quit 荔连" } else { "退出 荔连" }, true, None));
    menu
}
