//! Pure-Rust desktop workbench & menu-bar domain state machine (`#![forbid(unsafe_code)]`).
//!
//! Owns all business rules, defaults, shortcut filtering, Sparkle update validation,
//! and preferences persistence shared with the native macOS AppKit host.

#![forbid(unsafe_code)]

use crate::session::{TunnelFailure, UpdateCheckResult};
use crate::shortcuts::{CampusShortcut, ShortcutCategory, default_shortcuts, extract_hosts};
use crate::sparkle::{SparkleAppcastItem, SparkleConfig, SparkleUpdateState, is_newer_version};
use std::path::PathBuf;
pub use super::preferences::{
    DEFAULT_MENU_BAR_PIN_IDS, PersistedCustomShortcut, UiLocale, UiScheme, WorkbenchStateStore,
    load_workbench_state_from, parse_workbench_state, save_workbench_state_to, serialize_workbench_state,
};
use super::preferences::{AppPreferences, MAX_CUSTOM, ShellPresence, fill_empty_pins, set_launch_at_login};
use super::version_state::{VersionPageState, format_update_status_line};
pub use crate::updates::github::APP_VERSION;

pub const APP_CHINESE_NAME: &str = "荔连";
pub const ABOUT_ATTRIBUTION_TEXT: &str = "深圳大学法律人工智能实训实验室";

/// Template-image geometry state for the 18x18 pt macOS status bar icon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuBarIconGeometry {
    /// Lychee outline when disconnected.
    DisconnectedOutline,
    /// Outline with three dots when negotiating CAS or `utun`.
    ConnectingPulse,
    /// Filled silhouette when the `utun` tunnel is active.
    ConnectedSolid,
}

/// Outcome of clicking a campus service shortcut in the Workbench or menu bar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShortcutLaunchOutcome {
    OpenedImmediately(String),
    QueuedAfterConnect { shortcut_id: String, url: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnectionStatus {
    Disconnected,
    Connecting { phase: String },
    Connected { interface: String, virtual_ipv4: String, dns_server: String },
}

/// Active in-window page route inside [`WorkbenchViewModel`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum WorkbenchRoute {
    #[default]
    Workbench,
    Settings,
    Diagnostics,
}

/// Reactive state container for the Workbench and macOS status-bar tray menu.
#[derive(Debug, Clone)]
pub struct WorkbenchViewModel {
    /// Local persistence target. None keeps workbench changes in memory.
    pub state_path: Option<PathBuf>,
    pub org: String,
    pub status: ConnectionStatus,
    pub last_error: Option<TunnelFailure>,
    pub diagnostics_json: Option<String>,
    pub diagnostics_running: bool,
    pub shortcuts: Vec<CampusShortcut>,
    pub search_query: String,
    pub route: WorkbenchRoute,
    pub update_status: String,
    pub locale: UiLocale,
    pub scheme: UiScheme,
    pub menu_bar_pins: [String; 4],
    pub pending_open_shortcut_id: Option<String>,
    pub last_opened_url: Option<String>,
    pub sparkle_config: SparkleConfig,
    pub sparkle_state: SparkleUpdateState,
    pub version_page: VersionPageState,
    pub collapsed_categories: Vec<ShortcutCategory>,
    pub shell_presence: ShellPresence,
    pub launch_at_login: bool,
}

impl Default for WorkbenchViewModel {
    fn default() -> Self { Self::new() }
}

impl WorkbenchViewModel {
    /// Creates a new [`WorkbenchViewModel`] seeded from persisted user preferences.
    #[must_use]
    pub fn new() -> Self {
        #[cfg(not(test))]
        let (prefs, path) = (AppPreferences::load_persisted(), super::preferences::support_path("workbench-state.json"));
        #[cfg(test)]
        let (prefs, path) = (AppPreferences::default(), None);
        Self::from_preferences(prefs, path)
    }

    /// Use default appearance and an explicit workbench file, or None for in-memory state.
    pub fn with_state_path(path: Option<PathBuf>) -> Self {
        Self::from_preferences(AppPreferences::default(), path)
    }

    fn from_preferences(prefs: AppPreferences, state_path: Option<PathBuf>) -> Self {
        let state = state_path.as_deref().map(load_workbench_state_from).unwrap_or_default();
        let mut shortcuts = default_shortcuts();
        shortcuts.extend(state.custom_shortcuts.into_iter().map(PersistedCustomShortcut::into_shortcut));
        let sparkle_config = SparkleConfig { automatic_checks: prefs.auto_check_updates, ..SparkleConfig::default() };
        let mut vm = Self {
            org: "szu".to_string(),
            status: ConnectionStatus::Disconnected,
            last_error: None,
            diagnostics_json: None,
            diagnostics_running: false,
            shortcuts,
            state_path,
            search_query: String::new(),
            route: WorkbenchRoute::Workbench,
            update_status: format!("当前已是最新版本（v{APP_VERSION}）"),
            locale: prefs.locale,
            scheme: prefs.scheme,
            menu_bar_pins: state.menu_bar_pins.try_into().expect("four normalized slots"),
            pending_open_shortcut_id: None,
            last_opened_url: None,
            sparkle_config,
            sparkle_state: SparkleUpdateState::UpToDate { version: APP_VERSION.to_string() },
            version_page: VersionPageState::default(),
            collapsed_categories: state.collapsed_categories.iter().filter_map(|key|
                ShortcutCategory::ALL.into_iter().find(|c| c.state_key() == key)).collect(),
            shell_presence: prefs.shell_presence,
            launch_at_login: prefs.launch_at_login,
        };
        vm.sync_update_status_text();
        vm
    }

    #[must_use]
    pub fn is_category_collapsed(&self, category: ShortcutCategory) -> bool {
        self.collapsed_categories.contains(&category)
    }

    pub fn toggle_category(&mut self, category: ShortcutCategory) {
        if let Some(pos) = self.collapsed_categories.iter().position(|c| *c == category) {
            self.collapsed_categories.remove(pos);
        } else {
            self.collapsed_categories.push(category);
        }
        self.save_state();
    }

    fn save_state(&self) {
        #[cfg(not(test))]
        if let Some(path) = &self.state_path {
            let state = WorkbenchStateStore::capture(&self.menu_bar_pins, &self.collapsed_categories, &self.shortcuts);
            if let Err(err) = save_workbench_state_to(path, &state) {
                eprintln!("Cannot save workbench state: {err}");
            }
        }
    }

    #[must_use]
    pub fn shortcuts_in_category(&self, category: ShortcutCategory) -> Vec<&CampusShortcut> {
        self.favorite_shortcuts().into_iter().filter(|s| s.category == category).collect()
    }

    pub fn set_locale(&mut self, locale: UiLocale) {
        self.locale = locale;
        self.sync_update_status_text();
        self.save_preferences();
    }

    pub fn set_scheme(&mut self, scheme: UiScheme) {
        self.scheme = scheme;
        self.save_preferences();
    }

    /// Updates the Launch at Login setting via macOS Login Items (`SMAppService`).
    pub fn set_launch_at_login(&mut self, enabled: bool) {
        #[cfg(not(test))]
        let ok = set_launch_at_login(enabled);
        #[cfg(test)]
        let ok = { let _ = set_launch_at_login; true };
        if ok { self.launch_at_login = enabled; self.save_preferences(); }
    }

    pub fn set_auto_check_updates(&mut self, enabled: bool) {
        self.sparkle_config.automatic_checks = enabled;
        self.save_preferences();
    }

    pub fn save_preferences(&self) {
        let prefs = AppPreferences { shell_presence: self.shell_presence, launch_at_login: self.launch_at_login, auto_check_updates: self.sparkle_config.automatic_checks, locale: self.locale, scheme: self.scheme };
        #[cfg(not(test))]
        prefs.save_persisted();
        #[cfg(test)]
        let _ = prefs.to_lines();
    }

    pub fn check_for_updates(&mut self) {
        self.version_page.last_error_zh = None;
        self.version_page.last_error_en = None;
        self.sparkle_state = SparkleUpdateState::UpToDate { version: APP_VERSION.to_string() };
        self.sync_update_status_text();
    }

    /// Marks the updater as checking if not already in flight, returning `true` when started.
    pub fn begin_update_check(&mut self) -> bool {
        if matches!(self.sparkle_state, SparkleUpdateState::Checking) { return false; }
        self.sparkle_state = SparkleUpdateState::Checking;
        self.version_page.last_error_zh = None;
        self.version_page.last_error_en = None;
        self.sync_update_status_text();
        true
    }

    /// Applies a completed GitHub Releases check without forging Ed25519 Sparkle signatures.
    pub fn apply_update_check_result(&mut self, result: UpdateCheckResult) {
        self.version_page.last_error_zh = None;
        self.version_page.last_error_en = None;
        match result {
            UpdateCheckResult::UpToDate { version, checked_at_hm, remote } => {
                self.version_page.last_checked_hm = Some(checked_at_hm);
                self.version_page.latest_remote = remote;
                self.sparkle_state = SparkleUpdateState::UpToDate { version };
            }
            UpdateCheckResult::UpdateAvailable { checked_at_hm, remote } => {
                self.version_page.last_checked_hm = Some(checked_at_hm);
                self.version_page.latest_remote = Some(remote);
                self.sparkle_state = SparkleUpdateState::Idle;
            }
            UpdateCheckResult::Failed { checked_at_hm, reason_zh, reason_en } => {
                self.version_page.last_checked_hm = Some(checked_at_hm);
                self.version_page.last_error_zh = Some(reason_zh.clone());
                self.version_page.last_error_en = Some(reason_en.clone());
                self.sparkle_state = SparkleUpdateState::Failed { reason: if self.locale == UiLocale::EnUs { reason_en } else { reason_zh } };
            }
        }
        self.sync_update_status_text();
    }

    /// Evaluates a signed Sparkle 2.x appcast item against `APP_VERSION`.
    pub fn apply_sparkle_appcast(&mut self, item: SparkleAppcastItem) -> bool {
        self.version_page.last_error_zh = None;
        self.version_page.last_error_en = None;
        if item.validate().is_err() {
            let reason = if self.locale == UiLocale::EnUs { "Update signature or metadata invalid" } else { "更新包签名或元数据校验未通过" };
            self.sparkle_state = SparkleUpdateState::Failed { reason: reason.to_string() };
            self.sync_update_status_text();
            return false;
        }
        self.sparkle_state = if is_newer_version(APP_VERSION, &item.version) {
            SparkleUpdateState::UpdateAvailable(item)
        } else {
            SparkleUpdateState::UpToDate { version: APP_VERSION.to_string() }
        };
        self.sync_update_status_text();
        true
    }

    fn sync_update_status_text(&mut self) {
        self.update_status = format_update_status_line(&self.sparkle_state, &self.version_page, self.locale == UiLocale::EnUs);
    }

    /// Toggles between the main Workbench view and the Settings page.
    pub fn toggle_settings(&mut self) {
        self.route = if self.route == WorkbenchRoute::Workbench { WorkbenchRoute::Settings } else { WorkbenchRoute::Workbench };
    }

    /// Transitions the workbench to an active `utun` connected state and drains any queued shortcut.
    pub fn set_connected(&mut self, interface: &str, virtual_ipv4: &str) {
        self.last_error = None;
        self.status = ConnectionStatus::Connected { interface: interface.to_string(), virtual_ipv4: virtual_ipv4.to_string(), dns_server: "192.168.247.6".to_string() };
        if let Some(pending_id) = self.pending_open_shortcut_id.take()
            && let Some(item) = self.shortcuts.iter().find(|s| s.id == pending_id)
        {
            self.last_opened_url = Some(item.url.clone());
        }
    }

    /// Activates a shortcut by ID. If disconnected, queues the shortcut and starts connecting automatically.
    pub fn activate_shortcut(&mut self, id: &str) -> Option<ShortcutLaunchOutcome> {
        let item = self.shortcuts.iter().find(|s| s.id == id)?;
        let (url, name) = (item.url.clone(), item.name.clone());
        match &self.status {
            ConnectionStatus::Connected { .. } => { self.last_opened_url = Some(url.clone()); Some(ShortcutLaunchOutcome::OpenedImmediately(url)) }
            ConnectionStatus::Disconnected | ConnectionStatus::Connecting { .. } => {
                if self.status == ConnectionStatus::Disconnected {
                    self.last_error = None;
                }
                self.pending_open_shortcut_id = Some(id.to_string());
                let phase = if self.locale == UiLocale::EnUs { format!("Connecting campus network, will open \"{name}\" automatically…") } else { format!("正在为您连接校园网，连上后自动打开「{name}」…") };
                self.status = ConnectionStatus::Connecting { phase };
                Some(ShortcutLaunchOutcome::QueuedAfterConnect { shortcut_id: id.to_string(), url })
            }
        }
    }

    #[must_use]
    pub fn menu_bar_shortcuts(&self) -> Vec<&CampusShortcut> {
        self.menu_bar_pins.iter().filter_map(|pin_id| self.shortcuts.iter().find(|s| &s.id == pin_id)).collect()
    }

    /// Replaces slot `0..4` in the macOS menu bar quick-access pins with an existing shortcut `id`.
    pub fn pin_to_menu_bar(&mut self, slot: usize, id: &str) -> bool {
        if slot >= 4 || !self.shortcuts.iter().any(|s| s.id == id) { return false; }
        if let Some(other) = self.menu_bar_pins.iter().position(|pin| pin == id) {
            self.menu_bar_pins.swap(slot, other);
        } else {
            self.menu_bar_pins[slot] = id.into();
        }
        self.save_state();
        true
    }

    #[must_use]
    pub fn is_pinned_to_menu_bar(&self, id: &str) -> bool {
        self.menu_bar_pins.iter().any(|p| p == id)
    }

    /// Pins `id` into the 4-slot menu bar quick-access list (rotating into the last slot if not present).
    pub fn toggle_menu_bar_pin(&mut self, id: &str) -> bool {
        if !self.shortcuts.iter().any(|s| s.id == id) { return false; }
        if !self.is_pinned_to_menu_bar(id) {
            self.menu_bar_pins.rotate_left(1);
            self.menu_bar_pins[3] = id.into();
        }
        self.save_state();
        true
    }

    #[must_use]
    pub const fn menu_bar_icon_geometry(&self) -> MenuBarIconGeometry {
        match self.status {
            ConnectionStatus::Disconnected => MenuBarIconGeometry::DisconnectedOutline,
            ConnectionStatus::Connecting { .. } => MenuBarIconGeometry::ConnectingPulse,
            ConnectionStatus::Connected { .. } => MenuBarIconGeometry::ConnectedSolid,
        }
    }

    pub fn toggle_favorite(&mut self, id: &str) -> bool {
        if let Some(item) = self.shortcuts.iter_mut().find(|s| s.id == id) {
            item.is_favorite = !item.is_favorite;
            return true;
        }
        false
    }

    pub fn custom_shortcut_count(&self) -> usize {
        self.shortcuts.iter().filter(|s| !s.is_built_in).count()
    }

    /// Expand the category and save both changes together.
    pub fn add_custom_shortcut(&mut self, name: &str, subtitle: &str, url: &str) -> bool {
        if self.custom_shortcut_count() >= MAX_CUSTOM { return false; }
        let id = (self.shortcuts.len() + 1..).map(|n| format!("custom-{n}"))
            .find(|id| !self.shortcuts.iter().any(|s| s.id == *id)).expect("bounded shortcut count");
        let subtitle = if subtitle.trim().is_empty() { "自定义常用校内入口" } else { subtitle.trim() };
        let Some(item) = PersistedCustomShortcut::new(&id, name, subtitle, url.trim()) else { return false };
        self.shortcuts.push(item.into_shortcut());
        self.collapsed_categories.retain(|c| *c != ShortcutCategory::Custom);
        if !self.search_query.is_empty() && !self.favorite_shortcuts().iter().any(|s| s.id == id) {
            self.search_query.clear();
        }
        self.save_state();
        true
    }

    /// Cancel any queued launch before the removed ID can be reused.
    pub fn remove_custom_shortcut(&mut self, id: &str) -> bool {
        let Some(idx) = self.shortcuts.iter().position(|s| !s.is_built_in && s.id == id) else { return false };
        self.shortcuts.remove(idx);
        if self.pending_open_shortcut_id.as_deref() == Some(id) { self.pending_open_shortcut_id = None; }
        if let Some(slot) = self.menu_bar_pins.iter_mut().find(|pin| *pin == id) {
            slot.clear();
            fill_empty_pins(&mut self.menu_bar_pins);
        }
        self.save_state();
        true
    }

    #[must_use]
    pub fn favorite_shortcuts(&self) -> Vec<&CampusShortcut> {
        let q = self.search_query.trim().to_ascii_lowercase();
        self.shortcuts.iter().filter(|s| s.is_favorite && (q.is_empty() || s.name.to_ascii_lowercase().contains(&q) || s.subtitle.to_ascii_lowercase().contains(&q))).collect()
    }

    #[must_use]
    pub fn in_tunnel_resolve_domains(&self) -> Vec<String> {
        let mut domains: Vec<String> = [
            "www1.szu.edu.cn", "authserver.szu.edu.cn", "ehall.szu.edu.cn",
            "cwpt.szu.edu.cn", "oa.szu.edu.cn", "www.lib.szu.edu.cn",
            "idp.szu.edu.cn", "ezproxy.lib.szu.edu.cn", "accproxy.lib.szu.edu.cn",
        ].into_iter().map(str::to_string).collect();
        for h in extract_hosts(&self.shortcuts) {
            if !domains.contains(&h) && domains.len() < 32 { domains.push(h); }
        }
        domains
    }
}
