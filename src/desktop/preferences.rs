//! Persisted appearance, shell visibility and login item preferences.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::{env, fs};

/// Supported UI copy locales (`zh-CN` primary, `en-US` secondary).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiLocale {
    /// Simplified Chinese (`zh-CN`).
    ZhCn,
    /// English (`en-US`).
    EnUs,
}

/// Competing UI layout & traditional Chinese single-accent schemes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UiScheme {
    /// Scheme A: SZU Crimson (`#8C2232`) split workbench with left status rail & 2x2 hero grid.
    CrimsonSplit,
    /// Scheme B: Bamboo Academy (`#2B5F4E`) single-column beginner launcher.
    BambooColumn,
    /// Scheme C: Pine Indigo (`#2E4B6C`) menu-bar-first micro-popover & compact window.
    IndigoTrayFirst,
}

const LEGACY_LAUNCH_AGENT_LABEL: &str = "local.szu.securelink.login";

/// Validated macOS shell visibility states for `荔连.app` (at least one entry point is always visible).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ShellPresence {
    /// Both the macOS Dock icon and the top-right Menu Bar status icon are visible.
    #[default]
    DockAndMenuBar,
    /// Only the top-right Menu Bar icon is visible (`ActivationPolicy::Accessory`).
    MenuBarOnly,
    /// Only the macOS Dock icon is visible (`ActivationPolicy::Regular`).
    DockOnly,
}

impl ShellPresence {
    /// Returns whether the macOS Dock icon is visible in this state.
    #[must_use]
    pub const fn shows_dock(self) -> bool {
        matches!(self, Self::DockAndMenuBar | Self::DockOnly)
    }

    /// Returns whether the top-right macOS Menu Bar status icon is visible in this state.
    #[must_use]
    pub const fn shows_menu_bar(self) -> bool {
        matches!(self, Self::DockAndMenuBar | Self::MenuBarOnly)
    }

    /// Toggles the macOS Dock icon while preserving at least one visible shell entry point.
    #[must_use]
    pub const fn toggle_dock(self) -> Self {
        match self {
            Self::DockAndMenuBar | Self::DockOnly => Self::MenuBarOnly,
            Self::MenuBarOnly => Self::DockAndMenuBar,
        }
    }

    /// Toggles the macOS Menu Bar icon while preserving at least one visible shell entry point.
    #[must_use]
    pub const fn toggle_menu_bar(self) -> Self {
        match self {
            Self::DockAndMenuBar | Self::MenuBarOnly => Self::DockOnly,
            Self::DockOnly => Self::DockAndMenuBar,
        }
    }

    /// Parses a persisted configuration token into [`ShellPresence`].
    #[must_use]
    pub fn from_token(raw: &str) -> Self {
        match raw.trim() {
            "menubar_only" => Self::MenuBarOnly,
            "dock_only" => Self::DockOnly,
            _ => Self::DockAndMenuBar,
        }
    }

    /// Serializes [`ShellPresence`] into a stable configuration token.
    #[must_use]
    pub const fn as_token(self) -> &'static str {
        match self {
            Self::DockAndMenuBar => "dock_and_menubar",
            Self::MenuBarOnly => "menubar_only",
            Self::DockOnly => "dock_only",
        }
    }

    fn config_path() -> Option<PathBuf> {
        Some(PathBuf::from(env::var_os("HOME")?).join("Library/Application Support/szu-securelink/shell-presence.txt"))
    }

    /// Loads the user's persisted [`ShellPresence`] from `~/Library/Application Support/szu-securelink/shell-presence.txt`.
    #[must_use]
    pub fn load_persisted() -> Self {
        Self::config_path().and_then(|p| fs::read_to_string(p).ok()).map_or(Self::DockAndMenuBar, |s| Self::from_token(&s))
    }

    /// Persists [`ShellPresence`] to `~/Library/Application Support/szu-securelink/shell-presence.txt`.
    pub fn save_persisted(self) {
        if let Some(path) = Self::config_path() {
            if let Some(parent) = path.parent() { let _ = fs::create_dir_all(parent); }
            let _ = fs::write(path, format!("{}\n", self.as_token()));
        }
    }
}

/// Persisted low-frequency user preferences managed in the Settings view.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppPreferences {
    pub shell_presence: ShellPresence,
    pub launch_at_login: bool,
    pub auto_check_updates: bool,
    pub locale: UiLocale,
    pub scheme: UiScheme,
}

impl Default for AppPreferences {
    fn default() -> Self {
        Self { shell_presence: ShellPresence::DockAndMenuBar, launch_at_login: false, auto_check_updates: true, locale: UiLocale::ZhCn, scheme: UiScheme::CrimsonSplit }
    }
}

impl AppPreferences {
    fn prefs_path() -> Option<PathBuf> {
        Some(PathBuf::from(env::var_os("HOME")?).join("Library/Application Support/szu-securelink/preferences.txt"))
    }

    /// Parses [`AppPreferences`] from key-value lines (`key=value`).
    #[must_use]
    pub fn parse_lines(raw: &str, default_presence: ShellPresence, login_agent_exists: bool) -> Self {
        let mut prefs = Self { shell_presence: default_presence, launch_at_login: login_agent_exists, ..Self::default() };
        for line in raw.lines() {
            if let Some((k, v)) = line.trim().split_once('=') {
                match k.trim() {
                    "shell_presence" => prefs.shell_presence = ShellPresence::from_token(v),
                    "auto_check_updates" => prefs.auto_check_updates = v.trim() != "false",
                    "locale" => prefs.locale = if v.trim() == "en-US" { UiLocale::EnUs } else { UiLocale::ZhCn },
                    "scheme" => prefs.scheme = match v.trim() {
                        "bamboo" => UiScheme::BambooColumn,
                        "indigo" => UiScheme::IndigoTrayFirst,
                        _ => UiScheme::CrimsonSplit,
                    },
                    _ => {}
                }
            }
        }
        prefs
    }

    /// Serializes [`AppPreferences`] to key-value lines.
    #[must_use]
    pub fn to_lines(self) -> String {
        let locale_str = if self.locale == UiLocale::EnUs { "en-US" } else { "zh-CN" };
        let scheme_str = match self.scheme {
            UiScheme::CrimsonSplit => "crimson",
            UiScheme::BambooColumn => "bamboo",
            UiScheme::IndigoTrayFirst => "indigo",
        };
        format!(
            "shell_presence={}\nlaunch_at_login={}\nauto_check_updates={}\nlocale={locale_str}\nscheme={scheme_str}\n",
            self.shell_presence.as_token(), self.launch_at_login, self.auto_check_updates,
        )
    }

    /// Loads persisted preferences from disk and reconciles `launch_at_login` with macOS Login Items (`SMAppService`).
    #[must_use]
    pub fn load_persisted() -> Self {
        let _ = migrate_legacy_launch_agent_if_present();
        let (fallback, login_exists) = (ShellPresence::load_persisted(), is_launch_at_login_enabled());
        Self::prefs_path().and_then(|p| fs::read_to_string(p).ok()).map_or(
            Self { shell_presence: fallback, launch_at_login: login_exists, ..Self::default() },
            |raw| Self::parse_lines(&raw, fallback, login_exists),
        )
    }

    /// Saves preferences to `preferences.txt` and `shell-presence.txt`.
    pub fn save_persisted(self) {
        self.shell_presence.save_persisted();
        if let Some(path) = Self::prefs_path() {
            if let Some(parent) = path.parent() { let _ = fs::create_dir_all(parent); }
            let _ = fs::write(path, self.to_lines());
        }
    }
}

fn legacy_launch_agent_path() -> Option<PathBuf> {
    Some(PathBuf::from(env::var_os("HOME")?).join(format!("Library/LaunchAgents/{LEGACY_LAUNCH_AGENT_LABEL}.plist")))
}

/// Removes a legacy `LaunchAgent` plist at `path` if present, returning `true` when removed.
pub fn remove_legacy_launch_agent_at(path: &Path) -> bool { path.exists() && fs::remove_file(path).is_ok() }

/// Returns `false` when this process was launched by the legacy `LaunchAgent` so `bootout` cannot SIGTERM itself.
#[must_use]
pub fn should_bootout_legacy_agent(xpc_service_name: Option<&str>) -> bool { xpc_service_name.map(str::trim) != Some(LEGACY_LAUNCH_AGENT_LABEL) }

fn bootout_legacy_launch_agent_if_safe() {
    if !should_bootout_legacy_agent(env::var("XPC_SERVICE_NAME").ok().as_deref()) { return; }
    if let Ok(out) = Command::new("/usr/bin/id").arg("-u").output() && out.status.success() {
        let uid = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !uid.is_empty() {
            let target = format!("gui/{uid}/{LEGACY_LAUNCH_AGENT_LABEL}");
            let _ = Command::new("/bin/launchctl").args(["bootout", &target])
                .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
        }
    }
}

fn cleanup_legacy_launch_agent() -> bool {
    let removed = legacy_launch_agent_path().is_some_and(|p| remove_legacy_launch_agent_at(&p));
    if removed { bootout_legacy_launch_agent_if_safe(); }
    removed
}

/// Migrates a legacy `LaunchAgent` plist to macOS Login Items (`SMAppService.mainApp`) if present.
pub fn migrate_legacy_launch_agent_if_present() -> bool {
    let Some(path) = legacy_launch_agent_path().filter(|p| p.exists()) else { return false };
    if !szu_host_macos::set_launch_at_login(true) { return false; }
    if remove_legacy_launch_agent_at(&path) { bootout_legacy_launch_agent_if_safe(); }
    true
}

/// Returns whether macOS Launch at Login (`SMAppService.mainApp`) is currently enabled.
#[must_use]
pub fn is_launch_at_login_enabled() -> bool { szu_host_macos::is_launch_at_login_enabled() }

/// Enables or disables macOS Launch at Login via `SMAppService.mainApp` and removes any legacy `LaunchAgent`.
pub fn set_launch_at_login(enabled: bool) -> bool { let _ = cleanup_legacy_launch_agent(); szu_host_macos::set_launch_at_login(enabled) }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::session::TrayAction;

    #[test]
    fn shell_presence_and_preferences_roundtrip() {
        for start in [ShellPresence::DockAndMenuBar, ShellPresence::MenuBarOnly, ShellPresence::DockOnly] {
            assert!(start.shows_dock() || start.shows_menu_bar());
            assert!(start.toggle_dock().shows_dock() || start.toggle_dock().shows_menu_bar());
            assert!(start.toggle_menu_bar().shows_dock() || start.toggle_menu_bar().shows_menu_bar());
            assert_eq!(ShellPresence::from_token(start.as_token()), start);
        }
        let prefs = AppPreferences { shell_presence: ShellPresence::MenuBarOnly, launch_at_login: true, auto_check_updates: false, locale: UiLocale::EnUs, scheme: UiScheme::BambooColumn };
        assert_eq!(AppPreferences::parse_lines(&prefs.to_lines(), ShellPresence::DockAndMenuBar, true), prefs);
        for action in ["ACT:SHOW_WINDOW", "ACT:OPEN_SETTINGS", "ACT:CHECK_UPDATES", "ACT:TOGGLE_CONNECT", "ACT:REPAIR", "ACT:TOGGLE_DOCK", "ACT:TOGGLE_MENUBAR", "ACT:QUIT", "ACT:PIN:szu-ehall"] {
            assert!(TrayAction::parse_line(action).is_some());
        }
        assert!(TrayAction::parse_line("INVALID").is_none());
    }

    #[test]
    fn remove_legacy_launch_agent_at_and_bootout_guard() {
        let dir = env::temp_dir().join(format!("szu-legacy-la-{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let plist = dir.join(format!("{LEGACY_LAUNCH_AGENT_LABEL}.plist"));
        fs::write(&plist, "<plist/>").unwrap();
        assert!(remove_legacy_launch_agent_at(&plist) && !plist.exists() && !remove_legacy_launch_agent_at(&plist));
        assert!(should_bootout_legacy_agent(None));
        assert!(should_bootout_legacy_agent(Some("application.local.szu.securelink.preview.123")));
        assert!(!should_bootout_legacy_agent(Some(LEGACY_LAUNCH_AGENT_LABEL)));
        assert!(!should_bootout_legacy_agent(Some(" local.szu.securelink.login ")));
        let _ = fs::remove_dir_all(&dir);
    }
}
