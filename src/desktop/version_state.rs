//! Shared release metadata and update status used by the workbench and settings.

use crate::session::RemoteReleaseInfo;
use crate::updates::github::{APP_VERSION, GITHUB_RELEASES_PAGE_URL};
use crate::sparkle::{SparkleUpdateState, format_package_size_mb, is_newer_version};

/// Active sub-tab inside the Settings view (`General` vs `Version & Updates`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SettingsTab {
    #[default]
    General,
    Version,
}

impl SettingsTab {
    /// Serializes [`SettingsTab`] into its stable JSON contract token.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self { Self::General => "general", Self::Version => "version" }
    }

    /// Parses a JSON or UI token into [`SettingsTab`], defaulting to [`SettingsTab::General`].
    #[must_use]
    pub fn from_token(raw: &str) -> Self {
        if raw.trim().eq_ignore_ascii_case("version") { Self::Version } else { Self::General }
    }
}

/// State persisted in the workbench for the `Settings -> Version & Updates` page.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VersionPageState {
    pub tab: SettingsTab,
    pub last_checked_hm: Option<String>,
    pub latest_remote: Option<RemoteReleaseInfo>,
    pub last_error_zh: Option<String>,
    pub last_error_en: Option<String>,
}

impl VersionPageState {
    /// Returns the validated package download URL when a newer release exists, else [`GITHUB_RELEASES_PAGE_URL`].
    #[must_use]
    pub fn download_url_or_releases(&self) -> &str {
        newer_remote(self).map_or(GITHUB_RELEASES_PAGE_URL, |r| r.download_url.as_str())
    }
}

pub(crate) fn newer_remote(vp: &VersionPageState) -> Option<&RemoteReleaseInfo> {
    vp.latest_remote.as_ref().filter(|r| is_newer_version(APP_VERSION, &r.version))
}

/// Formats the single-line summary string displayed in General Settings and `vm.update_status`.
#[must_use]
pub fn format_update_status_line(sparkle_state: &SparkleUpdateState, vp: &VersionPageState, en: bool) -> String {
    if matches!(sparkle_state, SparkleUpdateState::Checking) {
        return if en { "Checking GitHub Releases…" } else { "正在检查 GitHub Releases 更新…" }.to_string();
    }
    if let SparkleUpdateState::UpdateAvailable(item) = sparkle_state {
        let sz = format_package_size_mb(item.length_bytes).map(|s| format!(" ({s})")).unwrap_or_default();
        return if en { format!("Update available: v{}{sz}", item.version) } else { format!("发现新版本 v{}{sz}", item.version) };
    }
    if let Some(remote) = newer_remote(vp) {
        let sz = remote.asset_size_bytes.and_then(format_package_size_mb).map(|s| format!(" ({s})")).unwrap_or_default();
        return if en { format!("Update available: v{}{sz}", remote.version) } else { format!("发现新版本 v{}{sz}", remote.version) };
    }
    if let (Some(rz), Some(re)) = (&vp.last_error_zh, &vp.last_error_en) {
        return if en { re } else { rz }.clone();
    }
    if let SparkleUpdateState::Failed { reason } = sparkle_state {
        return reason.clone();
    }
    if en { format!("Up to date (v{APP_VERSION})") } else { format!("当前已是最新版本（v{APP_VERSION}）") }
}
