//! GitHub Releases worker and validation of metadata and download URLs.

use super::sparkle::{MAX_PACKAGE_BYTES, is_newer_version, parse_semver};
use crate::async_util::Sender;
use crate::session::{RemoteReleaseInfo, SessionEvent, UpdateCheckResult};
use crate::shortcuts::valid_url;
use serde_json::Value;
use std::process::Command;
use std::thread;

/// Application version string displayed in the About page and update check.
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Public GitHub Releases page URL opened in the user's browser.
pub const GITHUB_RELEASES_PAGE_URL: &str = "https://github.com/semantic-craft/szu-securelink-lite/releases";

/// GitHub REST API endpoint for the latest published release.
pub const GITHUB_LATEST_API_URL: &str = "https://api.github.com/repos/semantic-craft/szu-securelink-lite/releases/latest";
/// Strict URL prefix enforced on parsed GitHub release and asset download URLs.
pub const ALLOWED_GITHUB_URL_PREFIX: &str = "https://github.com/semantic-craft/szu-securelink-lite/";

fn fail(checked_at_hm: &str, zh: &str, en: &str) -> UpdateCheckResult {
    UpdateCheckResult::Failed { checked_at_hm: checked_at_hm.to_string(), reason_zh: zh.to_string(), reason_en: en.to_string() }
}

/// Parses and validates a GitHub `/releases/latest` JSON payload against `current_version`.
#[must_use]
pub fn parse_github_latest_release(raw_json: &[u8], current_version: &str, checked_at_hm: &str) -> UpdateCheckResult {
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(raw_json) else {
        return fail(checked_at_hm, "更新响应格式无效，无法解析版本信息", "Invalid release response JSON");
    };
    if obj.get("draft").and_then(Value::as_bool) == Some(true) || obj.get("prerelease").and_then(Value::as_bool) == Some(true) {
        return UpdateCheckResult::UpToDate { version: current_version.to_string(), checked_at_hm: checked_at_hm.to_string(), remote: None };
    }
    let Some(tag_name) = obj.get("tag_name").and_then(Value::as_str).map(str::trim) else {
        return fail(checked_at_hm, "发布元数据缺少有效版本号标签", "Release metadata missing tag_name");
    };
    let version = tag_name.strip_prefix('v').unwrap_or(tag_name);
    if !version.bytes().all(|b| b.is_ascii_digit() || b == b'.') || parse_semver(version).is_none() {
        return fail(checked_at_hm, "远端版本号格式不受支持", "Unsupported remote semantic version");
    }
    let Some(html_url) = obj.get("html_url").and_then(Value::as_str).map(str::trim).filter(|u| u.starts_with(ALLOWED_GITHUB_URL_PREFIX) && valid_url(u)) else {
        return fail(checked_at_hm, "发布页链接未通过安全来源校验", "Release URL failed origin check");
    };
    let (mut download_url, mut asset_size_bytes) = (html_url.to_string(), None);
    if let Some(assets) = obj.get("assets").and_then(Value::as_array) {
        for asset in assets {
            let name = asset.get("name").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
            let Some(dl) = asset.get("browser_download_url").and_then(Value::as_str).map(str::trim) else { continue };
            let dl_lower = dl.to_ascii_lowercase();
            let is_pkg = name.ends_with(".zip") || name.ends_with(".dmg") || dl_lower.ends_with(".zip") || dl_lower.ends_with(".dmg");
            if is_pkg && dl.starts_with(ALLOWED_GITHUB_URL_PREFIX) && valid_url(dl) {
                download_url = dl.to_string();
                asset_size_bytes = asset.get("size").and_then(Value::as_u64).filter(|&s| (1..=MAX_PACKAGE_BYTES).contains(&s));
                break;
            }
        }
    }
    let title = obj.get("name").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty()).unwrap_or(tag_name).chars().take(120).collect();
    let published_date: String = obj.get("published_at").and_then(Value::as_str).map(|s| s.trim().chars().take(10).collect()).unwrap_or_default();
    let notes: String = obj.get("body").and_then(Value::as_str).unwrap_or("").replace('\r', "").trim().chars().take(1600).collect();
    let remote = RemoteReleaseInfo {
        version: version.to_string(), tag_name: tag_name.to_string(), title, published_date,
        html_url: html_url.to_string(), download_url, asset_size_bytes, notes,
    };
    if is_newer_version(current_version, &remote.version) {
        UpdateCheckResult::UpdateAvailable { checked_at_hm: checked_at_hm.to_string(), remote }
    } else {
        UpdateCheckResult::UpToDate { version: current_version.to_string(), checked_at_hm: checked_at_hm.to_string(), remote: Some(remote) }
    }
}

fn current_hm() -> String {
    Command::new("/bin/date").arg("+%H:%M").output().ok().filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string()).filter(|s| !s.is_empty()).unwrap_or_else(|| "--:--".to_string())
}

/// Spawns a background thread querying GitHub Releases via `/usr/bin/curl` and posts [`SessionEvent::UpdateCheckFinished`].
pub fn spawn_github_update_check(evt_tx: Sender<SessionEvent>) {
    thread::spawn(move || {
        let ua = format!("User-Agent: szu-securelink/{APP_VERSION}");
        let output = Command::new("/usr/bin/curl")
            .args(["-fsSL", "--max-time", "8", "--max-filesize", "262144", "-H", "Accept: application/vnd.github+json", "-H", &ua, GITHUB_LATEST_API_URL])
            .output();
        let checked_at = current_hm();
        let result = match output {
            Ok(out) if out.status.success() => parse_github_latest_release(&out.stdout, APP_VERSION, &checked_at),
            Ok(out) => match out.status.code() {
                Some(6 | 7 | 28) => fail(&checked_at, "网络不可达或连接 GitHub 超时，请稍后重试", "Network unreachable or GitHub request timed out"),
                Some(22) => fail(&checked_at, "GitHub Releases 返回 HTTP 错误或触发频率限制", "GitHub Releases returned an HTTP error or rate limit"),
                Some(code) => fail(&checked_at, &format!("检查更新失败（curl 退出码 {code}）"), &format!("Update check failed (curl exit {code})")),
                None => fail(&checked_at, "检查更新请求被中断", "Update check request terminated"),
            },
            Err(_) => fail(&checked_at, "无法启动系统 curl 检查更新", "Failed to invoke system curl for update check"),
        };
        let _ = evt_tx.try_send(SessionEvent::UpdateCheckFinished(result));
    });
}
