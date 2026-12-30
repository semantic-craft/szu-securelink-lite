//! Settings version page snapshot and public update API.

use super::gpui_workbench::WorkbenchViewModel;
use super::version_state::newer_remote;
pub use super::version_state::{SettingsTab, VersionPageState, format_update_status_line};
pub use crate::session::{RemoteReleaseInfo, UpdateCheckResult};
use crate::sparkle::{SparkleUpdateState, format_package_size_mb};
use crate::updates::github::APP_VERSION;
pub use crate::updates::github::{
    ALLOWED_GITHUB_URL_PREFIX, GITHUB_LATEST_API_URL, GITHUB_RELEASES_PAGE_URL,
    parse_github_latest_release, spawn_github_update_check,
};
use serde_json::{Value, json};

/// GitHub repository slug (`owner/repo`) hosting public releases.
pub const GITHUB_REPO_SLUG: &str = "semantic-craft/szu-securelink-lite";
/// Monotonic bundle build number displayed alongside [`APP_VERSION`].
pub const APP_BUILD_NUMBER: &str = "6";
/// Supported target architecture label shown on the Version & Updates page.
pub const APP_ARCH_LABEL: &str = "macOS arm64 (Apple Silicon)";
/// Short Apple Developer ID signing team label shown on the Version & Updates page.
pub const SIGNING_IDENTITY_SHORT: &str = "Apple Developer ID";

fn builtin_changelog(en: bool) -> Vec<Value> {
    let entries = [
        ("0.2.5", "v0.2.5", "2026-12-30",
         if en { "Zero-Drift Teardown, Modular AppKit UI & Diagnostics View" } else { "零漂移回滚、模块化 AppKit 界面与可视化网络诊断" },
         if en { "Fixed DNS/static route drift and 15s idle executor exit, removed legacy SwiftUI, added persistent workbench pins/custom shortcuts with native Add sheet, inline Network Diagnostics view, tri-state menu bar icon, and structured failure reporting." }
         else { "根除静态路由与 DNS 键位重叠导致的回滚漂移并实现执行器 15 秒空闲退出，移除旧版 SwiftUI，新增工作台固定槽位与自定义入口持久化、原生「网络诊断」视图、三态菜单栏图标、实时搜索自动展开与结构化失败透传。" }),
        ("0.2.4", "v0.2.4", "2026-11-30",
         if en { "10.6/15 Auto-Renewal, Campus Diagnose & Stdio MCP" } else { "10.6/15 自动续期、网络诊断与原生 MCP" },
         if en { "Supported SZU 10.6.0.0/15 tunnel pool with seamless 560s renewal teardown wait, added `diagnose --json`, `szu-lwxt`, `open-sso --no-open`, global CLI installer, and zero-dependency stdio MCP." }
         else { "支持深大 10.6.0.0/15 新隧道地址池与 560 秒拆路由等待自动续期，新增 `diagnose --json`、`szu-lwxt`、`open-sso --no-open`、全局 CLI 安装与零依赖原生 stdio MCP。" }),
        ("0.2.3", "v0.2.3", "2026-11-16",
         if en { "Settings Version Page & Live Update Check" } else { "偏好设置版本页与实时检查更新" },
         if en { "Added Version & Updates tab in Preferences with asynchronous GitHub Releases checks, decoupled headless worker startup I/O, and removed legacy dead code." }
         else { "偏好设置新增「版本与更新」分页与 GitHub Releases 异步版本检查，拆分 Swift 控制面状态域并解耦无头子进程启动开销，清理历史死代码。" }),
        ("0.2.2", "v0.2.2", "2026-11-09",
         if en { "Native AppKit Workbench & Menu Bar" } else { "原生 AppKit 桌面工作台与菜单栏" },
         if en { "Pure Safe Rust core with native AppKit UI, Dock/Menu Bar shell presence, ? info-tip popovers, and instant utun adoption." }
         else { "采用 Pure Safe Rust 内核与原生 AppKit 液态玻璃界面，支持 Dock/菜单栏常驻模式、? 气泡说明与 utun 秒级接管。" }),
        ("0.2.1", "v0.2.1", "2026-11-08",
         if en { "AI Agent Control Plane & Quick Pins" } else { "本机 AI 控制面与菜单栏快捷槽位" },
         if en { "Added Unix domain socket CLI control plane (status/ensure/open-sso/repair), 4 customizable menu bar pins, and auto-connect queue." }
         else { "新增单实例 Unix socket 代理控制面（status/ensure/open-sso/repair）、4 个菜单栏常用服务槽位与断线自动连网队列。" }),
        ("0.2.0", "v0.2.0", "2026-11-07",
         if en { "Pure-Rust Core & Privileged Helper" } else { "独立零信任数据面与深大 CAS 接入" },
         if en { "Independent SZU CAS browser authentication, securelink:// callback guard, and atomic 133-route utun setup via helper." }
         else { "脱离官方 Electron 进程树，独立完成深大 CAS 浏览器认证、一次性回跳校验与 133 条校内静态路由原子装载。" }),
    ];
    entries.into_iter().map(|(ver, tag, date, title, summary)| {
        let installed = ver == APP_VERSION;
        json!({
            "version": ver, "tag": tag, "date": date, "title": title, "summary": summary,
            "is_installed": installed, "is_remote_new": false,
            "status_badge": if installed { if en { "Current" } else { "当前版本" } } else { "" },
        })
    }).collect()
}

/// Builds the JSON snapshot consumed by `VersionPageView.h` for `Settings -> Version & Updates`.
#[must_use]
pub fn build_version_page_snapshot(vm: &WorkbenchViewModel, en: bool) -> Value {
    let vp = &vm.version_page;
    let is_checking = matches!(vm.sparkle_state, SparkleUpdateState::Checking);
    let sparkle_item = match &vm.sparkle_state { SparkleUpdateState::UpdateAvailable(i) => Some(i), _ => None };
    let remote_new = newer_remote(vp);
    let has_update = !is_checking && (sparkle_item.is_some() || remote_new.is_some());
    let has_error = !is_checking && !has_update && (vp.last_error_zh.is_some() || matches!(vm.sparkle_state, SparkleUpdateState::Failed { .. }));
    let state = if is_checking { "checking" } else if has_update { "update_available" } else if has_error { "failed" } else { "up_to_date" };
    let hm = vp.last_checked_hm.as_deref().unwrap_or("--:--");

    let (status_headline, status_detail, download_url) = if is_checking {
        (
            if en { "Checking GitHub Releases…" } else { "正在检查 GitHub Releases 最新版本…" }.to_string(),
            if en { format!("Querying {GITHUB_REPO_SLUG} over HTTPS (8s timeout)") } else { format!("正在通过 HTTPS 查询公开仓库 {GITHUB_REPO_SLUG}…") },
            vp.download_url_or_releases().to_string(),
        )
    } else if let Some(remote) = remote_new {
        let sz = remote.asset_size_bytes.and_then(format_package_size_mb).map(|s| format!(" ({s})")).unwrap_or_default();
        (
            if en { format!("New version available: v{}{sz}", remote.version) } else { format!("发现新版本 v{}{sz}", remote.version) },
            if en { format!("Published {} · Checked {hm} · Installed v{APP_VERSION}", remote.published_date) }
            else { format!("发布于 {} · 检查于 {hm} · 当前已安装 v{APP_VERSION}", remote.published_date) },
            remote.download_url.clone(),
        )
    } else if let Some(item) = sparkle_item {
        let sz = format_package_size_mb(item.length_bytes).map(|s| format!(" ({s})")).unwrap_or_default();
        (
            if en { format!("New version available: v{}{sz}", item.version) } else { format!("发现新版本 v{}{sz}", item.version) },
            if en { format!("Verified Sparkle appcast · Installed v{APP_VERSION}") } else { format!("已通过 Sparkle 签名校验 · 当前已安装 v{APP_VERSION}") },
            item.download_url.clone(),
        )
    } else if has_error {
        let reason = format_update_status_line(&vm.sparkle_state, vp, en);
        let detail = if vp.last_checked_hm.is_some() { if en { format!("{reason} · Checked {hm}") } else { format!("{reason} · 尝试于 {hm}") } } else { reason };
        (if en { "Update check failed" } else { "检查更新失败" }.to_string(), detail, GITHUB_RELEASES_PAGE_URL.to_string())
    } else {
        let detail = if vp.last_checked_hm.is_some() {
            if en { format!("Last checked {hm} · Source: GitHub Releases") } else { format!("上次检查 {hm} · 更新源 GitHub Releases") }
        } else if vm.sparkle_config.automatic_checks {
            if en { "Auto-check runs after launch · Source: GitHub Releases" } else { "已启用启动后自动检查 · 更新源 GitHub Releases" }.to_string()
        } else {
            if en { "Auto-check disabled · Click Check for Updates anytime" } else { "自动检查已关闭 · 可随时点击右侧按钮手动检查" }.to_string()
        };
        (if en { format!("荔连 is up to date (v{APP_VERSION})") } else { format!("当前已是最新版本（v{APP_VERSION}）") }, detail, GITHUB_RELEASES_PAGE_URL.to_string())
    };

    let mut changelog = Vec::new();
    if let Some(remote) = remote_new {
        changelog.push(json!({
            "version": remote.version, "tag": remote.tag_name, "date": remote.published_date, "title": remote.title,
            "summary": if remote.notes.is_empty() { remote.html_url.clone() } else { remote.notes.clone() },
            "is_installed": false, "is_remote_new": true, "status_badge": if en { "New" } else { "新版本" },
        }));
    }
    changelog.extend(builtin_changelog(en));

    json!({
        "app_name": if en { "SZU SecureLink · 荔连" } else { "荔连 · SZU SecureLink" },
        "version": APP_VERSION, "build": APP_BUILD_NUMBER, "arch": APP_ARCH_LABEL,
        "signing_team": SIGNING_IDENTITY_SHORT, "repo_slug": GITHUB_REPO_SLUG, "releases_url": GITHUB_RELEASES_PAGE_URL,
        "info_tip": if en { "Queries public GitHub Releases (semantic-craft/szu-securelink-lite) over HTTPS without sending campus credentials or logs." }
                    else { "通过 HTTPS 查询公开仓库 semantic-craft/szu-securelink-lite 的 GitHub Releases，不上传校园网账号、配置或隧道日志。" },
        "state": state, "is_checking": is_checking, "has_update": has_update,
        "status_headline": status_headline, "status_detail": status_detail,
        "primary_action_title": if is_checking { if en { "Checking…" } else { "正在检查…" } } else if has_update { if en { "Download Update ↗" } else { "下载更新 ↗" } } else { if en { "Check for Updates" } else { "检查更新" } },
        "download_url": download_url, "changelog": changelog,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_github_release_variants_and_version_page_snapshot() {
        assert_eq!(SettingsTab::from_token("version"), SettingsTab::Version);
        assert_eq!(SettingsTab::from_token("general"), SettingsTab::General);
        assert_eq!(SettingsTab::from_token("other"), SettingsTab::General);

        let same = br#"{"tag_name":"v0.2.2","name":"v0.2.2","draft":false,"prerelease":false,"published_at":"2026-11-09T10:00:00Z","html_url":"https://github.com/semantic-craft/szu-securelink-lite/releases/tag/v0.2.2","body":"Release notes","assets":[{"name":"SZU-SecureLink-v0.2.2-macOS-arm64.zip","size":2936012,"browser_download_url":"https://github.com/semantic-craft/szu-securelink-lite/releases/download/v0.2.2/SZU-SecureLink-v0.2.2-macOS-arm64.zip"}]}"#;
        assert!(matches!(parse_github_latest_release(same, "0.2.2", "12:00"), UpdateCheckResult::UpToDate { remote: Some(_), .. }));

        let newer = br#"{"tag_name":"v0.3.0","name":"v0.3.0","draft":false,"prerelease":false,"published_at":"2026-11-20T08:30:00Z","html_url":"https://github.com/semantic-craft/szu-securelink-lite/releases/tag/v0.3.0","body":"Faster startup\r\nNew version page","assets":[{"name":"SZU-SecureLink-v0.3.0-macOS-arm64.zip","size":3145728,"browser_download_url":"https://github.com/semantic-craft/szu-securelink-lite/releases/download/v0.3.0/SZU-SecureLink-v0.3.0-macOS-arm64.zip"}]}"#;
        let UpdateCheckResult::UpdateAvailable { remote, .. } = parse_github_latest_release(newer, "0.2.2", "12:05") else { panic!("expected UpdateAvailable"); };
        assert_eq!(remote.version, "0.3.0");
        assert_eq!(remote.published_date, "2026-11-20");
        assert_eq!(remote.notes, "Faster startup\nNew version page");

        let pre = br#"{"tag_name":"v0.4.0","prerelease":true,"html_url":"https://github.com/semantic-craft/szu-securelink-lite/releases/tag/v0.4.0"}"#;
        assert!(matches!(parse_github_latest_release(pre, "0.2.2", "12:10"), UpdateCheckResult::UpToDate { remote: None, .. }));

        let evil = br#"{"tag_name":"v0.3.0","html_url":"https://evil.example.com/release"}"#;
        assert!(matches!(parse_github_latest_release(evil, "0.2.2", "12:11"), UpdateCheckResult::Failed { .. }));
        assert!(matches!(parse_github_latest_release(b"{bad", "0.2.2", "12:12"), UpdateCheckResult::Failed { .. }));

        let mut vm = WorkbenchViewModel::new();
        let zh = build_version_page_snapshot(&vm, false);
        assert_eq!(zh["state"], "up_to_date");
        assert_eq!(zh["changelog"][0]["is_installed"], true);
        vm.apply_update_check_result(UpdateCheckResult::UpdateAvailable { checked_at_hm: "12:05".to_string(), remote });
        let en = build_version_page_snapshot(&vm, true);
        assert_eq!(en["state"], "update_available");
        assert_eq!(en["has_update"], true);
        assert_eq!(en["changelog"][0]["is_remote_new"], true);
        assert_eq!(en["changelog"][1]["is_installed"], true);
    }
}
