//! Messages shared by the tunnel supervisor, update worker and menu bar.

use crate::ip_math::{parse_ipv4, rejected_for_assignment};

/// Validated metadata for a published release fetched from GitHub Releases.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteReleaseInfo {
    pub version: String,
    pub tag_name: String,
    pub title: String,
    pub published_date: String,
    pub html_url: String,
    pub download_url: String,
    pub asset_size_bytes: Option<u64>,
    pub notes: String,
}

/// Outcome of a GitHub Releases latest-version check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckResult {
    UpToDate { version: String, checked_at_hm: String, remote: Option<RemoteReleaseInfo> },
    UpdateAvailable { checked_at_hm: String, remote: RemoteReleaseInfo },
    Failed { checked_at_hm: String, reason_zh: String, reason_en: String },
}

/// Monotonic session generation token used to discard stale tunnel events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct GenerationId(pub u64);

/// Parsed tunnel activation notice emitted by `executor-engine` or live `utun` probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineActiveNotice {
    /// Active macOS `utun` interface name (e.g. `"utun4"`).
    pub interface: String,
    /// Assigned virtual IPv4 address inside the campus tunnel.
    pub virtual_ipv4: String,
    /// In-tunnel campus DNS server IPv4 address.
    pub dns_server: String,
}

/// Parses `/sbin/ifconfig` output to detect an active SZU campus `utun` tunnel interface.
#[must_use]
pub fn parse_ifconfig_campus_utun(ifconfig_text: &str) -> Option<EngineActiveNotice> {
    parse_campus_link(ifconfig_text).map(|(notice, _)| notice)
}

pub(crate) fn parse_campus_link(ifconfig_text: &str) -> Option<(EngineActiveNotice, Option<&str>)> {
    let mut current_utun: Option<&str> = None;
    for line in ifconfig_text.lines() {
        if !line.starts_with([' ', '\t']) {
            current_utun = line.split(':').next().filter(|name| {
                name.strip_prefix("utun").is_some_and(|d| !d.is_empty() && d.len() <= 4 && d.bytes().all(|b| b.is_ascii_digit()))
            });
            continue;
        }
        let Some(iface) = current_utun else { continue };
        let mut parts = line.split_whitespace();
        if parts.next() == Some("inet")
            && let Some(vip) = parts.next()
            && parse_ipv4(vip).is_some_and(|ip| !rejected_for_assignment(&ip))
        {
            let peer = if parts.next() == Some("-->") { parts.next() } else { None };
            if matches!(peer, Some("1.1.96.1" | "10.6.0.1"))
                || ["1.1.", "192.168.240.", "10.6.", "10.7."].iter().any(|prefix| vip.starts_with(prefix))
            {
                let peer = peer.filter(|value| *value != vip && parse_ipv4(value).is_some_and(|ip| !rejected_for_assignment(&ip)));
                let notice = EngineActiveNotice { interface: iface.to_string(), virtual_ipv4: vip.to_string(), dns_server: "192.168.247.6".to_string() };
                return Some((notice, peer));
            }
        }
    }
    None
}

/// User actions emitted by the top-right macOS Menu Bar dropdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow, OpenSettings, OpenDiagnostics, CheckUpdates, ToggleConnect, Repair, OpenPin(String), ToggleDock, ToggleMenuBar, Quit,
}

impl TrayAction {
    /// Parses a menu item ID or `ACT:...` token into [`TrayAction`].
    #[must_use]
    pub fn parse_line(line: &str) -> Option<Self> {
        let rest = line.trim().strip_prefix("ACT:").unwrap_or_else(|| line.trim());
        match rest {
            "SHOW_WINDOW" => Some(Self::ShowWindow),
            "OPEN_SETTINGS" => Some(Self::OpenSettings),
            "OPEN_DIAGNOSTICS" => Some(Self::OpenDiagnostics),
            "CHECK_UPDATES" => Some(Self::CheckUpdates),
            "TOGGLE_CONNECT" => Some(Self::ToggleConnect),
            "REPAIR" => Some(Self::Repair),
            "TOGGLE_DOCK" => Some(Self::ToggleDock),
            "TOGGLE_MENUBAR" => Some(Self::ToggleMenuBar),
            "QUIT" => Some(Self::Quit),
            _ => rest.strip_prefix("PIN:").filter(|id| !id.is_empty() && id.len() <= 64).map(|id| Self::OpenPin(id.to_string())),
        }
    }
}

/// Bounded failure reported by the tunnel worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelFailure {
    pub code: String,
    pub message: String,
}

/// Events delivered to the desktop session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Tunnel negotiation or self-repair is in progress for `generation`.
    ConnectingPhase { generation: GenerationId, phase: String },
    /// Tunnel `utun` interface became active for `generation`.
    TunnelActive { generation: GenerationId, notice: EngineActiveNotice },
    /// Tunnel session ended or was disconnected for `generation`.
    Disconnected { generation: GenerationId, reason: String },
    FailureDiagnostic { generation: GenerationId, code: String, message: String },
    DiagnosticsFinished(String),
    /// Background GitHub Releases update check completed.
    UpdateCheckFinished(UpdateCheckResult),
    /// User interacted with the top-right macOS Menu Bar status item.
    TrayAction(TrayAction),
}
