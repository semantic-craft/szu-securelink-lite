//! Messages shared by the tunnel supervisor, update worker and menu bar.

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

/// User actions emitted by the top-right macOS Menu Bar dropdown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow, OpenSettings, CheckUpdates, ToggleConnect, Repair, OpenPin(String), ToggleDock, ToggleMenuBar, Quit,
}

impl TrayAction {
    /// Parses a menu item ID or `ACT:...` token into [`TrayAction`].
    #[must_use]
    pub fn parse_line(line: &str) -> Option<Self> {
        let rest = line.trim().strip_prefix("ACT:").unwrap_or_else(|| line.trim());
        match rest {
            "SHOW_WINDOW" => Some(Self::ShowWindow),
            "OPEN_SETTINGS" => Some(Self::OpenSettings),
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

/// Events delivered to the desktop session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionEvent {
    /// Tunnel negotiation or self-repair is in progress for `generation`.
    ConnectingPhase { generation: GenerationId, phase: String },
    /// Tunnel `utun` interface became active for `generation`.
    TunnelActive { generation: GenerationId, notice: EngineActiveNotice },
    /// Tunnel session ended or was disconnected for `generation`.
    Disconnected { generation: GenerationId, reason: String },
    /// Background GitHub Releases update check completed.
    UpdateCheckFinished(UpdateCheckResult),
    /// User interacted with the top-right macOS Menu Bar status item.
    TrayAction(TrayAction),
}
