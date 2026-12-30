//! Native macOS AppKit window controller state & session coordinator (`#![forbid(unsafe_code)]`).
//!
//! Owns the pure-Rust [`WorkbenchWindow`] state machine (`WorkbenchViewModel`, `TunnelHandle`,
//! `MenuBarBridge`, and monotone `GenerationId`) while delegating view presentation to the
//! native macOS AppKit host (`crates/host-macos` + `platforms/macos/src/SecureLinkNativeApp.mm`)
//! via the versioned JSON envelope contract in [`crate::host_api`].

#![forbid(unsafe_code)]

use crate::gpui_workbench::{
    ConnectionStatus, ShortcutLaunchOutcome, WorkbenchRoute, WorkbenchViewModel,
};
use crate::session::TunnelFailure;
use crate::tray_bridge::{MenuBarBridge, TrayAction};
use crate::tunnel_actor::{GenerationId, SessionCommand, SessionEvent, TunnelHandle};
use super::version_state::SettingsTab;

/// Campus network user guide URL opened from the workbench and settings footer.
pub const GUIDE_URL: &str = "https://www1.szu.edu.cn/nc/view.asp?id=631";

/// Stateful desktop workbench controller backed by [`WorkbenchViewModel`] and [`TunnelHandle`].
pub struct WorkbenchWindow {
    /// Underlying pure-Rust workbench state machine.
    pub vm: WorkbenchViewModel,
    /// Handle to the background Zero-Trust tunnel supervisor actor.
    pub actor: TunnelHandle,
    /// Bridge to the top-right macOS Menu Bar status item (`NSStatusItem`).
    pub tray_bridge: MenuBarBridge,
    /// Highest session generation applied to `vm`.
    pub generation: GenerationId,
    /// Whether the collapsible raw network details (`utun4`, IPv4, DNS, routes) are expanded.
    pub show_network_details: bool,
}

impl WorkbenchWindow {
    /// Creates a new [`WorkbenchWindow`] bound to `actor`.
    #[must_use]
    pub fn new(actor: TunnelHandle) -> Self {
        Self::with_view_model(actor, WorkbenchViewModel::new())
    }

    /// Creates a new [`WorkbenchWindow`] bound to `actor` and `tray_bridge`.
    #[must_use]
    pub fn with_bridge(actor: TunnelHandle, tray_bridge: MenuBarBridge) -> Self {
        Self { tray_bridge, ..Self::new(actor) }
    }

    pub fn with_view_model(actor: TunnelHandle, vm: WorkbenchViewModel) -> Self {
        Self {
            vm,
            actor,
            tray_bridge: MenuBarBridge::default(),
            generation: GenerationId(0),
            show_network_details: false,
        }
    }

    /// Applies a [`SessionEvent`] from the tunnel supervisor if its generation is current.
    pub fn apply_session_event(&mut self, event: SessionEvent) {
        match event {
            SessionEvent::ConnectingPhase { generation, phase }
                if generation > self.generation
                    || (generation == self.generation
                        && matches!(self.vm.status, ConnectionStatus::Connecting { .. })) =>
            {
                if generation > self.generation {
                    self.vm.last_error = None;
                }
                self.generation = generation;
                self.vm.status = ConnectionStatus::Connecting { phase };
            }
            SessionEvent::FailureDiagnostic { generation, code, message } if generation >= self.generation => {
                self.generation = generation;
                self.vm.last_error = Some(TunnelFailure { code, message });
            }
            SessionEvent::DiagnosticsFinished(json) => {
                self.vm.diagnostics_running = false;
                self.vm.diagnostics_json = Some(json);
            }
            SessionEvent::TunnelActive { generation, notice } => {
                self.generation = self.generation.max(generation);
                self.vm.set_connected(&notice.interface, &notice.virtual_ipv4);
                if let Some(url) = self.vm.last_opened_url.take() {
                    self.actor.send(SessionCommand::OpenBrowserUrl(url));
                }
            }
            SessionEvent::Disconnected { generation, .. } if generation >= self.generation => {
                self.generation = generation;
                self.vm.status = ConnectionStatus::Disconnected;
            }
            SessionEvent::UpdateCheckFinished(res) => {
                self.vm.apply_update_check_result(res);
            }
            SessionEvent::TrayAction(action) => match action {
                TrayAction::ToggleConnect => {
                    self.actor.send(SessionCommand::ToggleConnect);
                }
                TrayAction::Repair => {
                    self.actor.send(SessionCommand::Repair);
                }
                TrayAction::OpenPin(id) => self.on_shortcut_clicked(&id),
                TrayAction::OpenSettings => {
                    self.vm.route = WorkbenchRoute::Settings;
                }
                TrayAction::OpenDiagnostics => {
                    self.vm.route = WorkbenchRoute::Diagnostics;
                    self.trigger_diagnostics();
                }
                TrayAction::CheckUpdates => {
                    self.vm.route = WorkbenchRoute::Settings;
                    self.vm.version_page.tab = SettingsTab::Version;
                    self.trigger_update_check();
                }
                TrayAction::ToggleDock => {
                    self.vm.shell_presence = self.vm.shell_presence.toggle_dock();
                    self.vm.save_preferences();
                }
                TrayAction::ToggleMenuBar => {
                    self.vm.shell_presence = self.vm.shell_presence.toggle_menu_bar();
                    self.vm.save_preferences();
                }
                TrayAction::ShowWindow => {
                    self.vm.route = WorkbenchRoute::Workbench;
                }
                TrayAction::Quit => {}
            },
            _ => {}
        }
        self.tray_bridge.sync_from_vm(&self.vm);
    }

    pub(super) fn trigger_diagnostics(&mut self) {
        if !self.vm.diagnostics_running {
            self.vm.diagnostics_running = self.actor.send(SessionCommand::RunDiagnostics);
        }
    }

    /// Starts an asynchronous GitHub Releases update check if none is currently running.
    pub fn trigger_update_check(&mut self) {
        if self.vm.begin_update_check() {
            self.actor.send(SessionCommand::CheckForUpdates);
            self.tray_bridge.sync_from_vm(&self.vm);
        }
    }

    /// Handles clicking a campus shortcut card or menu-bar pin.
    pub fn on_shortcut_clicked(&mut self, id: &str) {
        let already_connecting = matches!(self.vm.status, ConnectionStatus::Connecting { .. });
        if let Some(outcome) = self.vm.activate_shortcut(id) {
            match outcome {
                ShortcutLaunchOutcome::OpenedImmediately(url) => {
                    self.actor.send(SessionCommand::OpenBrowserUrl(url));
                }
                ShortcutLaunchOutcome::QueuedAfterConnect { .. } if !already_connecting => {
                    let resolve_domains = self.vm.in_tunnel_resolve_domains();
                    self.actor.send(SessionCommand::Connect { resolve_domains });
                }
                ShortcutLaunchOutcome::QueuedAfterConnect { .. } => {}
            }
            self.tray_bridge.sync_from_vm(&self.vm);
        }
    }
}
