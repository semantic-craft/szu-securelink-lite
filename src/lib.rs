//! `szu-securelink-rs`: 100% Safe Rust (`#![forbid(unsafe_code)]`) domain core for
//! SZU SecureLink, covering confusion stream framing, TUN window traffic shaping,
//! RFC 1035 DNS wire parsing, control-channel policy classification, IP math,
//! campus SSO & academic library shortcuts, AI agent control socket orchestration,
//! and the native macOS AppKit host state machine (`crates/host-macos`).

#![forbid(unsafe_code)]

mod desktop;
mod network;
mod session;
mod updates;

pub use desktop::{gpui_window, gpui_workbench, host_api, tray_bridge, version_page};
pub use network::{confusion, ctrl, dns, ip_math, shaper};
pub use updates::sparkle;

pub mod agent_control;
pub mod async_util;
pub mod campus_diag;
pub mod mcp_server;
pub mod shortcuts;
pub mod tunnel_actor;
#[cfg(test)]
mod tests;
