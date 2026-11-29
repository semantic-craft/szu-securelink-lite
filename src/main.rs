//! Native macOS AppKit desktop entry point (`crates/host-macos` + `SecureLinkNativeApp.mm`)
//! and local CLI control plane for `szu-securelink`.

#![forbid(unsafe_code)]

use std::env;
use std::process::exit;
use szu_securelink_rs::agent_control::{
    CliInvocation, ControlCommand, default_control_socket_path, default_gui_lock_path,
    execute_cli_command, parse_cli_args, send_socket_request, spawn_control_daemon,
    try_acquire_gui_instance_lock_at,
};
use szu_securelink_rs::campus_diag::CampusNetworkDiagnostic;
use szu_securelink_rs::gpui_window::run_desktop_app;
use szu_securelink_rs::tunnel_actor::{TunnelActor, TunnelConfig};

fn main() {
    let args: Vec<String> = env::args().collect();

    match parse_cli_args(&args[1..]) {
        Ok(CliInvocation::Gui) => {
            let _gui_lock = match try_acquire_gui_instance_lock_at(&default_gui_lock_path()) {
                Ok(Some(guard)) => Some(guard),
                Ok(None) => {
                    let _ = szu_host_macos::activate_existing_instance();
                    return;
                }
                Err(_) => None,
            };
            if szu_host_macos::activate_existing_instance() {
                return;
            }
            let (handle, events) = TunnelActor::spawn(TunnelConfig::from_bundle_env());
            let events = spawn_control_daemon(handle.clone(), events);
            run_desktop_app(handle, events);
        }
        Ok(CliInvocation::Callback { raw_url }) => {
            let cmd = ControlCommand::Callback { raw_url };
            if send_socket_request(&default_control_socket_path(), &cmd).is_err() {
                let (code, _) = execute_cli_command(cmd, false);
                exit(code);
            }
        }
        Ok(CliInvocation::Cli { command, json }) => {
            let (code, out) = execute_cli_command(command, json);
            println!("{out}");
            exit(code);
        }
        Ok(CliInvocation::Diagnose { json }) => {
            let diagnostic = CampusNetworkDiagnostic::collect();
            if json {
                println!("{}", diagnostic.to_json());
            } else {
                for line in diagnostic
                    .warnings
                    .iter()
                    .map(String::as_str)
                    .chain(diagnostic.hints)
                {
                    println!("{line}");
                }
            }
            exit(i32::from(!diagnostic.network_ok));
        }
        Ok(CliInvocation::Mcp) => {
            if let Err(error) = szu_securelink_rs::mcp_server::run_stdio() {
                eprintln!("MCP stdio: {error}");
                exit(1);
            }
        }
        Err(err) => {
            eprintln!("{err}");
            exit(2);
        }
    }
}
