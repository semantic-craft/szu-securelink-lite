#![forbid(unsafe_code)]

mod common;

use serde_json::{Value, json};
use std::fs;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use wait_timeout::ChildExt;

const TIMEOUT: Duration = Duration::from_secs(5);

struct McpChild(Child);

impl Drop for McpChild {
    fn drop(&mut self) {
        // Both calls are harmless if wait_timeout already reaped the child.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn read_pipe<'scope>(
    scope: &'scope thread::Scope<'scope, '_>,
    mut pipe: impl Read + Send + 'static,
) -> mpsc::Receiver<io::Result<Vec<u8>>> {
    let (tx, rx) = mpsc::channel();
    scope.spawn(move || {
        let mut bytes = Vec::new();
        let result = pipe.read_to_end(&mut bytes).map(|_| bytes);
        let _ = tx.send(result);
    });
    rx
}

fn run_mcp(input: &[u8], socket: &Path, connection: Option<mpsc::Receiver<()>>) -> Vec<u8> {
    thread::scope(|scope| {
        // Drop the child guard before the scope joins either pipe reader on panic.
        let mut guard = McpChild(
            Command::new(env!("CARGO_BIN_EXE_szu-securelink"))
                .arg("mcp")
                .env("SZU_SECURELINK_CONTROL_SOCKET", socket)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let child = &mut guard.0;
        let stdout = read_pipe(scope, child.stdout.take().unwrap());
        let stderr = read_pipe(scope, child.stderr.take().unwrap());
        child.stdin.take().unwrap().write_all(input).unwrap();
        if let Some(connection) = connection {
            connection
                .recv_timeout(TIMEOUT)
                .expect("MCP did not connect within 5s");
        }
        // EOF alone does not guarantee process exit.
        let status = child
            .wait_timeout(TIMEOUT)
            .unwrap()
            .expect("MCP did not exit within 5s");
        let stderr = stderr
            .recv_timeout(TIMEOUT)
            .expect("MCP stderr did not close")
            .unwrap();
        assert!(
            status.success() && stderr.is_empty(),
            "{status}: {}",
            String::from_utf8_lossy(&stderr)
        );
        stdout
            .recv_timeout(TIMEOUT)
            .expect("MCP stdout did not close")
            .unwrap()
    })
}

#[test]
fn mcp_stdio_negotiates_and_replies_in_the_requests_framing() {
    let init = json!({
        "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "fixture", "version": "1"},
        },
    });
    let notification = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
    let list = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"});
    let bad_args = json!({
        "jsonrpc": "2.0", "id": 3, "method": "tools/call",
        "params": {"name": "campus_open_sso", "arguments": {"shortcut_id": "lwxt", "open_browser": "false"}},
    });
    let ping = json!({"jsonrpc": "2.0", "id": "中文", "method": "ping"}).to_string();
    let input = format!(
        "{init}\n{notification}\n{list}\n{{\n{bad_args}\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{ping}",
        ping.len()
    );
    let stdout = run_mcp(
        input.as_bytes(),
        Path::new("/nonexistent/campus-test.sock"),
        None,
    );
    let mut lines = stdout.splitn(5, |&byte| byte == b'\n');
    let init: Value = serde_json::from_slice(lines.next().unwrap()).unwrap();
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["protocolVersion"], "2024-11-05");
    assert!(init["result"]["capabilities"]["tools"].is_object());
    let list: Value = serde_json::from_slice(lines.next().unwrap()).unwrap();
    let tools = list["result"]["tools"].as_array().unwrap();
    assert_eq!(
        tools
            .iter()
            .map(|tool| tool["name"].as_str().unwrap())
            .collect::<Vec<_>>(),
        [
            "campus_status",
            "campus_ensure",
            "campus_diagnose",
            "campus_shortcuts",
            "campus_open_sso"
        ]
    );
    let parse_error: Value = serde_json::from_slice(lines.next().unwrap()).unwrap();
    assert_eq!(parse_error["error"]["code"], -32700);
    let invalid_params: Value = serde_json::from_slice(lines.next().unwrap()).unwrap();
    assert_eq!(invalid_params["error"]["code"], -32602);
    let framed = lines.next().unwrap();
    let separator = framed
        .windows(4)
        .position(|bytes| bytes == b"\r\n\r\n")
        .unwrap();
    let header = std::str::from_utf8(&framed[..separator]).unwrap();
    let body = &framed[separator + 4..];
    assert_eq!(header, format!("Content-Length: {}", body.len()));
    let pong: Value = serde_json::from_slice(body).unwrap();
    assert_eq!(pong, json!({"jsonrpc": "2.0", "id": "中文", "result": {}}));
}

struct TestDir(PathBuf);

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct CancelAccept<'a> {
    cancelled: &'a AtomicBool,
    socket: &'a Path,
}

impl Drop for CancelAccept<'_> {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        let _ = UnixStream::connect(self.socket);
    }
}

#[test]
fn mcp_open_sso_sends_no_open_by_default_over_control_socket() {
    let dir = TestDir(common::test_dir());
    let socket = dir.0.join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    let cancelled = AtomicBool::new(false);
    let input = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "campus_open_sso", "arguments": {"shortcut_id": "lwxt", "timeout_secs": 5}},
    });
    let (stdout, command) = thread::scope(|scope| {
        let (accepted, connection) = mpsc::channel();
        // Wake accept before the scope joins the fixture, including during unwinding.
        let cancelled = &cancelled;
        let _cancel = CancelAccept {
            cancelled,
            socket: &socket,
        };
        let fixture = scope.spawn(move || {
            let (mut stream, _) = listener.accept().expect("fixture accept failed");
            if cancelled.load(Ordering::Acquire) || accepted.send(()).is_err() {
                return None;
            }
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut command = String::new();
            BufReader::new(&stream).read_line(&mut command).unwrap();
            writeln!(
                stream,
                "{}",
                json!({
                    "ok": true, "action": "open-sso", "connected": true, "phase": "connected",
                    "target_url": "https://ehall.szu.edu.cn/lwxt/sys/homeapp/index.do",
                    "shortcut_id": "szu-lwxt",
                })
            )
            .unwrap();
            Some(command)
        });
        let stdout = run_mcp(format!("{input}\n").as_bytes(), &socket, Some(connection));
        (stdout, fixture.join().unwrap().expect("fixture cancelled"))
    });
    assert_eq!(command, "open-sso szu-lwxt --timeout 5 --no-open\n");

    let response: Value = serde_json::from_slice(&stdout).unwrap();
    let result = &response["result"];
    assert_eq!(result["isError"], false);
    assert_eq!(
        result["structuredContent"]["target_url"],
        "https://ehall.szu.edu.cn/lwxt/sys/homeapp/index.do"
    );
}
