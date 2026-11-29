#![forbid(unsafe_code)]

use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn run_mcp(input: &[u8], socket: &Path) -> Vec<u8> {
    let mut child = Command::new(env!("CARGO_BIN_EXE_szu-securelink"))
        .arg("mcp")
        .env("SZU_SECURELINK_CONTROL_SOCKET", socket)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    output.stdout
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
    let stdout = run_mcp(input.as_bytes(), Path::new("/nonexistent/campus-test.sock"));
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

#[test]
fn mcp_open_sso_sends_no_open_by_default_over_control_socket() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("szu-sl-mcp-{nanos}"));
    fs::create_dir(&dir).unwrap();
    let socket = dir.join("control.sock");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let fixture = thread::spawn(move || {
        let start = Instant::now();
        let mut stream = loop {
            match listener.accept() {
                Ok((stream, _)) => break stream,
                Err(error)
                    if error.kind() == std::io::ErrorKind::WouldBlock
                        && start.elapsed() < Duration::from_secs(5) =>
                {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(error) => panic!("fixture accept failed: {error}"),
            }
        };
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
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
        command
    });
    let input = json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/call",
        "params": {"name": "campus_open_sso", "arguments": {"shortcut_id": "lwxt", "timeout_secs": 5}},
    });
    let stdout = run_mcp(format!("{input}\n").as_bytes(), &socket);
    let command = fixture.join();
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(
        command.unwrap(),
        "open-sso szu-lwxt --timeout 5 --no-open\n"
    );

    let response: Value = serde_json::from_slice(&stdout).unwrap();
    let result = &response["result"];
    assert_eq!(result["isError"], false);
    assert_eq!(
        result["structuredContent"]["target_url"],
        "https://ehall.szu.edu.cn/lwxt/sys/homeapp/index.do"
    );
}
