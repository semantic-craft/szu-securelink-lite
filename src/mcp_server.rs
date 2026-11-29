#![forbid(unsafe_code)]

use crate::agent_control::{ControlCommand, execute_cli_command, resolve_shortcut_target};
use crate::campus_diag::CampusNetworkDiagnostic;
use serde_json::{Map, Value, json};
use std::io::{self, BufRead, Read, Write};

const PROTOCOL_VERSIONS: [&str; 4] = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const MESSAGE_LIMIT: usize = 1024 * 1024;
const HEADER_LIMIT: usize = 8 * 1024;
const MAX_TIMEOUT_SECS: u64 = 60;

#[derive(Clone, Copy)]
enum Framing {
    Line,
    ContentLength,
}

pub fn run_stdio() -> io::Result<()> {
    let mut stdin = io::stdin().lock();
    let mut stdout = io::stdout().lock();
    while let Some((framing, payload)) = read_message(&mut stdin)? {
        let response = match serde_json::from_slice(&payload) {
            Ok(request) => dispatch(&request),
            Err(_) => Some(RpcError(-32700, "Parse error").response(&Value::Null)),
        };
        if let Some(response) = response {
            let body = response.to_string();
            match framing {
                Framing::Line => writeln!(stdout, "{body}")?,
                Framing::ContentLength => {
                    write!(stdout, "Content-Length: {}\r\n\r\n{body}", body.len())?;
                }
            }
            stdout.flush()?;
        }
    }
    Ok(())
}

fn read_message(input: &mut impl BufRead) -> io::Result<Option<(Framing, Vec<u8>)>> {
    let mut line = Vec::new();
    loop {
        if input
            .take(MESSAGE_LIMIT as u64 + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Ok(None);
        }
        if line.len() > MESSAGE_LIMIT {
            return Err(invalid_data("MCP message exceeds size limit"));
        }
        if !line.trim_ascii().is_empty() {
            break;
        }
        line.clear();
    }
    let header = line.split(|&byte| byte == b':').next().unwrap_or_default();
    if header.eq_ignore_ascii_case(b"Content-Length")
        || header.eq_ignore_ascii_case(b"Content-Type")
    {
        let length = read_content_length(input, line)?;
        let mut body = vec![0; length];
        input.read_exact(&mut body)?;
        Ok(Some((Framing::ContentLength, body)))
    } else {
        Ok(Some((Framing::Line, line)))
    }
}

fn read_content_length(input: &mut impl BufRead, mut line: Vec<u8>) -> io::Result<usize> {
    let mut length = None;
    let mut remaining = HEADER_LIMIT;
    loop {
        remaining = remaining
            .checked_sub(line.len())
            .ok_or_else(|| invalid_data("MCP headers exceed size limit"))?;
        let header = std::str::from_utf8(line.trim_ascii())
            .map_err(|_| invalid_data("Invalid MCP header"))?;
        if header.is_empty() {
            return length.ok_or_else(|| invalid_data("Missing Content-Length"));
        }
        let (name, value) = header
            .split_once(':')
            .ok_or_else(|| invalid_data("Invalid MCP header"))?;
        if name.eq_ignore_ascii_case("Content-Length") {
            if length.is_some() {
                return Err(invalid_data("Duplicate Content-Length"));
            }
            length = Some(
                value
                    .trim()
                    .parse::<usize>()
                    .ok()
                    .filter(|&size| size <= MESSAGE_LIMIT)
                    .ok_or_else(|| invalid_data("Invalid MCP Content-Length"))?,
            );
        }
        line.clear();
        if input
            .take(remaining as u64 + 1)
            .read_until(b'\n', &mut line)?
            == 0
        {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "Incomplete MCP headers",
            ));
        }
    }
}

fn invalid_data(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

struct RpcError(i32, &'static str);

impl RpcError {
    fn response(&self, id: &Value) -> Value {
        json!({"jsonrpc": "2.0", "id": id, "error": {"code": self.0, "message": self.1}})
    }
}

const INVALID_PARAMS: RpcError = RpcError(-32602, "Invalid params");

fn dispatch(request: &Value) -> Option<Value> {
    let id = request.get("id");
    let method = request.get("method").and_then(Value::as_str);
    let valid_id = id.filter(|id| id.is_string() || id.is_i64() || id.is_u64());
    if request["jsonrpc"] != "2.0" || method.is_none() || (id.is_some() && valid_id.is_none()) {
        return Some(
            RpcError(-32600, "Invalid Request").response(valid_id.unwrap_or(&Value::Null)),
        );
    }
    let id = valid_id?;
    let result = match method? {
        "initialize" => initialize(&request["params"]),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({"tools": tools()})),
        "tools/call" => call_tool(&request["params"]),
        _ => Err(RpcError(-32601, "Method not found")),
    };
    Some(match result {
        Ok(result) => json!({"jsonrpc": "2.0", "id": id, "result": result}),
        Err(error) => error.response(id),
    })
}

fn initialize(params: &Value) -> Result<Value, RpcError> {
    let requested = params["protocolVersion"].as_str().ok_or(INVALID_PARAMS)?;
    let version = if PROTOCOL_VERSIONS.contains(&requested) {
        requested
    } else {
        PROTOCOL_VERSIONS[0]
    };
    Ok(json!({
        "protocolVersion": version,
        "capabilities": {"tools": {}},
        "serverInfo": {"name": "szu-securelink", "version": env!("CARGO_PKG_VERSION")},
    }))
}

fn tools() -> Value {
    let no_args = json!({"type": "object", "additionalProperties": false});
    let timeout = json!({
        "type": "integer", "minimum": 1, "maximum": MAX_TIMEOUT_SECS, "default": 20,
    });
    json!([
        {
            "name": "campus_status",
            "description": "Read the SZU campus tunnel status.",
            "inputSchema": no_args,
            "annotations": {"readOnlyHint": true},
        },
        {
            "name": "campus_ensure",
            "description": "Ensure the campus tunnel is ready. When disconnected, this may start interactive CAS sign-in.",
            "inputSchema": {
                "type": "object", "additionalProperties": false,
                "properties": {"timeout_secs": timeout},
            },
        },
        {
            "name": "campus_diagnose",
            "description": "Read local campus DNS, route, and proxy diagnostics.",
            "inputSchema": no_args,
            "annotations": {"readOnlyHint": true},
        },
        {
            "name": "campus_shortcuts",
            "description": "List built-in campus SSO shortcuts.",
            "inputSchema": no_args,
            "annotations": {"readOnlyHint": true},
        },
        {
            "name": "campus_open_sso",
            "description": "Ensure the campus tunnel and return a shortcut URL. Open the target in the system browser only when requested. Connecting may start interactive CAS sign-in.",
            "inputSchema": {
                "type": "object", "additionalProperties": false, "required": ["shortcut_id"],
                "properties": {
                    "shortcut_id": {"type": "string", "minLength": 1},
                    "timeout_secs": timeout,
                    "open_browser": {"type": "boolean", "default": false},
                },
            },
        },
    ])
}

fn call_tool(params: &Value) -> Result<Value, RpcError> {
    let name = params["name"].as_str().ok_or(INVALID_PARAMS)?;
    let empty = Map::new();
    let args = match params.get("arguments") {
        Some(value) => value.as_object().ok_or(INVALID_PARAMS)?,
        None => &empty,
    };
    let command = match name {
        "campus_status" if args.is_empty() => ControlCommand::Status,
        "campus_shortcuts" if args.is_empty() => ControlCommand::Shortcuts,
        "campus_diagnose" if args.is_empty() => {
            return Ok(tool_result(
                CampusNetworkDiagnostic::collect().to_json(),
                false,
            ));
        }
        "campus_ensure" if args.keys().all(|key| key == "timeout_secs") => ControlCommand::Ensure {
            timeout_secs: timeout_secs(args)?,
        },
        "campus_open_sso"
            if args.keys().all(|key| {
                matches!(
                    key.as_str(),
                    "shortcut_id" | "timeout_secs" | "open_browser"
                )
            }) =>
        {
            let id = args
                .get("shortcut_id")
                .and_then(Value::as_str)
                .filter(|id| !id.trim().is_empty() && !id.contains(char::is_control))
                .ok_or(INVALID_PARAMS)?;
            let (shortcut_id, _) =
                resolve_shortcut_target(id).ok_or(RpcError(-32602, "Unknown shortcut"))?;
            let open_browser = match args.get("open_browser") {
                Some(value) => value.as_bool().ok_or(INVALID_PARAMS)?,
                None => false,
            };
            ControlCommand::OpenSso {
                shortcut_id,
                timeout_secs: timeout_secs(args)?,
                open_browser,
            }
        }
        _ => return Err(INVALID_PARAMS),
    };
    let (code, body) = execute_cli_command(command, true);
    let result =
        serde_json::from_str(&body).map_err(|_| RpcError(-32603, "Invalid CLI response"))?;
    Ok(tool_result(result, code != 0))
}

fn timeout_secs(args: &Map<String, Value>) -> Result<u64, RpcError> {
    match args.get("timeout_secs") {
        None => Ok(20),
        Some(value) => value
            .as_u64()
            .filter(|timeout| (1..=MAX_TIMEOUT_SECS).contains(timeout))
            .ok_or(INVALID_PARAMS),
    }
}

fn tool_result(result: Value, is_error: bool) -> Value {
    json!({
        "content": [{"type": "text", "text": result.to_string()}],
        "structuredContent": result,
        "isError": is_error,
    })
}
