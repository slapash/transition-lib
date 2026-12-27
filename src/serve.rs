//! Pure-Rust HTTP/JSON queryable transition service (`trans-state serve`).

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use serde::Deserialize;
use serde_json::{json, Value};

use crate::cli_bind::before_command;
use crate::compose::{project_fields, BeforeRequest, ServiceIndex};
use crate::graphql::{GRAPHQL_SDL, execute_graphql};
use crate::schema::Surface;

const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const IO_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Deserialize)]
struct GraphqlRequest {
    query: String,
    #[serde(default)]
    variables: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct BeforeCommandHttpRequest {
    cmd: String,
    #[serde(default)]
    given: BTreeMap<String, Value>,
    #[serde(default = "default_cmd_depth")]
    depth: usize,
}

fn default_cmd_depth() -> usize {
    1
}

#[derive(Debug, Deserialize)]
struct ResolveRequest {
    #[serde(default)]
    surface: Option<Surface>,
    query: String,
    #[serde(default)]
    app: Option<String>,
}

struct HttpRequest {
    method: String,
    path: String,
    body: Vec<u8>,
}

enum ParseError {
    Empty,
    BadRequest(String),
    Io,
}

pub struct RunningServer {
    addr: SocketAddr,
    shutdown: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl RunningServer {
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts the HTTP/JSON server on a background thread and returns a handle that
/// cleanly shuts down on `stop()` or `Drop`.
pub fn start_server(bind_addr: &str, index: Arc<ServiceIndex>) -> Result<RunningServer, String> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("failed to bind {bind_addr}: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read local_addr: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set nonblocking listener: {e}"))?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_flag = Arc::clone(&shutdown);

    let handle = thread::Builder::new()
        .name("trans-state-http-server".into())
        .spawn(move || serve_loop(listener, index, shutdown_flag))
        .map_err(|e| format!("failed to spawn server thread: {e}"))?;

    Ok(RunningServer {
        addr,
        shutdown,
        handle: Some(handle),
    })
}

/// Runs the HTTP/JSON server on the current thread until the process terminates.
pub fn serve_blocking(bind_addr: &str, index: Arc<ServiceIndex>) -> Result<(), String> {
    let listener = TcpListener::bind(bind_addr)
        .map_err(|e| format!("failed to bind {bind_addr}: {e}"))?;
    for incoming in listener.incoming() {
        let Ok(stream) = incoming else {
            continue;
        };
        handle_connection(stream, &index);
    }
    Ok(())
}

fn serve_loop(listener: TcpListener, index: Arc<ServiceIndex>, shutdown: Arc<AtomicBool>) {
    while !shutdown.load(Ordering::Acquire) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = stream.set_nonblocking(false);
                handle_connection(stream, &index);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
            Err(_) => {
                if shutdown.load(Ordering::Acquire) {
                    break;
                }
                thread::sleep(ACCEPT_POLL_INTERVAL);
            }
        }
    }
}

fn handle_connection(mut stream: TcpStream, index: &ServiceIndex) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));

    match read_http_request(&mut stream) {
        Ok(req) => {
            let (status, reason, body) = route_request(index, &req);
            let _ = write_json_response(&mut stream, status, reason, &body);
        }
        Err(ParseError::Empty) | Err(ParseError::Io) => {}
        Err(ParseError::BadRequest(msg)) => {
            let _ = write_json_response(&mut stream, 400, "Bad Request", &json!({ "error": msg }));
        }
    }
}

fn read_http_request(stream: &mut TcpStream) -> Result<HttpRequest, ParseError> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).map_err(|_| ParseError::Io)?;
    if n == 0 {
        return Err(ParseError::Empty);
    }

    let trimmed = request_line.trim_end_matches(['\r', '\n']);
    if trimmed.is_empty() {
        return Err(ParseError::Empty);
    }

    let mut parts = trimmed.split_whitespace();
    let Some(method) = parts.next() else {
        return Err(ParseError::BadRequest("missing HTTP method".into()));
    };
    let Some(target) = parts.next() else {
        return Err(ParseError::BadRequest("missing request target".into()));
    };
    let path = target.split('?').next().unwrap_or(target).to_string();

    let mut headers = BTreeMap::new();
    loop {
        let mut line = String::new();
        let bytes = reader.read_line(&mut line).map_err(|_| ParseError::Io)?;
        if bytes == 0 {
            break;
        }
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() {
            break;
        }
        if let Some((name, val)) = line.split_once(':') {
            headers.insert(name.trim().to_ascii_lowercase(), val.trim().to_string());
        } else {
            return Err(ParseError::BadRequest(format!("malformed header: {line}")));
        }
    }

    let content_length = match headers.get("content-length") {
        Some(raw) => {
            let len = raw
                .parse::<usize>()
                .map_err(|_| ParseError::BadRequest(format!("invalid Content-Length: {raw}")))?;
            if len > MAX_BODY_BYTES {
                return Err(ParseError::BadRequest(format!(
                    "request body exceeds limit ({len} > {MAX_BODY_BYTES})"
                )));
            }
            len
        }
        None => 0,
    };

    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        reader
            .read_exact(&mut body)
            .map_err(|e| ParseError::BadRequest(format!("incomplete request body: {e}")))?;
    }

    Ok(HttpRequest {
        method: method.to_string(),
        path,
        body,
    })
}

fn route_request(index: &ServiceIndex, req: &HttpRequest) -> (u16, &'static str, Value) {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => (
            200,
            "OK",
            json!({
                "ok": true,
                "apps": index.list_apps().len(),
            }),
        ),
        ("GET", "/v1/apps") => (
            200,
            "OK",
            json!({
                "apps": index.list_apps(),
            }),
        ),
        ("POST", "/v1/resolve") => match serde_json::from_slice::<ResolveRequest>(&req.body) {
            Ok(parsed) => {
                let matches = index.resolve(parsed.surface, &parsed.query, parsed.app.as_deref());
                (200, "OK", json!({ "matches": matches }))
            }
            Err(e) => (
                400,
                "Bad Request",
                json!({ "error": format!("invalid JSON: {e}") }),
            ),
        },
        ("POST", "/graphql") => match serde_json::from_slice::<GraphqlRequest>(&req.body) {
            Ok(parsed) => {
                let result = execute_graphql(index, &parsed.query, parsed.variables.as_ref());
                (200, "OK", result)
            }
            Err(e) => (
                400,
                "Bad Request",
                json!({ "errors": [{ "message": format!("invalid GraphQL JSON payload: {e}") }] }),
            ),
        },
        ("GET", "/graphql/sdl") => (200, "OK", json!({ "sdl": GRAPHQL_SDL })),
        ("POST", "/v1/before-command") => {
            match serde_json::from_slice::<BeforeCommandHttpRequest>(&req.body) {
                Ok(parsed) => {
                    let res = before_command(index, &parsed.cmd, &parsed.given, parsed.depth);
                    (200, "OK", serde_json::to_value(&res).unwrap_or(Value::Null))
                }
                Err(e) => (
                    400,
                    "Bad Request",
                    json!({ "error": format!("invalid JSON: {e}") }),
                ),
            }
        }
        ("POST", "/v1/before") => match serde_json::from_slice::<BeforeRequest>(&req.body) {
            Ok(parsed) => {
                let composed = index.before_composed(&parsed);
                let payload = project_fields(&composed, parsed.fields.as_deref());
                (200, "OK", payload)
            }
            Err(e) => (
                400,
                "Bad Request",
                json!({ "error": format!("invalid JSON: {e}") }),
            ),
        },
        _ => (404, "Not Found", json!({ "error": "not_found" })),
    }
}

fn write_json_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    body: &Value,
) -> std::io::Result<()> {
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        payload.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(&payload)?;
    stream.flush()
}
