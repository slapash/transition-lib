//! Zero-dependency pure-Rust stdio MCP (Model Context Protocol) JSON-RPC 2.0 server
//! (`trans-state mcp`).

use std::collections::BTreeMap;
use std::io::{self, BufRead, Write};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::audit::{audit_library, format_audit_sarif, format_audit_text};
use crate::cli_bind::before_command;
use crate::compose::ServiceIndex;
use crate::extract_repo_with_registry;
use crate::frontend::{FileLimit, FrontendRegistry, MAX_FILE_BYTES};
use crate::graph::{
    build_transition_graph, format_graph_dot, format_graph_json, format_graph_mermaid,
};
use crate::schema::{SIZE_LIMIT_KIND, TransitionLibrary};

const MCP_PROTOCOL_VERSION: &str = "2024-11-05";

fn jsonrpc_result(id: Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result
    })
}

fn jsonrpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": code,
            "message": message.into()
        }
    })
}

fn tool_ok(text: String) -> Value {
    json!({
        "content": [{ "type": "text", "text": text }],
        "isError": false
    })
}

fn tool_ok_with_followup(text: String, followup: Option<String>) -> Value {
    let mut content = vec![json!({ "type": "text", "text": text })];
    if let Some(msg) = followup {
        content.push(json!({ "type": "text", "text": msg }));
    }
    json!({
        "content": content,
        "isError": false
    })
}

fn tool_err(message: impl Into<String>) -> Value {
    json!({
        "content": [{ "type": "text", "text": message.into() }],
        "isError": true
    })
}

fn tools_list_result() -> Value {
    json!({
        "tools": [
            {
                "name": "trans_state_audit",
                "description": "Extract a repository statically and run deterministic security, atomicity, IPC, and shared-state transition audit rules.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "repo": {
                            "type": "string",
                            "description": "Path to the repository or directory to audit."
                        },
                        "frontend": {
                            "type": "string",
                            "description": "Optional explicit language frontend ID (defaults to all matching frontends)."
                        },
                        "format": {
                            "type": "string",
                            "enum": ["json", "text", "sarif"],
                            "default": "json",
                            "description": "Output format: json, text, or sarif."
                        },
                        "max_file_bytes": {
                            "type": "string",
                            "description": "Optional GUI/JS source size limit in bytes (integer string like '1048576' or 'max' for 16 MiB; default 524288)."
                        },
                        "include_oversized": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional list of repo-relative file paths to allow up to 16 MiB while keeping the default size limit for all other files."
                        }
                    },
                    "required": ["repo"]
                }
            },
            {
                "name": "trans_state_graph",
                "description": "Extract a repository statically and build its Action <-> State transition graph, spaghetti score, and refactor suggestions.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "repo": {
                            "type": "string",
                            "description": "Path to the repository or directory to graph."
                        },
                        "frontend": {
                            "type": "string",
                            "description": "Optional explicit language frontend ID (defaults to all matching frontends)."
                        },
                        "format": {
                            "type": "string",
                            "enum": ["json", "mermaid", "dot"],
                            "default": "json",
                            "description": "Output format: json, mermaid, or dot."
                        },
                        "max_file_bytes": {
                            "type": "string",
                            "description": "Optional GUI/JS source size limit in bytes (integer string like '1048576' or 'max' for 16 MiB; default 524288)."
                        },
                        "include_oversized": {
                            "type": "array",
                            "items": { "type": "string" },
                            "description": "Optional list of repo-relative file paths to allow up to 16 MiB while keeping the default size limit for all other files."
                        }
                    },
                    "required": ["repo"]
                }
            },
            {
                "name": "trans_state_before_command",
                "description": "Parse a concrete CLI command (e.g. `ffmpeg -y -i in.mp4 out.mp4`) and predict its state transition before running it.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "cmd": {
                            "type": "string",
                            "description": "Shell/CLI command string to analyze."
                        },
                        "dir": {
                            "type": "string",
                            "description": "Optional directory of pre-extracted `*.transitions.json` manifests."
                        },
                        "given": {
                            "type": "object",
                            "description": "Optional known precondition flags/facts as a JSON object.",
                            "additionalProperties": true
                        }
                    },
                    "required": ["cmd"]
                }
            },
            {
                "name": "trans_state_frontends",
                "description": "List all registered swappable static-analysis language frontends.",
                "inputSchema": {
                    "type": "object",
                    "properties": {}
                }
            }
        ]
    })
}

fn parse_mcp_file_limit(args: &Value) -> Result<Option<FileLimit>, String> {
    match args.get("max_file_bytes") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => s.parse::<FileLimit>().map(Some),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| "invalid max_file_bytes: expected positive integer or 'max'".to_string())
            .and_then(|v| v.to_string().parse::<FileLimit>())
            .map(Some),
        Some(_) => Err("invalid max_file_bytes: expected integer or 'max'".to_string()),
    }
}

fn parse_mcp_include_oversized(args: &Value) -> Result<Vec<PathBuf>, String> {
    match args.get("include_oversized") {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err("invalid include_oversized: expected an array of relative path strings".to_string());
                };
                out.push(PathBuf::from(s));
            }
            Ok(out)
        }
        Some(_) => Err("invalid include_oversized: expected an array of relative path strings".to_string()),
    }
}

fn oversized_retry_followup(
    tool_name: &str,
    repo: &str,
    frontend: Option<&str>,
    format: &str,
    lib: &TransitionLibrary,
) -> Option<String> {
    let mut eligible: Vec<(&str, u64)> = Vec::new();
    let mut too_large: Vec<(&str, u64)> = Vec::new();
    for nm in &lib.not_mapped {
        if nm.kind != SIZE_LIMIT_KIND {
            continue;
        }
        // Parse byte size from "Skipped during GUI/JS discovery: <N> bytes (limit: <L> bytes)"
        let bytes = nm
            .reason
            .split_once(": ")
            .and_then(|(_, rest)| rest.split_whitespace().next())
            .and_then(|n| n.parse::<u64>().ok())
            .unwrap_or(0);
        if bytes > MAX_FILE_BYTES {
            too_large.push((nm.selector.as_str(), bytes));
        } else {
            eligible.push((nm.selector.as_str(), bytes));
        }
    }
    if eligible.is_empty() {
        return None;
    }
    let max_mib = MAX_FILE_BYTES / (1024 * 1024);
    let paths: Vec<&str> = eligible.iter().map(|(p, _)| *p).collect();
    let mut retry_args = json!({
        "repo": repo,
        "format": format,
        "include_oversized": paths,
    });
    if let Some(fe) = frontend {
        retry_args["frontend"] = json!(fe);
    }
    let mut msg = format!(
        "Coverage notice: {} file(s) were skipped because they exceeded the file size limit (eligible for retry up to {max_mib} MiB):\n",
        eligible.len()
    );
    for (p, bytes) in &eligible {
        msg.push_str(&format!("  - {p} ({bytes} bytes)\n"));
    }
    for (p, bytes) in &too_large {
        msg.push_str(&format!(
            "  - {p} ({bytes} bytes; exceeds {max_mib} MiB hard maximum)\n"
        ));
    }
    msg.push_str(&format!(
        "\nAsk the user whether to rerun with ONLY these skipped file(s) raised to {max_mib} MiB (keeping the default limit on all other files) by calling `{tool_name}` with:\n{}",
        serde_json::to_string(&retry_args).unwrap_or_default()
    ));
    Some(msg)
}

fn call_tool(name: &str, args: &Value, registry: &FrontendRegistry) -> Value {
    match name {
        "trans_state_audit" => {
            let Some(repo) = args.get("repo").and_then(Value::as_str) else {
                return tool_err("missing required string argument: repo");
            };
            let frontend = args.get("frontend").and_then(Value::as_str);
            let format = args.get("format").and_then(Value::as_str).unwrap_or("json");
            let limit = match parse_mcp_file_limit(args) {
                Ok(v) => v,
                Err(e) => return tool_err(e),
            };
            let include_oversized = match parse_mcp_include_oversized(args) {
                Ok(v) => v,
                Err(e) => return tool_err(e),
            };
            let custom_reg = if limit.is_some() || !include_oversized.is_empty() {
                let mut r = FrontendRegistry::default();
                if let Some(lim) = limit {
                    r.set_file_limit(lim);
                }
                if !include_oversized.is_empty() {
                    r.set_allow_oversized(include_oversized);
                }
                Some(r)
            } else {
                None
            };
            let active_registry = custom_reg.as_ref().unwrap_or(registry);
            let lib =
                match extract_repo_with_registry(active_registry, Path::new(repo), frontend, None) {
                    Ok(lib) => lib,
                    Err(e) => return tool_err(format!("failed to extract repo '{repo}': {e}")),
                };
            let followup = oversized_retry_followup("trans_state_audit", repo, frontend, format, &lib);
            let report = audit_library(&lib);
            let text = match format {
                "json" => match serde_json::to_string_pretty(&report) {
                    Ok(s) => s,
                    Err(e) => return tool_err(format!("failed to serialize audit report: {e}")),
                },
                "text" => format_audit_text(&report),
                "sarif" => match serde_json::to_string_pretty(&format_audit_sarif(&report)) {
                    Ok(s) => s,
                    Err(e) => return tool_err(format!("failed to serialize SARIF report: {e}")),
                },
                other => {
                    return tool_err(format!(
                        "invalid format '{other}'; expected one of: json, text, sarif"
                    ));
                }
            };
            tool_ok_with_followup(text, followup)
        }
        "trans_state_graph" => {
            let Some(repo) = args.get("repo").and_then(Value::as_str) else {
                return tool_err("missing required string argument: repo");
            };
            let frontend = args.get("frontend").and_then(Value::as_str);
            let format = args.get("format").and_then(Value::as_str).unwrap_or("json");
            let limit = match parse_mcp_file_limit(args) {
                Ok(v) => v,
                Err(e) => return tool_err(e),
            };
            let include_oversized = match parse_mcp_include_oversized(args) {
                Ok(v) => v,
                Err(e) => return tool_err(e),
            };
            let custom_reg = if limit.is_some() || !include_oversized.is_empty() {
                let mut r = FrontendRegistry::default();
                if let Some(lim) = limit {
                    r.set_file_limit(lim);
                }
                if !include_oversized.is_empty() {
                    r.set_allow_oversized(include_oversized);
                }
                Some(r)
            } else {
                None
            };
            let active_registry = custom_reg.as_ref().unwrap_or(registry);
            let lib =
                match extract_repo_with_registry(active_registry, Path::new(repo), frontend, None) {
                    Ok(lib) => lib,
                    Err(e) => return tool_err(format!("failed to extract repo '{repo}': {e}")),
                };
            let followup = oversized_retry_followup("trans_state_graph", repo, frontend, format, &lib);
            let graph = build_transition_graph(&lib);
            let text = match format {
                "json" => match serde_json::to_string_pretty(&format_graph_json(&graph)) {
                    Ok(s) => s,
                    Err(e) => return tool_err(format!("failed to serialize graph: {e}")),
                },
                "mermaid" => format_graph_mermaid(&graph),
                "dot" => format_graph_dot(&graph),
                other => {
                    return tool_err(format!(
                        "invalid format '{other}'; expected one of: json, mermaid, dot"
                    ));
                }
            };
            tool_ok_with_followup(text, followup)
        }
        "trans_state_before_command" => {
            let Some(cmd) = args.get("cmd").and_then(Value::as_str) else {
                return tool_err("missing required string argument: cmd");
            };
            let mut index = ServiceIndex::new();
            if let Some(dir) = args.get("dir").and_then(Value::as_str)
                && let Err(e) = index.load_json_dir(Path::new(dir))
            {
                return tool_err(format!("failed to load manifests from '{dir}': {e}"));
            }
            let given_map: BTreeMap<String, Value> = match args.get("given") {
                None | Some(Value::Null) => BTreeMap::new(),
                Some(Value::Object(map)) => {
                    map.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
                }
                Some(_) => {
                    return tool_err("invalid argument 'given': expected a JSON object");
                }
            };
            let result = before_command(&index, cmd, &given_map, 1);
            match serde_json::to_string_pretty(&result) {
                Ok(s) => tool_ok(s),
                Err(e) => tool_err(format!("failed to serialize before_command result: {e}")),
            }
        }
        "trans_state_frontends" => {
            let ids = registry.list_ids();
            match serde_json::to_string_pretty(&json!({ "frontends": ids })) {
                Ok(s) => tool_ok(s),
                Err(e) => tool_err(format!("failed to serialize frontends: {e}")),
            }
        }
        unknown => tool_err(format!("unknown tool: {unknown}")),
    }
}

/// Handle a single decoded MCP JSON-RPC 2.0 request or notification.
///
/// Returns `None` for notifications (such as `notifications/initialized`) that
/// must not receive a JSON-RPC response.
pub fn handle_mcp_request(req: &Value, registry: &FrontendRegistry) -> Option<Value> {
    let Some(obj) = req.as_object() else {
        return Some(jsonrpc_error(Value::Null, -32600, "invalid JSON-RPC request"));
    };

    let method = match obj.get("method").and_then(Value::as_str) {
        Some(m) => m,
        None => {
            let id = obj.get("id").cloned().unwrap_or(Value::Null);
            return Some(jsonrpc_error(id, -32600, "missing method field"));
        }
    };

    if method == "notifications/initialized"
        || (method.starts_with("notifications/") && !obj.contains_key("id"))
    {
        return None;
    }

    let id = obj.get("id").cloned().unwrap_or(Value::Null);
    let params = obj.get("params").unwrap_or(&Value::Null);

    let response = match method {
        "initialize" => jsonrpc_result(
            id,
            json!({
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": { "tools": {} },
                "serverInfo": {
                    "name": "trans-state",
                    "version": env!("CARGO_PKG_VERSION")
                }
            }),
        ),
        "ping" => jsonrpc_result(id, json!({})),
        "tools/list" => jsonrpc_result(id, tools_list_result()),
        "tools/call" => {
            let Some(name) = params.get("name").and_then(Value::as_str) else {
                return Some(jsonrpc_error(id, -32602, "missing tool name"));
            };
            let empty_args = json!({});
            let args = params.get("arguments").unwrap_or(&empty_args);
            let result = call_tool(name, args, registry);
            jsonrpc_result(id, result)
        }
        other => jsonrpc_error(id, -32601, format!("method not found: {other}")),
    };

    Some(response)
}

/// Serve MCP JSON-RPC 2.0 requests over newline-delimited stdin/stdout.
pub fn serve_mcp_stdio(registry: &FrontendRegistry) -> Result<(), String> {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut out = stdout.lock();

    for line_res in stdin.lock().lines() {
        let line = line_res.map_err(|e| format!("failed to read stdin: {e}"))?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(req) => handle_mcp_request(&req, registry),
            Err(e) => Some(jsonrpc_error(
                Value::Null,
                -32700,
                format!("parse error: {e}"),
            )),
        };

        if let Some(resp) = response {
            let encoded =
                serde_json::to_string(&resp).map_err(|e| format!("failed to encode response: {e}"))?;
            writeln!(out, "{encoded}").map_err(|e| format!("failed to write stdout: {e}"))?;
            out.flush()
                .map_err(|e| format!("failed to flush stdout: {e}"))?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn initialize_and_notification() {
        let registry = FrontendRegistry::default();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {}
        });
        let resp = handle_mcp_request(&req, &registry).expect("initialize should respond");
        assert_eq!(resp["jsonrpc"], "2.0");
        assert_eq!(resp["id"], 1);
        assert_eq!(resp["result"]["protocolVersion"], "2024-11-05");
        assert_eq!(resp["result"]["capabilities"], json!({ "tools": {} }));
        assert_eq!(resp["result"]["serverInfo"]["name"], "trans-state");
        assert_eq!(
            resp["result"]["serverInfo"]["version"],
            env!("CARGO_PKG_VERSION")
        );

        let notif = json!({
            "jsonrpc": "2.0",
            "method": "notifications/initialized"
        });
        assert!(handle_mcp_request(&notif, &registry).is_none());
    }

    #[test]
    fn tools_list_exposes_all_four_tools() {
        let registry = FrontendRegistry::default();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/list"
        });
        let resp = handle_mcp_request(&req, &registry).expect("tools/list should respond");
        let tools = resp["result"]["tools"]
            .as_array()
            .expect("tools must be an array");
        assert_eq!(tools.len(), 4);
        let names: Vec<&str> = tools
            .iter()
            .map(|t| t["name"].as_str().expect("tool name"))
            .collect();
        assert_eq!(
            names,
            vec![
                "trans_state_audit",
                "trans_state_graph",
                "trans_state_before_command",
                "trans_state_frontends"
            ]
        );
    }

    #[test]
    fn tool_frontends_returns_registered_ids() {
        let registry = FrontendRegistry::default();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "trans_state_frontends",
                "arguments": {}
            }
        });
        let resp = handle_mcp_request(&req, &registry).expect("tools/call should respond");
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content");
        let parsed: Value = serde_json::from_str(text).expect("valid JSON");
        let ids = parsed["frontends"].as_array().expect("frontends array");
        assert!(!ids.is_empty());
        assert!(ids.iter().any(|v| v == "rust"));
    }

    #[test]
    fn tool_before_command_predicts_transition() {
        let registry = FrontendRegistry::default();
        let req = json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "trans_state_before_command",
                "arguments": {
                    "cmd": "ffmpeg -y -i in.mp4 out.mp4",
                    "given": {}
                }
            }
        });
        let resp = handle_mcp_request(&req, &registry).expect("tools/call should respond");
        assert_eq!(resp["result"]["isError"], false);
        let text = resp["result"]["content"][0]["text"]
            .as_str()
            .expect("text content");
        let parsed: Value = serde_json::from_str(text).expect("valid JSON");
        assert_eq!(parsed["binary"], "ffmpeg");
    }

    #[test]
    fn parse_mcp_file_limit_accepts_strings_numbers_and_max() {
        assert!(parse_mcp_file_limit(&json!({})).unwrap().is_none());
        assert!(parse_mcp_file_limit(&json!({ "max_file_bytes": "max" })).unwrap().is_some());
        assert!(parse_mcp_file_limit(&json!({ "max_file_bytes": "1048576" })).unwrap().is_some());
        assert!(parse_mcp_file_limit(&json!({ "max_file_bytes": 1048576 })).unwrap().is_some());
        assert!(parse_mcp_file_limit(&json!({ "max_file_bytes": "0" })).is_err());
        assert!(parse_mcp_file_limit(&json!({ "max_file_bytes": "bogus" })).is_err());
    }

    #[test]
    fn mcp_audit_proposes_and_honors_per_file_include_oversized() {
        let dir = std::env::temp_dir().join(format!(
            "trans_state_mcp_oversized_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let pad = "// ".to_string() + &"x".repeat(530 * 1024) + "\n";
        std::fs::write(
            dir.join("preload.js"),
            "const { contextBridge, ipcRenderer } = require('electron');\ncontextBridge.exposeInMainWorld('api', { a: () => ipcRenderer.invoke('ch:a'), b: () => ipcRenderer.invoke('ch:b') });\n",
        )
        .unwrap();
        std::fs::write(
            dir.join("big-a.js"),
            format!("{pad}const {{ ipcMain }} = require('electron');\nipcMain.handle('ch:a', () => true);\n"),
        )
        .unwrap();
        std::fs::write(
            dir.join("big-b.js"),
            format!("{pad}const {{ ipcMain }} = require('electron');\nipcMain.handle('ch:b', () => true);\n"),
        )
        .unwrap();

        let registry = FrontendRegistry::default();
        let repo = dir.to_string_lossy().to_string();

        // 1. Default pass: both big-a.js and big-b.js are skipped, and content[1] proposes include_oversized.
        let req1 = json!({
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "trans_state_audit",
                "arguments": { "repo": repo, "format": "json" }
            }
        });
        let resp1 = handle_mcp_request(&req1, &registry).unwrap();
        let content1 = resp1["result"]["content"].as_array().unwrap();
        assert_eq!(content1.len(), 2, "expected audit JSON + interactive follow-up block");
        let parsed1: Value = serde_json::from_str(content1[0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(parsed1["warnings"].as_array().unwrap().len(), 2);
        let followup1 = content1[1]["text"].as_str().unwrap();
        assert!(followup1.contains("include_oversized"));
        assert!(followup1.contains("big-a.js") && followup1.contains("big-b.js"));

        // 2. Selective pass: raise limit ONLY for big-a.js; big-b.js stays skipped.
        let req2 = json!({
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "trans_state_audit",
                "arguments": {
                    "repo": repo,
                    "format": "json",
                    "include_oversized": ["big-a.js"]
                }
            }
        });
        let resp2 = handle_mcp_request(&req2, &registry).unwrap();
        let content2 = resp2["result"]["content"].as_array().unwrap();
        assert_eq!(content2.len(), 2);
        let parsed2: Value = serde_json::from_str(content2[0]["text"].as_str().unwrap()).unwrap();
        let warnings2 = parsed2["warnings"].as_array().unwrap();
        assert_eq!(warnings2.len(), 1);
        assert!(warnings2[0].as_str().unwrap().contains("big-b.js"));

        // 3. Include both skipped files: 0 warnings and no follow-up block.
        let req3 = json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "trans_state_audit",
                "arguments": {
                    "repo": repo,
                    "format": "json",
                    "include_oversized": ["big-a.js", "big-b.js"]
                }
            }
        });
        let resp3 = handle_mcp_request(&req3, &registry).unwrap();
        let content3 = resp3["result"]["content"].as_array().unwrap();
        assert_eq!(content3.len(), 1, "no follow-up block once all skipped files are included");
        let parsed3: Value = serde_json::from_str(content3[0]["text"].as_str().unwrap()).unwrap();
        assert!(parsed3["warnings"].as_array().map_or(true, |w| w.is_empty()));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
