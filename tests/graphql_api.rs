//! GraphQL API integration tests (in-process + live HTTP `POST /graphql`).
//! Uses only the bundled FFmpeg manifest shipped with the repository.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;

use serde_json::{Value, json};

use trans_state::compose::ServiceIndex;
use trans_state::graphql::execute_graphql;
use trans_state::schema::TransitionLibrary;
use trans_state::serve::start_server;

fn build_index() -> ServiceIndex {
    let ffmpeg: TransitionLibrary = serde_json::from_str(include_str!(
        "../manifests/ffmpeg.transitions.json"
    ))
    .expect("bundled ffmpeg manifest must parse");
    let mut index = ServiceIndex::new();
    index.add_library(ffmpeg);
    index
}

fn http_req(addr: SocketAddr, method: &str, path: &str, body: Option<&str>) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    let payload = body.unwrap_or("");
    let raw = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
    };
    stream.write_all(raw.as_bytes()).unwrap();
    let mut buf = String::new();
    stream.read_to_string(&mut buf).unwrap();
    let (head, json_body) = buf.split_once("\r\n\r\n").unwrap();
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, serde_json::from_str(json_body).unwrap())
}

#[test]
fn graphql_selective_nested_query_on_ffmpeg_manifest() {
    let index = build_index();
    let query = r#"
        {
          action(app: "ffmpeg", name: "cli.ffmpeg") {
            status
            hasIrreversible(given: { cli.output_kind: "file", os.path_exists: true, cli.interactive: false, cli.overwrite_mode: "force" })
            transitions(given: { cli.output_kind: "file", os.path_exists: true, cli.interactive: true, cli.overwrite_mode: "prompt", cli.stdin_tty: true, user.confirm_dialog: "cancelled" }) {
              id
              outcome
              effects { op target }
            }
          }
        }
    "#;
    let res = execute_graphql(&index, query, None);
    assert!(res.get("errors").is_none(), "unexpected errors: {res}");

    let act = &res["data"]["action"];
    assert_eq!(act["status"], "MAPPED");
    assert_eq!(act["hasIrreversible"], true);

    // Strictly projected: only requested keys exist on action and branch
    let act_obj = act.as_object().unwrap();
    assert_eq!(act_obj.len(), 3);
    let branches = act["transitions"].as_array().unwrap();
    assert_eq!(branches.len(), 1);
    assert_eq!(branches[0]["id"], "noop_3");
    assert_eq!(branches[0]["outcome"], "noop");
    assert!(branches[0].get("guards").is_none(), "unrequested `guards` must be omitted");
}

#[test]
fn graphql_variables_aliases_resolve_and_not_mapped() {
    let index = build_index();
    let query = r#"
        query CheckFfmpeg($g: JSON) {
          found: resolve(query: "ffmpeg", surface: "cli") {
            app
            action
            trigger { selector label }
          }
          del: action(app: "ffmpeg", name: "cli.ffmpeg") {
            missingConditions(given: $g) { predicate observe }
          }
          ghost: action(app: "ffmpeg", name: "cli.doesNotExist") {
            status
            hasUnknown
          }
        }
    "#;
    let vars = json!({ "g": { "cli.output_kind": "file" } });
    let res = execute_graphql(&index, query, Some(&vars));
    assert!(res.get("errors").is_none(), "unexpected errors: {res}");

    let found = res["data"]["found"].as_array().unwrap();
    assert!(found.iter().any(|m| m["action"] == "cli.ffmpeg"));

    let missing = res["data"]["del"]["missingConditions"].as_array().unwrap();
    assert!(missing.iter().any(|m| m["predicate"] == "os.path_exists"));

    assert_eq!(res["data"]["ghost"]["status"], "NOT_MAPPED");
    assert_eq!(res["data"]["ghost"]["hasUnknown"], true);
}

#[test]
fn graphql_http_endpoint_serves_sdl_query_and_before_command() {
    let index = Arc::new(build_index());
    let mut server = start_server("127.0.0.1:0", index).unwrap();

    // 1. SDL schema endpoint
    let (st_sdl, sdl_body) = http_req(server.addr(), "GET", "/graphql/sdl", None);
    assert_eq!(st_sdl, 200);
    assert!(sdl_body["sdl"].as_str().unwrap().contains("type ActionView"));

    // 2. Live POST /graphql querying apps, action, and CLI command prediction
    let req_body = json!({
        "query": r#"{
            apps { app totalActions }
            action(app: "ffmpeg", name: "cli.ffmpeg") {
                status
                hasIrreversible(given: { cli.output_kind: "file", os.path_exists: true, cli.interactive: false, cli.overwrite_mode: "force" })
            }
            beforeCommand(cmd: "ffmpeg -y -i in.mp4 out.mp4", given: { os.path_exists: true }) {
                matchedApp
                matchedAction
                status
                hasIrreversible
            }
        }"#
    })
    .to_string();

    let (st, body) = http_req(server.addr(), "POST", "/graphql", Some(&req_body));
    assert_eq!(st, 200);
    assert!(body.get("errors").is_none(), "GraphQL errors: {body}");

    let apps = body["data"]["apps"].as_array().unwrap();
    assert!(apps.iter().any(|a| a["app"] == "ffmpeg" && a["totalActions"] == 4));
    assert_eq!(body["data"]["action"]["hasIrreversible"], true);
    assert_eq!(body["data"]["beforeCommand"]["matchedApp"], "ffmpeg");
    assert_eq!(body["data"]["beforeCommand"]["matchedAction"], "cli.ffmpeg");

    server.stop();
}
