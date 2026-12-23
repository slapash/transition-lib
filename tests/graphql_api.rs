//! GraphQL API integration tests (in-process + live HTTP `POST /graphql`).

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::sync::Arc;

use serde_json::{Value, json};

use tlib::compose::ServiceIndex;
use tlib::extract_repo_with_registry;
use tlib::frontend::FrontendRegistry;
use tlib::graphql::execute_graphql;
use tlib::serve::start_server;

fn build_combined_index() -> ServiceIndex {
    let reg = FrontendRegistry::default();
    let mut index = ServiceIndex::new();
    let cal = extract_repo_with_registry(
        &reg,
        Path::new("/home/omar/workspace/calendar-app"),
        None,
        Some("calendar-app"),
    )
    .unwrap();
    index.add_library(cal);

    let systemd_dir = Path::new("/usr/lib/systemd/system");
    let dbus_dir = Path::new("/usr/share/dbus-1/system-services");
    if systemd_dir.is_dir() && dbus_dir.is_dir() {
        index.add_library(
            extract_repo_with_registry(&reg, systemd_dir, Some("linux-os"), Some("fedora-systemd"))
                .unwrap(),
        );
        index.add_library(
            extract_repo_with_registry(
                &reg,
                dbus_dir,
                Some("linux-os"),
                Some("fedora-dbus-services"),
            )
            .unwrap(),
        );
    }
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
fn graphql_selective_nested_query_on_calendar_app() {
    let index = build_combined_index();
    let query = r#"
        {
          action(app: "calendar-app", name: "ui.deleteEvent") {
            status
            hasIrreversible(given: { ui.editing_event: true, user.confirm_dialog: "accepted", auth.session_valid: true, net.backend_reachable: true })
            transitions(given: { ui.editing_event: true, user.confirm_dialog: "cancelled" }) {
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
    assert_eq!(branches[0]["id"], "confirm_cancelled");
    assert_eq!(branches[0]["outcome"], "noop");
    assert!(branches[0].get("guards").is_none(), "unrequested `guards` must be omitted");
}

#[test]
fn graphql_variables_aliases_resolve_and_not_mapped() {
    let index = build_combined_index();
    let query = r#"
        query CheckDelete($g: JSON) {
          found: resolve(query: "Supprimer", surface: "ui") {
            app
            action
            trigger { selector label }
          }
          del: action(app: "calendar-app", name: "ui.deleteEvent") {
            missingConditions(given: $g) { predicate observe }
          }
          ghost: action(app: "calendar-app", name: "ui.doesNotExist") {
            status
            hasUnknown
          }
        }
    "#;
    let vars = json!({ "g": { "ui.editing_event": true } });
    let res = execute_graphql(&index, query, Some(&vars));
    assert!(res.get("errors").is_none(), "unexpected errors: {res}");

    let found = res["data"]["found"].as_array().unwrap();
    assert!(found.iter().any(|m| m["action"] == "ui.deleteEvent"));

    let missing = res["data"]["del"]["missingConditions"].as_array().unwrap();
    assert!(missing.iter().any(|m| m["predicate"] == "user.confirm_dialog"));

    assert_eq!(res["data"]["ghost"]["status"], "NOT_MAPPED");
    assert_eq!(res["data"]["ghost"]["hasUnknown"], true);
}

#[test]
fn graphql_http_endpoint_composes_real_fedora_dbus_to_systemd() {
    let index = Arc::new(build_combined_index());
    let mut server = start_server("127.0.0.1:0", index).unwrap();

    // 1. SDL schema endpoint
    let (st_sdl, sdl_body) = http_req(server.addr(), "GET", "/graphql/sdl", None);
    assert_eq!(st_sdl, 200);
    assert!(sdl_body["sdl"].as_str().unwrap().contains("type ActionView"));

    // 2. Live POST /graphql querying apps + cross-manifest Fedora D-Bus -> systemd
    let req_body = json!({
        "query": r#"{
            apps { app totalActions }
            fstrim: action(app: "fedora-systemd", name: "os.systemd.timer.fstrim") {
                status
                hasIrreversible(depth: 1)
            }
            udisks: action(app: "fedora-dbus-services", name: "os.dbus.service.org_freedesktop_UDisks2") {
                linked(depth: 1) {
                    viaTarget
                    app
                    action
                    hasUnknown
                    transitions { effects { op target } }
                }
            }
        }"#
    })
    .to_string();

    let (st, body) = http_req(server.addr(), "POST", "/graphql", Some(&req_body));
    assert_eq!(st, 200);
    assert!(body.get("errors").is_none(), "GraphQL errors: {body}");

    let apps = body["data"]["apps"].as_array().unwrap();
    assert!(apps.iter().any(|a| a["app"] == "calendar-app"));

    if Path::new("/usr/lib/systemd/system/fstrim.timer").is_file() {
        assert_eq!(body["data"]["fstrim"]["hasIrreversible"], true);
    }
    if Path::new("/usr/share/dbus-1/system-services/org.freedesktop.UDisks2.service").is_file() {
        let links = body["data"]["udisks"]["linked"].as_array().unwrap();
        assert!(
            links
                .iter()
                .any(|l| l["app"] == "fedora-systemd" && l["action"] == "os.systemd.service.udisks2")
        );
    }

    server.stop();
}
