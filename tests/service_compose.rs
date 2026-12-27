//! Integration tests for `trans_state::compose` and `trans_state::serve`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use trans_state::compose::{project_fields, BeforeRequest, ServiceIndex};
use trans_state::schema::{
    ActionTransition, Branch, ConditionGuard, Effect, EffectOp, LibrarySummary, MappingStatus,
    Outcome, Reversibility, Scope, Surface, Timing, TimingPhase, TransitionLibrary, Trigger,
};
use trans_state::serve::start_server;

fn make_library(
    app: &str,
    commit: &str,
    frontends: Vec<&str>,
    actions: Vec<ActionTransition>,
    not_mapped_surfaces: usize,
) -> TransitionLibrary {
    let total_actions = actions.len();
    let mapped_actions = actions
        .iter()
        .filter(|a| a.status == MappingStatus::Mapped)
        .count();
    let partial_actions = actions
        .iter()
        .filter(|a| a.status == MappingStatus::Partial)
        .count();
    let actions_with_irreversible_effects = actions
        .iter()
        .filter(|a| {
            a.branches
                .iter()
                .flat_map(|b| &b.effects)
                .any(|e| e.reversible == Reversibility::No)
        })
        .count();
    let total_unknowns = actions.iter().map(|a| a.unknown_count).sum();

    TransitionLibrary {
        dsl_version: "0.1".into(),
        app: app.into(),
        commit: commit.into(),
        frontends: frontends.into_iter().map(str::to_string).collect(),
        summary: LibrarySummary {
            total_entry_points: total_actions,
            total_actions,
            mapped_actions,
            partial_actions,
            not_mapped_surfaces,
            actions_with_irreversible_effects,
            total_unknowns,
        },
        source_hashes: Default::default(),
        actions,
        not_mapped: vec![],
    }
}

fn synthetic_systemd_library() -> TransitionLibrary {
    let fstrim_timer = ActionTransition {
        dsl_version: "0.1".into(),
        app: "linux-host".into(),
        commit: "sys001".into(),
        action: "os.systemd.timer.fstrim".into(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Hook,
            selector: "systemd.timer:fstrim.timer".into(),
            event: "timer_tick".into(),
            evidence: vec!["fstrim.timer:1".into()],
            role: Some("systemd_timer".into()),
            label: Some("Discard unused blocks once a week".into()),
            context: Some("fstrim.timer".into()),
        }],
        branches: vec![Branch {
            id: "tick".into(),
            guards: vec![],
            effects: vec![Effect {
                op: EffectOp::StateChange,
                target: "proc:systemd/fstrim.service".into(),
                reversible: Reversibility::Yes,
                timing: Timing {
                    when: TimingPhase::Recurring,
                    delay: Some("OnCalendar=weekly".into()),
                    cancellable_by: Some("systemctl stop fstrim.timer".into()),
                    atomicity: None,
                    on_cancel: None,
                },
                evidence: vec!["fstrim.timer:6".into()],
                scope: Scope::Global,
                detail: Some("scheduled trigger for fstrim.service".into()),
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: vec!["fstrim.timer:6".into()],
            next_actions: vec![],
            blocks_on_stdin: None,
        }],
        unknown_count: 0,
    };

    let fstrim_service = ActionTransition {
        dsl_version: "0.1".into(),
        app: "linux-host".into(),
        commit: "sys001".into(),
        action: "os.systemd.service.fstrim".into(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Cli,
            selector: "systemctl start fstrim.service".into(),
            event: "systemd_start".into(),
            evidence: vec!["fstrim.service:1".into()],
            role: Some("systemd_service".into()),
            label: Some("Discard unused blocks on filesystems from /etc/fstab".into()),
            context: Some("fstrim.service".into()),
        }],
        branches: vec![
            Branch {
                id: "skipped_in_container".into(),
                guards: vec![ConditionGuard {
                    predicate: "os.is_container".into(),
                    value: json!(true),
                    evidence: "fstrim.service:4".into(),
                    raw_expr: Some("ConditionVirtualization=!container".into()),
                }],
                effects: vec![],
                outcome: Outcome::Noop,
                evidence: vec!["fstrim.service:4".into()],
                next_actions: vec![],
            blocks_on_stdin: None,
            },
            Branch {
                id: "discard_blocks".into(),
                guards: vec![ConditionGuard {
                    predicate: "os.is_container".into(),
                    value: json!(false),
                    evidence: "fstrim.service:4".into(),
                    raw_expr: Some("ConditionVirtualization=!container".into()),
                }],
                effects: vec![Effect {
                    op: EffectOp::Delete,
                    target: "fs:/".into(),
                    reversible: Reversibility::No,
                    timing: Timing::immediate(),
                    evidence: vec!["fstrim.service:9".into()],
                    scope: Scope::Cascade,
                    detail: Some("fstrim --listed-in /etc/fstab:/etc/mtab --verbose --quiet-unsupported".into()),
                    expires: None,
                }],
                outcome: Outcome::Mutated,
                evidence: vec!["fstrim.service:9".into()],
                next_actions: vec![],
            blocks_on_stdin: None,
            },
        ],
        unknown_count: 0,
    };

    let udisks_dbus = ActionTransition {
        dsl_version: "0.1".into(),
        app: "linux-host".into(),
        commit: "sys001".into(),
        action: "os.dbus.udisks2".into(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Dbus,
            selector: "dbus:org.freedesktop.UDisks2".into(),
            event: "dbus_call".into(),
            evidence: vec!["org.freedesktop.UDisks2.service:1".into()],
            role: Some("dbus_service".into()),
            label: Some("Disk Manager".into()),
            context: Some("system bus".into()),
        }],
        branches: vec![Branch {
            id: "invoke".into(),
            guards: vec![],
            effects: vec![Effect {
                op: EffectOp::StateChange,
                target: "polkit:org.freedesktop.udisks2.filesystem-mount".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec!["org.freedesktop.UDisks2.service:3".into()],
                scope: Scope::Global,
                detail: None,
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: vec!["org.freedesktop.UDisks2.service:3".into()],
            next_actions: vec![],
            blocks_on_stdin: None,
        }],
        unknown_count: 0,
    };

    let udisks_polkit = ActionTransition {
        dsl_version: "0.1".into(),
        app: "linux-host".into(),
        commit: "sys001".into(),
        action: "os.polkit.udisks2_mount".into(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Hook,
            selector: "polkit:org.freedesktop.udisks2.filesystem-mount".into(),
            event: "polkit_check".into(),
            evidence: vec!["org.freedesktop.UDisks2.policy:12".into()],
            role: Some("polkit_action".into()),
            label: Some("Mount a filesystem".into()),
            context: None,
        }],
        branches: vec![Branch {
            id: "mount".into(),
            guards: vec![],
            effects: vec![Effect {
                op: EffectOp::Update,
                target: "proc:exec/./scripts/dev.sh".into(),
                reversible: Reversibility::Unknown,
                timing: Timing::immediate(),
                evidence: vec!["org.freedesktop.UDisks2.policy:15".into()],
                scope: Scope::Global,
                detail: None,
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: vec!["org.freedesktop.UDisks2.policy:15".into()],
            next_actions: vec![],
            blocks_on_stdin: None,
        }],
        unknown_count: 0,
    };

    let blender_desktop = ActionTransition {
        dsl_version: "0.1".into(),
        app: "linux-host".into(),
        commit: "sys001".into(),
        action: "os.desktop.blender".into(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Ui,
            selector: "desktop:blender.desktop".into(),
            event: "launch".into(),
            evidence: vec!["blender.desktop:1".into()],
            role: Some("application".into()),
            label: Some("Blender".into()),
            context: Some("blender.desktop".into()),
        }],
        branches: vec![Branch {
            id: "launch".into(),
            guards: vec![],
            effects: vec![],
            outcome: Outcome::Mutated,
            evidence: vec!["blender.desktop:5".into()],
            next_actions: vec![],
            blocks_on_stdin: None,
        }],
        unknown_count: 0,
    };

    make_library(
        "linux-host",
        "sys001",
        vec!["linux-os"],
        vec![
            fstrim_timer,
            fstrim_service,
            udisks_dbus,
            udisks_polkit,
            blender_desktop,
        ],
        2,
    )
}

fn synthetic_cycle_library() -> TransitionLibrary {
    let a = ActionTransition {
        dsl_version: "0.1".into(),
        app: "cycle-app".into(),
        commit: "cyc1".into(),
        action: "os.systemd.service.alpha".into(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Cli,
            selector: "systemctl start alpha.service".into(),
            event: "systemd_start".into(),
            evidence: vec!["alpha.service:1".into()],
            role: None,
            label: Some("Alpha".into()),
            context: None,
        }],
        branches: vec![Branch {
            id: "run_b".into(),
            guards: vec![],
            effects: vec![Effect {
                op: EffectOp::StateChange,
                target: "proc:systemd/beta.service".into(),
                reversible: Reversibility::Yes,
                timing: Timing::immediate(),
                evidence: vec!["alpha.service:5".into()],
                scope: Scope::Global,
                detail: None,
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: vec!["alpha.service:5".into()],
            next_actions: vec![],
            blocks_on_stdin: None,
        }],
        unknown_count: 0,
    };

    let b = ActionTransition {
        dsl_version: "0.1".into(),
        app: "cycle-app".into(),
        commit: "cyc1".into(),
        action: "os.systemd.service.beta".into(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Cli,
            selector: "systemctl start beta.service".into(),
            event: "systemd_start".into(),
            evidence: vec!["beta.service:1".into()],
            role: None,
            label: Some("Beta".into()),
            context: None,
        }],
        branches: vec![Branch {
            id: "run_a_irreversible".into(),
            guards: vec![],
            effects: vec![
                Effect {
                    op: EffectOp::StateChange,
                    target: "proc:systemd/alpha.service".into(),
                    reversible: Reversibility::Yes,
                    timing: Timing::immediate(),
                    evidence: vec!["beta.service:5".into()],
                    scope: Scope::Global,
                    detail: None,
                    expires: None,
                },
                Effect {
                    op: EffectOp::Delete,
                    target: "fs:/tmp/beta".into(),
                    reversible: Reversibility::No,
                    timing: Timing::immediate(),
                    evidence: vec!["beta.service:6".into()],
                    scope: Scope::Single,
                    detail: None,
                    expires: None,
                },
            ],
            outcome: Outcome::Mutated,
            evidence: vec!["beta.service:5".into()],
            next_actions: vec![],
            blocks_on_stdin: None,
        }],
        unknown_count: 0,
    };

    make_library("cycle-app", "cyc1", vec!["linux-os"], vec![a, b], 0)
}

fn synthetic_demo_library() -> TransitionLibrary {
    let ui_delete = ActionTransition {
        dsl_version: "0.1".into(),
        app: "demo-app".into(),
        commit: "demo001".into(),
        action: "ui.deleteEvent".into(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Ui,
            selector: "#btnDelete".into(),
            event: "click".into(),
            evidence: vec!["pb_public/app.js:120".into()],
            role: Some("button".into()),
            label: Some("Supprimer".into()),
            context: None,
        }],
        branches: vec![
            Branch {
                id: "confirm_cancelled".into(),
                guards: vec![ConditionGuard {
                    predicate: "user.confirm_dialog".into(),
                    value: json!("cancelled"),
                    evidence: "pb_public/app.js:129".into(),
                    raw_expr: None,
                }],
                effects: vec![],
                outcome: Outcome::Noop,
                evidence: vec!["pb_public/app.js:129".into()],
                next_actions: vec![],
                blocks_on_stdin: None,
            },
            Branch {
                id: "deleted".into(),
                guards: vec![
                    ConditionGuard {
                        predicate: "ui.editing_event".into(),
                        value: json!(true),
                        evidence: "pb_public/app.js:124".into(),
                        raw_expr: None,
                    },
                    ConditionGuard {
                        predicate: "user.confirm_dialog".into(),
                        value: json!("accepted"),
                        evidence: "pb_public/app.js:129".into(),
                        raw_expr: None,
                    },
                    ConditionGuard {
                        predicate: "auth.session_valid".into(),
                        value: json!(true),
                        evidence: "pb_public/app.js:131".into(),
                        raw_expr: None,
                    },
                    ConditionGuard {
                        predicate: "net.backend_reachable".into(),
                        value: json!(true),
                        evidence: "pb_public/app.js:132".into(),
                        raw_expr: None,
                    },
                ],
                effects: vec![Effect {
                    op: EffectOp::Delete,
                    target: "db:pocketbase/events/:id".into(),
                    reversible: Reversibility::No,
                    timing: Timing::immediate(),
                    evidence: vec!["pb_public/app.js:134".into()],
                    scope: Scope::Single,
                    detail: None,
                    expires: None,
                }],
                outcome: Outcome::Mutated,
                evidence: vec!["pb_public/app.js:124".into()],
                next_actions: vec![],
                blocks_on_stdin: None,
            },
        ],
        unknown_count: 0,
    };

    let mcp_delete = ActionTransition {
        dsl_version: "0.1".into(),
        app: "demo-app".into(),
        commit: "demo001".into(),
        action: "mcp.delete_event".into(),
        status: MappingStatus::Mapped,
        triggers: vec![Trigger {
            surface: Surface::Mcp,
            selector: "DELETE_EVENT".into(),
            event: "call".into(),
            evidence: vec!["pb_hooks/main.pb.js:80".into()],
            role: None,
            label: None,
            context: None,
        }],
        branches: vec![Branch {
            id: "deleted".into(),
            guards: vec![],
            effects: vec![Effect {
                op: EffectOp::Delete,
                target: "db:pocketbase/events/:id".into(),
                reversible: Reversibility::No,
                timing: Timing::immediate(),
                evidence: vec!["pb_hooks/main.pb.js:84".into()],
                scope: Scope::Single,
                detail: None,
                expires: None,
            }],
            outcome: Outcome::Mutated,
            evidence: vec!["pb_hooks/main.pb.js:84".into()],
            next_actions: vec![],
            blocks_on_stdin: None,
        }],
        unknown_count: 0,
    };

    let shell_dev = ActionTransition {
        dsl_version: "0.1".into(),
        app: "demo-app".into(),
        commit: "demo001".into(),
        action: "shell.scripts_dev".into(),
        status: MappingStatus::Partial,
        triggers: vec![Trigger {
            surface: Surface::Cli,
            selector: "./scripts/dev.sh".into(),
            event: "exec".into(),
            evidence: vec!["scripts/dev.sh:1".into()],
            role: None,
            label: None,
            context: None,
        }],
        branches: vec![Branch {
            id: "run".into(),
            guards: vec![],
            effects: vec![Effect {
                op: EffectOp::UnknownEffect,
                target: "proc:external/dev-script".into(),
                reversible: Reversibility::Unknown,
                timing: Timing::immediate(),
                evidence: vec!["scripts/dev.sh:4".into()],
                scope: Scope::Unknown,
                detail: Some("script delegates to an external command".into()),
                expires: None,
            }],
            outcome: Outcome::Unknown,
            evidence: vec!["scripts/dev.sh:4".into()],
            next_actions: vec![],
            blocks_on_stdin: None,
        }],
        unknown_count: 1,
    };

    make_library(
        "demo-app",
        "demo001",
        vec!["js-oxc", "shell-posix"],
        vec![ui_delete, mcp_delete, shell_dev],
        0,
    )
}

fn build_combined_index() -> ServiceIndex {
    let mut index = ServiceIndex::new();
    index.add_library(synthetic_demo_library());
    index.add_library(synthetic_systemd_library());
    index
}

fn send_raw_http(addr: SocketAddr, request: &str) -> (u16, Value) {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();

    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();

    let (head, body) = raw
        .split_once("\r\n\r\n")
        .expect("HTTP response missing CRLF separator");
    let status_line = head.lines().next().expect("missing status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .expect("missing status code")
        .parse()
        .expect("invalid status code");
    let json: Value = serde_json::from_str(body).expect("response body is not valid JSON");
    (status, json)
}

fn http_get(addr: SocketAddr, path: &str) -> (u16, Value) {
    send_raw_http(
        addr,
        &format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"),
    )
}

fn http_post_json(addr: SocketAddr, path: &str, body: &str, content_length_header: &str) -> (u16, Value) {
    send_raw_http(
        addr,
        &format!(
            "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n{content_length_header}: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    )
}

#[test]
fn multi_manifest_ingestion_and_list_apps() {
    let index = build_combined_index();
    let apps = index.list_apps();
    assert_eq!(apps.len(), 2);

    let names: BTreeSet<&str> = apps.iter().map(|a| a.app.as_str()).collect();
    assert!(names.contains("demo-app"));
    assert!(names.contains("linux-host"));

    let host = apps.iter().find(|a| a.app == "linux-host").unwrap();
    assert_eq!(host.commit, "sys001");
    assert_eq!(host.total_actions, 5);
    assert_eq!(host.not_mapped_surfaces, 2);
}

#[test]
fn load_json_dir_loads_sorted_transition_manifests() {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let dir = std::env::temp_dir().join(format!("trans_state_compose_test_{nanos}"));
    fs::create_dir_all(&dir).unwrap();

    let lib1 = synthetic_systemd_library();
    let lib2 = synthetic_cycle_library();
    fs::write(
        dir.join("02_cycle.transitions.json"),
        serde_json::to_string(&lib2).unwrap(),
    )
    .unwrap();
    fs::write(
        dir.join("01_linux.transitions.json"),
        serde_json::to_string(&lib1).unwrap(),
    )
    .unwrap();
    // Non-matching file must be ignored.
    fs::write(dir.join("ignored.json"), "{not valid json").unwrap();

    let mut index = ServiceIndex::new();
    let count = index.load_json_dir(&dir).unwrap();
    assert_eq!(count, 2);
    assert_eq!(index.list_apps().len(), 2);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn resolve_matches_ui_mcp_systemd_dbus_and_desktop() {
    let index = build_combined_index();

    // UI French label "Supprimer"
    let ui_matches = index.resolve(Some(Surface::Ui), "Supprimer", Some("demo-app"));
    assert!(
        ui_matches.iter().any(|m| m.action == "ui.deleteEvent" && m.trigger.selector == "#btnDelete"),
        "expected ui.deleteEvent for 'Supprimer', got {ui_matches:?}"
    );

    // MCP tool name (case-insensitive substring)
    let mcp_matches = index.resolve(Some(Surface::Mcp), "DELETE_EVENT", None);
    assert!(
        mcp_matches.iter().any(|m| m.app == "demo-app" && m.action == "mcp.delete_event"),
        "expected mcp.delete_event, got {mcp_matches:?}"
    );

    // Systemd unit name
    let svc_matches = index.resolve(Some(Surface::Cli), "fstrim.service", None);
    assert!(
        svc_matches.iter().any(|m| m.app == "linux-host" && m.action == "os.systemd.service.fstrim"),
        "expected os.systemd.service.fstrim, got {svc_matches:?}"
    );

    // Desktop launcher
    let desktop_matches = index.resolve(Some(Surface::Ui), "blender.desktop", None);
    assert!(
        desktop_matches.iter().any(|m| m.action == "os.desktop.blender"),
        "expected os.desktop.blender, got {desktop_matches:?}"
    );

    // D-Bus name
    let dbus_matches = index.resolve(Some(Surface::Dbus), "org.freedesktop.UDisks2", None);
    assert!(
        dbus_matches.iter().any(|m| m.action == "os.dbus.udisks2"),
        "expected os.dbus.udisks2, got {dbus_matches:?}"
    );

    // Empty query yields no matches
    assert!(index.resolve(None, "   ", None).is_empty());
}

#[test]
fn before_composed_propagates_irreversible_across_systemd_timer_and_stays_cycle_safe() {
    let mut index = build_combined_index();
    index.add_library(synthetic_cycle_library());

    // depth = 0: only the timer itself (no linked service expansion yet)
    let d0 = index.before_composed(&BeforeRequest {
        app: "linux-host".into(),
        action: "os.systemd.timer.fstrim".into(),
        given: BTreeMap::new(),
        depth: 0,
        fields: None,
    });
    assert_eq!(d0.status, MappingStatus::Mapped);
    assert!(!d0.has_irreversible);
    assert!(d0.linked_effects.is_empty());

    // depth = 1: follows proc:systemd/fstrim.service -> os.systemd.service.fstrim
    let d1 = index.before_composed(&BeforeRequest {
        app: "linux-host".into(),
        action: "os.systemd.timer.fstrim".into(),
        given: BTreeMap::new(),
        depth: 1,
        fields: None,
    });
    assert_eq!(d1.status, MappingStatus::Mapped);
    assert!(d1.has_irreversible, "depth=1 must propagate irreversible discard from fstrim.service");
    assert_eq!(d1.linked_effects.len(), 1);
    assert_eq!(d1.linked_effects[0].action, "os.systemd.service.fstrim");
    assert_eq!(d1.linked_effects[0].via_target, "proc:systemd/fstrim.service");
    assert!(d1.linked_effects[0].has_irreversible);
    assert!(
        d1.linked_effects[0]
            .missing_conditions
            .iter()
            .any(|m| m.predicate == "os.is_container" && !m.observe.is_empty()),
        "linked service must retain missing_conditions with observe hints"
    );

    // Passing os.is_container = true prevents the irreversible branch inside fstrim.service
    let mut given_container = BTreeMap::new();
    given_container.insert("os.is_container".into(), json!(true));
    let d1_container = index.before_composed(&BeforeRequest {
        app: "linux-host".into(),
        action: "os.systemd.timer.fstrim".into(),
        given: given_container,
        depth: 1,
        fields: None,
    });
    assert!(!d1_container.has_irreversible);
    assert_eq!(d1_container.linked_effects.len(), 1);
    assert_eq!(d1_container.linked_effects[0].matching_branches[0].id, "skipped_in_container");

    // Cross-manifest chain: dbus -> polkit -> proc:exec/./scripts/dev.sh (in demo-app!)
    let chain = index.before_composed(&BeforeRequest {
        app: "linux-host".into(),
        action: "os.dbus.udisks2".into(),
        given: BTreeMap::new(),
        depth: 3,
        fields: None,
    });
    assert!(chain.has_unknown, "depth=3 must propagate unknown reversibility from polkit action");
    assert_eq!(chain.linked_effects.len(), 1);
    assert_eq!(chain.linked_effects[0].action, "os.polkit.udisks2_mount");
    assert_eq!(chain.linked_effects[0].linked_effects.len(), 1);
    assert_eq!(chain.linked_effects[0].linked_effects[0].app, "demo-app");
    assert_eq!(chain.linked_effects[0].linked_effects[0].action, "shell.scripts_dev");

    // Cycle safety: alpha -> beta -> alpha with huge depth clamped to MAX_COMPOSE_DEPTH (4)
    let cyc = index.before_composed(&BeforeRequest {
        app: "cycle-app".into(),
        action: "os.systemd.service.alpha".into(),
        given: BTreeMap::new(),
        depth: 99,
        fields: None,
    });
    assert!(cyc.has_irreversible);
    assert_eq!(cyc.linked_effects.len(), 1);
    assert_eq!(cyc.linked_effects[0].action, "os.systemd.service.beta");
    assert!(
        cyc.linked_effects[0].linked_effects.is_empty(),
        "visited set must prevent cycling back into alpha"
    );
}

#[test]
fn selective_field_projection_returns_only_requested_keys() {
    let index = build_combined_index();
    let res = index.before_composed(&BeforeRequest {
        app: "demo-app".into(),
        action: "ui.deleteEvent".into(),
        given: BTreeMap::new(),
        depth: 0,
        fields: None,
    });

    let requested = vec![
        "status".to_string(),
        "has_irreversible".to_string(),
        "missing_conditions".to_string(),
    ];
    let projected = project_fields(&res, Some(&requested));
    let obj = projected.as_object().expect("projected payload must be an object");
    let keys: BTreeSet<&str> = obj.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = ["status", "has_irreversible", "missing_conditions"]
        .into_iter()
        .collect();
    assert_eq!(keys, expected);
    assert_eq!(obj["status"], json!("MAPPED"));
    assert_eq!(obj["has_irreversible"], json!(true));
    assert!(obj["missing_conditions"].as_array().is_some_and(|a| !a.is_empty()));

    // Empty fields list -> empty JSON object
    let empty = project_fields(&res, Some(&[]));
    assert_eq!(empty, json!({}));

    // None -> full payload
    let full = project_fields(&res, None);
    assert!(full.get("matching_branches").is_some());
    assert!(full.get("linked_effects").is_some());
}

#[test]
fn http_server_round_trip_and_error_handling() {
    let index = Arc::new(build_combined_index());
    let mut server = start_server("127.0.0.1:0", index).unwrap();
    let addr = server.addr();

    // GET /health
    let (code, body) = http_get(addr, "/health");
    assert_eq!(code, 200);
    assert_eq!(body, json!({ "ok": true, "apps": 2 }));

    // GET /v1/apps
    let (code, body) = http_get(addr, "/v1/apps");
    assert_eq!(code, 200);
    assert_eq!(body["apps"].as_array().unwrap().len(), 2);

    // POST /v1/resolve (case-insensitive `content-length` header)
    let resolve_req = json!({
        "surface": "ui",
        "query": "Supprimer",
        "app": "demo-app"
    })
    .to_string();
    let (code, body) = http_post_json(addr, "/v1/resolve", &resolve_req, "content-length");
    assert_eq!(code, 200);
    let matches = body["matches"].as_array().unwrap();
    assert!(matches.iter().any(|m| m["action"] == "ui.deleteEvent"));

    // POST /v1/before with depth=1 + selective fields
    let before_req = json!({
        "app": "linux-host",
        "action": "os.systemd.timer.fstrim",
        "depth": 1,
        "fields": ["status", "has_irreversible", "linked_effects"]
    })
    .to_string();
    let (code, body) = http_post_json(addr, "/v1/before", &before_req, "Content-Length");
    assert_eq!(code, 200);
    let keys: BTreeSet<&str> = body.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        ["status", "has_irreversible", "linked_effects"]
            .into_iter()
            .collect()
    );
    assert_eq!(body["status"], json!("MAPPED"));
    assert_eq!(body["has_irreversible"], json!(true));
    assert_eq!(
        body["linked_effects"][0]["action"],
        json!("os.systemd.service.fstrim")
    );

    // POST /v1/before on unknown action -> NOT_MAPPED + has_unknown: true
    let unmapped_req = json!({
        "app": "demo-app",
        "action": "ui.nonExistent"
    })
    .to_string();
    let (code, body) = http_post_json(addr, "/v1/before", &unmapped_req, "CONTENT-LENGTH");
    assert_eq!(code, 200);
    assert_eq!(body["status"], json!("NOT_MAPPED"));
    assert_eq!(body["has_unknown"], json!(true));

    // Unknown route -> 404
    let (code, body) = http_get(addr, "/v1/nope");
    assert_eq!(code, 404);
    assert_eq!(body, json!({ "error": "not_found" }));

    // Bad JSON -> 400
    let (code, body) = http_post_json(addr, "/v1/before", "{bad json", "Content-Length");
    assert_eq!(code, 400);
    assert!(body["error"].is_string());

    server.stop();
}

#[test]
fn readding_same_app_commit_replaces_stale_links() {
    let mut index = ServiceIndex::new();
    index.add_library(synthetic_systemd_library());

    // Replace linux-host@sys001 with an empty action list
    let empty_host = make_library("linux-host", "sys001", vec!["linux-os"], vec![], 0);
    index.add_library(empty_host);

    assert!(index.resolve(None, "fstrim.service", None).is_empty());
    let apps = index.list_apps();
    assert_eq!(apps.len(), 1);
    assert_eq!(apps[0].total_actions, 0);
}
