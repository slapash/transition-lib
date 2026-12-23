//! Vertical-slice verification suite for the pure-Rust `tlib` extractor.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::ast::Statement;
use serde_json::json;

use tlib::adapters::web_js::normalize_guard;
use tlib::extract_action_with_registry;
use tlib::extract_ui_action;
use tlib::frontend::{FrontendRegistry, LanguageFrontend};
use tlib::frontends::js::{LineIndex, parse_js};
use tlib::ir::{IrEntry, IrProgram, IrStmt};
use tlib::query::TransitionStore;
use tlib::schema::{
    ConditionGuard, Effect, EffectOp, MappingStatus, Outcome, Reversibility, Scope, Surface,
    Timing, TimingPhase, Trigger,
};
use tlib::vocab::validate_predicate;
use tlib::yaml::to_canonical_yaml;

const CALENDAR_REPO: &str = "/home/omar/workspace/calendar-app";

#[test]
fn extraction_is_byte_deterministic() {
    let repo = Path::new(CALENDAR_REPO);
    let r1 = to_canonical_yaml(&extract_ui_action(repo, "deleteEvent", None).unwrap());
    let r2 = to_canonical_yaml(&extract_ui_action(repo, "deleteEvent", None).unwrap());
    assert_eq!(r1, r2);
}

#[test]
fn trigger_grounding_from_html_and_js() {
    let tr = extract_ui_action(Path::new(CALENDAR_REPO), "deleteEvent", None).unwrap();
    assert_eq!(tr.status, MappingStatus::Mapped);
    assert_eq!(tr.unknown_count, 0);
    assert_eq!(tr.triggers.len(), 1);
    let trig = &tr.triggers[0];
    assert_eq!(trig.surface, Surface::Ui);
    assert_eq!(trig.selector, "#btnDelete");
    assert_eq!(trig.event, "click");
    assert_eq!(trig.role.as_deref(), Some("button"));
    assert_eq!(trig.label.as_deref(), Some("Supprimer"));
    assert_eq!(trig.context.as_deref(), Some("dialog#eventDialog"));
    assert!(trig.evidence.contains(&"pb_public/index.html:184".to_string()));
    assert!(trig.evidence.contains(&"pb_public/app.js:1520".to_string()));
}

#[test]
fn all_guards_use_clean_upfront_vocabulary() {
    let tr = extract_ui_action(Path::new(CALENDAR_REPO), "deleteEvent", None).unwrap();
    for br in &tr.branches {
        for g in &br.guards {
            assert_ne!(g.predicate, "UNKNOWN_CONDITION");
            assert!(
                validate_predicate(&g.predicate, &g.value),
                "Invalid vocab guard: {g:?}"
            );
        }
    }
}

#[test]
fn matches_hand_written_oracle_scorecard() {
    let tr = extract_ui_action(Path::new(CALENDAR_REPO), "deleteEvent", None).unwrap();
    let by_id: BTreeMap<_, _> = tr.branches.iter().map(|b| (b.id.as_str(), b)).collect();

    let expected_ids: BTreeSet<&str> = [
        "not_editing",
        "confirm_cancelled",
        "deleted",
        "rejected_unauthenticated",
        "failed_network",
    ]
    .into_iter()
    .collect();
    let actual_ids: BTreeSet<&str> = by_id.keys().copied().collect();
    assert_eq!(actual_ids, expected_ids);

    assert_eq!(by_id["not_editing"].outcome, Outcome::Noop);
    assert_eq!(by_id["confirm_cancelled"].outcome, Outcome::Noop);
    assert_eq!(by_id["deleted"].outcome, Outcome::Mutated);
    assert_eq!(by_id["rejected_unauthenticated"].outcome, Outcome::Rejected);
    assert_eq!(by_id["failed_network"].outcome, Outcome::Rejected);

    let expected_deleted_effects: BTreeSet<(EffectOp, &str, Reversibility, TimingPhase)> = [
        (EffectOp::Delete, "db:pocketbase/events/:id", Reversibility::No, TimingPhase::Immediate),
        (EffectOp::StateChange, "ui:dom/#eventDialog", Reversibility::Yes, TimingPhase::Immediate),
        (EffectOp::UiNotify, "ui:dom/#toast", Reversibility::Yes, TimingPhase::Immediate),
        (EffectOp::Invalidate, "ipc:service_worker/cache", Reversibility::Yes, TimingPhase::Deferred),
        (EffectOp::Publish, "ipc:broadcast_channel/cal-sync", Reversibility::Yes, TimingPhase::Deferred),
        (EffectOp::StateChange, "ui:runtime/recentSelfWrite", Reversibility::Yes, TimingPhase::Deferred),
        (EffectOp::StateChange, "ui:dom/#viewRoot", Reversibility::Yes, TimingPhase::Immediate),
        (EffectOp::Update, "storage:localStorage/cal.snap.*", Reversibility::Yes, TimingPhase::Immediate),
        (EffectOp::Publish, "ipc:pocketbase_sse/events", Reversibility::Yes, TimingPhase::Deferred),
    ]
    .into_iter()
    .collect();

    let actual_deleted_effects: BTreeSet<(EffectOp, &str, Reversibility, TimingPhase)> =
        by_id["deleted"]
            .effects
            .iter()
            .map(|e| (e.op, e.target.as_str(), e.reversible, e.timing.when))
            .collect();

    assert_eq!(actual_deleted_effects, expected_deleted_effects);
}

#[test]
fn query_before_filtering_and_not_mapped_invariant() {
    let tr = extract_ui_action(Path::new(CALENDAR_REPO), "deleteEvent", None).unwrap();
    let store = TransitionStore::new(vec![tr]);

    // Unmapped action MUST return NOT_MAPPED + has_unknown=true
    let unmapped = store.before("calendar-app", "ui.doesNotExist", &BTreeMap::new());
    assert_eq!(unmapped.status, MappingStatus::NotMapped);
    assert!(unmapped.has_unknown);

    // Empty given -> irreversible reachable + missing conditions named
    let all = store.before("calendar-app", "ui.deleteEvent", &BTreeMap::new());
    assert_eq!(all.status, MappingStatus::Mapped);
    assert!(all.has_irreversible);
    let missing: BTreeSet<_> = all
        .missing_conditions
        .iter()
        .map(|m| m.predicate.as_str())
        .collect();
    for pred in [
        "ui.editing_event",
        "user.confirm_dialog",
        "auth.session_valid",
        "net.backend_reachable",
    ] {
        assert!(missing.contains(pred), "missing {pred}");
    }

    // Confirm cancelled -> safe noop
    let mut given_cancel = BTreeMap::new();
    given_cancel.insert("ui.editing_event".into(), json!(true));
    given_cancel.insert("user.confirm_dialog".into(), json!("cancelled"));
    let res_cancel = store.before("calendar-app", "ui.deleteEvent", &given_cancel);
    assert_eq!(res_cancel.matching_branches.len(), 1);
    assert_eq!(res_cancel.matching_branches[0].id, "confirm_cancelled");
    assert!(!res_cancel.has_irreversible);
    assert!(res_cancel.missing_conditions.is_empty());

    // Accepted + authenticated + reachable -> deleted (irreversible)
    let mut given_del = BTreeMap::new();
    given_del.insert("ui.editing_event".into(), json!(true));
    given_del.insert("user.confirm_dialog".into(), json!("accepted"));
    given_del.insert("auth.session_valid".into(), json!(true));
    given_del.insert("net.backend_reachable".into(), json!(true));
    let res_del = store.before("calendar-app", "ui.deleteEvent", &given_del);
    assert_eq!(res_del.matching_branches.len(), 1);
    assert_eq!(res_del.matching_branches[0].id, "deleted");
    assert!(res_del.has_irreversible);
    assert!(res_del.missing_conditions.is_empty());
}

#[test]
fn never_guess_unknown_condition() {
    let src = "function f() { if (weirdFlag()) return; }\n".to_string();
    let lines = LineIndex::new("sample.js", src);
    let alloc = Allocator::default();
    let prog = parse_js(&alloc, &lines.source, true);
    let Statement::FunctionDeclaration(f) = &prog.body[0] else {
        panic!("expected FunctionDeclaration");
    };
    let Statement::IfStatement(ifs) = &f.body.as_ref().unwrap().statements[0] else {
        panic!("expected IfStatement");
    };
    let guard = normalize_guard(&ifs.test, &lines, false);
    assert_eq!(guard.predicate, "UNKNOWN_CONDITION");
    assert!(guard.raw_expr.as_deref().unwrap().contains("weirdFlag()"));
}

/// Proves a completely different OS CLI frontend can be swapped into `FrontendRegistry`
/// and compiled by the exact same language-agnostic `walker` + `TransitionStore`.
struct MockOsRmFrontend;

impl LanguageFrontend for MockOsRmFrontend {
    fn id(&self) -> &'static str {
        "os-posix-mock"
    }

    fn language(&self) -> &'static str {
        "POSIX CLI (mock)"
    }

    fn supports(&self, _repo_root: &Path) -> bool {
        true
    }

    fn lower(&self, _repo_root: &Path) -> Result<IrProgram, String> {
        let mut entries = BTreeMap::new();
        entries.insert(
            "cli.rm_interactive".into(),
            IrEntry {
                action: "cli.rm_interactive".into(),
                handler_name: "rm_main".into(),
                triggers: vec![Trigger {
                    surface: Surface::Cli,
                    selector: "rm -i <path>".into(),
                    event: "exec".into(),
                    evidence: vec!["src/rm.c:210".into()],
                    role: None,
                    label: Some("remove file interactively".into()),
                    context: None,
                }],
            },
        );
        let mut functions = BTreeMap::new();
        functions.insert(
            "rm_main".into(),
            vec![
                IrStmt::GuardReturn {
                    true_guard: ConditionGuard {
                        predicate: "user.confirm_dialog".into(),
                        value: json!("cancelled"),
                        evidence: "src/rm.c:235".into(),
                        raw_expr: Some("!yesno()".into()),
                    },
                    false_guard: ConditionGuard {
                        predicate: "user.confirm_dialog".into(),
                        value: json!("accepted"),
                        evidence: "src/rm.c:235".into(),
                        raw_expr: Some("!yesno()".into()),
                    },
                    before_return: vec![],
                    exit_outcome: Outcome::Noop,
                    branch_id: None,
                },
                IrStmt::Emit(Effect {
                    op: EffectOp::Delete,
                    target: "fs:<path>".into(),
                    reversible: Reversibility::No,
                    timing: Timing::immediate(),
                    evidence: vec!["src/rm.c:244".into()],
                    scope: Scope::Single,
                    detail: Some("unlinkat()".into()),
                    expires: None,
                }),
            ],
        );
        Ok(IrProgram {
            entries,
            functions,
            not_mapped: vec![],
            primary_source: "src/rm.c".into(),
        })
    }
}

#[test]
fn swappable_frontend_compiles_os_cli_through_same_walker() {
    let mut reg = FrontendRegistry::empty();
    reg.register(Box::new(MockOsRmFrontend));

    let tr = extract_action_with_registry(
        &reg,
        Path::new(CALENDAR_REPO),
        "cli.rm_interactive",
        Some("os-posix-mock"),
        Some("coreutils"),
    )
    .unwrap();

    assert_eq!(tr.status, MappingStatus::Mapped);
    assert_eq!(tr.triggers[0].surface, Surface::Cli);
    assert_eq!(tr.branches.len(), 2);

    let store = TransitionStore::new(vec![tr]);
    let mut accepted = BTreeMap::new();
    accepted.insert("user.confirm_dialog".into(), json!("accepted"));
    let res = store.before("coreutils", "cli.rm_interactive", &accepted);
    assert!(res.has_irreversible);
    assert_eq!(res.matching_branches[0].effects[0].target, "fs:<path>");
}

#[test]
fn full_calendar_app_extraction_covers_ui_hooks_and_mcp() {
    let lib = tlib::extract_repo(Path::new(CALENDAR_REPO)).unwrap();
    assert_eq!(lib.app, "calendar-app");
    assert_eq!(
        lib.frontends,
        vec!["js-oxc", "python-mcp", "python-cli", "shell-posix", "linux-os"]
    );

    // Byte-identical determinism across the whole repository
    let y1 = to_canonical_yaml(&lib);
    let y2 = to_canonical_yaml(&tlib::extract_repo(Path::new(CALENDAR_REPO)).unwrap());
    assert_eq!(y1, y2);

    let by_action: BTreeMap<_, _> = lib
        .actions
        .iter()
        .map(|a| (a.action.as_str(), a))
        .collect();

    // Must discover UI, PocketBase hooks, and Python MCP surfaces together
    for required in [
        "ui.deleteEvent",
        "ui.saveEvent",
        "ui.signInWithGoogle",
        "ui.signOut",
        "ui.copyMcpUrl",
        "ui.setView",
        "ui.setFilter",
        "ui.openEditEvent",
        "ui.closeMcpDialog",
        "ui.onKeydown",
        "ipc.broadcastChannel.message",
        "ipc.sse.events",
        "sw.install",
        "sw.activate",
        "sw.message",
        "sw.fetch",
        "http.get_sw_js",
        "http.get_manifest_webmanifest",
        "http.mcp_health",
        "hook.users.onRecordAuthWithOAuth2Request",
        "cli.invite.add",
        "cli.invite.remove",
        "cli.mcp_token.issue",
        "cli.mcp_token.revoke",
        "shell.deploy_deploy",
        "shell.scripts_dev",
        "os.compose.service.hca_calendar",
        "os.compose.service.hca_calendar_mcp",
        "hook.users.onRecordCreate",
        "hook.users.onRecordAfterCreateSuccess",
        "mcp.create_event",
        "mcp.update_event",
        "mcp.delete_event",
        "mcp.assign_person",
        "mcp.add_place",
        "mcp.list_events",
        "mcp.week_plan",
        "mcp.whoami",
    ] {
        assert!(
            by_action.contains_key(required),
            "missing extracted action {required}; got: {:?}",
            by_action.keys().collect::<Vec<_>>()
        );
    }

    // Verify ui.saveEvent splits into BOTH update (editing=true) and create (editing=false)
    let save = by_action["ui.saveEvent"];
    let save_ops: BTreeSet<EffectOp> = save
        .branches
        .iter()
        .flat_map(|b| &b.effects)
        .map(|e| e.op)
        .collect();
    assert!(save_ops.contains(&EffectOp::Create));
    assert!(save_ops.contains(&EffectOp::Update));
    assert!(
        save.branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.target == "db:pocketbase/places/:id"),
        "saveEvent must capture hidden rememberPlace side-effect on places"
    );

    // Verify mcp.delete_event captures irreversible delete + confirm_title_matches brake
    let mcp_del = by_action["mcp.delete_event"];
    assert!(
        mcp_del
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.op == EffectOp::Delete
                && e.target == "db:pocketbase/events/:id"
                && e.reversible == Reversibility::No)
    );
    assert!(
        mcp_del
            .branches
            .iter()
            .flat_map(|b| &b.guards)
            .any(|g| g.predicate == "user.confirm_title_matches")
    );

    // Verify signInWithGoogle links the invite-only hook gate
    let google = by_action["ui.signInWithGoogle"];
    assert!(
        google
            .branches
            .iter()
            .flat_map(|b| &b.guards)
            .any(|g| g.predicate == "auth.email_invited")
    );

    // Every canonical guard across the entire app must be valid in the upfront vocabulary
    for act in &lib.actions {
        for br in &act.branches {
            for g in &br.guards {
                assert!(
                    validate_predicate(&g.predicate, &g.value),
                    "Invalid vocab guard in {}: {:?}",
                    act.action,
                    g
                );
            }
        }
    }

    assert_eq!(
        lib.summary.not_mapped_surfaces,
        lib.not_mapped.len(),
        "summary must exactly reflect explicit not_mapped list"
    );
}

#[test]
fn explicit_not_mapped_never_silently_drops_unresolvable_listeners() {
    let src = r#"
function bind() {
  el.addEventListener(dynamicEventName, handler);
  btn.addEventListener("click", getDynamicHandler());
  getTarget().addEventListener("click", () => {});
}
"#
    .to_string();
    let lines = LineIndex::new("synthetic.js", src);
    let alloc = Allocator::default();
    let prog = parse_js(&alloc, &lines.source, true);
    let discovered = tlib::adapters::web_js::discover_all_event_bindings(&prog, &lines);
    assert_eq!(discovered.mapped.len(), 0);
    assert_eq!(discovered.not_mapped.len(), 3);
    assert!(discovered.not_mapped.iter().all(|n| n.evidence.starts_with("synthetic.js:")));
}

#[test]
fn shell_deploy_script_captures_irreversible_rsync_delete_and_trap() {
    let lib = tlib::extract_repo(Path::new(CALENDAR_REPO)).unwrap();
    let deploy = lib
        .actions
        .iter()
        .find(|a| a.action == "shell.deploy_deploy")
        .expect("missing shell.deploy_deploy");

    let all_effects: Vec<_> = deploy.branches.iter().flat_map(|b| &b.effects).collect();
    // rsync --delete -> irreversible cascade delete on remote SSH host
    assert!(
        all_effects
            .iter()
            .any(|e| e.op == EffectOp::Delete
                && e.target.starts_with("net:ssh/")
                && e.reversible == Reversibility::No
                && e.scope == Scope::Cascade),
        "deploy.sh must flag rsync --delete as irreversible cascade delete"
    );
    // trap 'rm -rf "$STAGE"' EXIT -> on_event timing
    assert!(
        all_effects
            .iter()
            .any(|e| e.op == EffectOp::Delete && e.timing.when == TimingPhase::OnEvent),
        "deploy.sh must capture EXIT trap cleanup with on_event timing"
    );
    // Conditional Cloudflare cache purge guarded by os.env_set
    assert!(
        deploy
            .branches
            .iter()
            .flat_map(|b| &b.guards)
            .any(|g| g.predicate == "os.env_set"),
        "deploy.sh must capture CLOUDFLARE_MASTER_API_TOKEN env guard"
    );
}

#[test]
fn python_cli_mcp_token_issue_captures_db_and_plaintext_secret_file() {
    let lib = tlib::extract_repo(Path::new(CALENDAR_REPO)).unwrap();
    let issue = lib
        .actions
        .iter()
        .find(|a| a.action == "cli.mcp_token.issue")
        .expect("missing cli.mcp_token.issue");

    let all_effects: Vec<_> = issue.branches.iter().flat_map(|b| &b.effects).collect();
    assert!(
        all_effects
            .iter()
            .any(|e| e.op == EffectOp::Create && e.target == "db:pocketbase/mcp_tokens/:id")
    );
    assert!(
        all_effects
            .iter()
            .any(|e| e.target == "fs:.secrets/mcp-tokens.txt")
    );
}

#[test]
fn real_linux_systemd_and_desktop_extraction_works_statically() {
    let systemd_dir = Path::new("/usr/lib/systemd/system");
    if systemd_dir.is_dir() {
        let lib = tlib::extract_repo(systemd_dir).unwrap();
        assert!(lib.frontends.contains(&"linux-os".to_string()));
        assert!(
            lib.summary.total_actions > 50,
            "expected >50 real Fedora systemd units, got {}",
            lib.summary.total_actions
        );
        // Verify fstrim.timer -> recurring timing + fstrim.service -> container/path guards
        if let Some(fstrim_timer) = lib
            .actions
            .iter()
            .find(|a| a.action == "os.systemd.timer.fstrim")
        {
            assert!(
                fstrim_timer
                    .branches
                    .iter()
                    .flat_map(|b| &b.effects)
                    .any(|e| e.timing.when == TimingPhase::Recurring)
            );
        }
    }

    let desktop_dir = Path::new("/usr/share/applications");
    if desktop_dir.is_dir() {
        let lib = tlib::extract_repo(desktop_dir).unwrap();
        assert!(lib.frontends.contains(&"linux-os".to_string()));
        assert!(
            lib.summary.total_actions > 10,
            "expected >10 real desktop applications, got {}",
            lib.summary.total_actions
        );
    }
}
