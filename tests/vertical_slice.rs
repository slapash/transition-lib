//! Vertical-slice verification suite for the pure-Rust `trans-state` extractor.

use std::collections::BTreeMap;
use std::path::Path;

use oxc_allocator::Allocator;
use oxc_ast::ast::Statement;
use serde_json::json;

use trans_state::adapters::web_js::normalize_guard;
use trans_state::extract_action_with_registry;
use trans_state::frontend::{FrontendRegistry, LanguageFrontend};
use trans_state::frontends::js::{LineIndex, parse_js};
use trans_state::ir::{IrEntry, IrProgram, IrStmt};
use trans_state::query::TransitionStore;
use trans_state::schema::{
    ConditionGuard, Effect, EffectOp, MappingStatus, Outcome, Reversibility, Scope, Surface,
    Timing, Trigger,
};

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
        Path::new(env!("CARGO_MANIFEST_DIR")),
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
    let discovered = trans_state::adapters::web_js::discover_all_event_bindings(&prog, &lines);
    assert_eq!(discovered.mapped.len(), 0);
    assert_eq!(discovered.not_mapped.len(), 3);
    assert!(discovered.not_mapped.iter().all(|n| n.evidence.starts_with("synthetic.js:")));
}
