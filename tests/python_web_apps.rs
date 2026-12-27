use std::path::Path;

use trans_state::frontend::{FrontendRegistry, LanguageFrontend};
use trans_state::frontends::python_web::PythonWebFrontend;
use trans_state::schema::{ActionTransition, EffectOp, Surface, TransitionLibrary};
use trans_state::vocab::validate_predicate;

fn extract_with_python_web(repo_root: &Path) -> TransitionLibrary {
    let mut reg = FrontendRegistry::empty();
    reg.register(Box::new(PythonWebFrontend));
    trans_state::extract_repo_with_registry(&reg, repo_root, Some("python-web"), None)
        .expect("python-web extraction should succeed")
}

fn find_by_selector<'a>(lib: &'a TransitionLibrary, selector: &str) -> &'a ActionTransition {
    lib.actions
        .iter()
        .find(|a| a.triggers.iter().any(|t| t.selector == selector))
        .unwrap_or_else(|| {
            let selectors: Vec<&str> = lib
                .actions
                .iter()
                .flat_map(|a| a.triggers.iter().map(|t| t.selector.as_str()))
                .collect();
            panic!("missing route selector '{selector}'; found: {selectors:?}");
        })
}

fn assert_all_guards_valid(lib: &TransitionLibrary) {
    for action in &lib.actions {
        for branch in &action.branches {
            for g in &branch.guards {
                assert!(
                    validate_predicate(&g.predicate, &g.value),
                    "invalid vocab guard in {} / {}: {} = {}",
                    action.action,
                    branch.id,
                    g.predicate,
                    g.value
                );
            }
        }
    }
}

fn assert_http_triggers(lib: &TransitionLibrary) {
    for action in &lib.actions {
        assert!(!action.triggers.is_empty(), "{} has no triggers", action.action);
        for tr in &action.triggers {
            assert_eq!(tr.surface, Surface::Http, "{} trigger must be Http", action.action);
            assert_eq!(tr.event, "http_request", "{} trigger event must be http_request", action.action);
            assert!(!tr.evidence.is_empty(), "{} trigger missing evidence", action.action);
            assert!(
                tr.evidence[0].contains(':'),
                "{} trigger evidence '{}' must be file:line",
                action.action,
                tr.evidence[0]
            );
        }
    }
}

fn python_web_temp_dir(label: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trans_state_pyweb_test_{}_{}",
        label,
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create tempdir");
    dir
}

#[test]
fn supports_and_synthetic_helpers_subprocess_and_dynamic_routes() {
    let tmp = python_web_temp_dir("helpers");

    // Non-web Python repo must not match supports().
    std::fs::write(tmp.join("plain.py"), "def hello():\n    return 42\n").unwrap();
    assert!(!PythonWebFrontend.supports(&tmp));

    // Flask app with interprocedural generate_all, subprocess.run, dynamic add_url_rule, and unmapped decorator.
    let app_py = r#"
from flask import Flask
import subprocess
from pathlib import Path

app = Flask(__name__)

def generate_all(out_dir):
    Path(out_dir).write_text("generated")

@app.route("/build", methods=["POST"])
def build():
    generate_all("/tmp/out.cfg")
    subprocess.run(["rm", "-rf", "/tmp/cache"])
    return "ok"

@app.route("/dyn", methods=["POST"])
def dyn(cmd):
    subprocess.run(cmd)
    return "ok"

@app.custom_hook
def hook():
    pass

app.add_url_rule("/extra", "extra", build)
"#;
    std::fs::write(tmp.join("app.py"), app_py).unwrap();
    assert!(PythonWebFrontend.supports(&tmp));

    let lib = extract_with_python_web(&tmp);
    assert_http_triggers(&lib);
    assert_all_guards_valid(&lib);

    let build = find_by_selector(&lib, "POST /build");
    let build_effects: Vec<_> = build.branches.iter().flat_map(|b| &b.effects).collect();
    assert!(
        build_effects.iter().any(|e| e.target.starts_with("fs:")),
        "POST /build should capture write_text inside generate_all; got {build_effects:?}"
    );
    assert!(
        build_effects.iter().any(|e| e.op == EffectOp::Delete),
        "POST /build should classify subprocess.run(['rm', '-rf', ...]) as DELETE; got {build_effects:?}"
    );

    let dyn_route = find_by_selector(&lib, "POST /dyn");
    assert!(
        dyn_route
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.op == EffectOp::UnknownEffect),
        "POST /dyn with dynamic subprocess cmd must emit UNKNOWN_EFFECT"
    );

    assert!(lib.not_mapped.iter().any(|n| n.kind == "add_url_rule"));
    assert!(lib.not_mapped.iter().any(|n| n.kind == "@app.custom_hook"));

    let _ = std::fs::remove_dir_all(&tmp);
}
