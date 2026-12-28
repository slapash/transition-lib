use std::fs;
use std::path::{Path, PathBuf};

use trans_state::audit::audit_library;
use trans_state::extract_repo;
use trans_state::frontend::FrontendRegistry;
use trans_state::schema::{EffectOp, Surface, TransitionLibrary};
use trans_state::vocab::validate_predicate;
use trans_state::yaml::to_canonical_yaml;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trans_state_py_cross_file_{}_{}",
        label,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create tempdir");
    dir
}

fn write_file(root: &Path, rel: &str, content: &str) {
    let full = root.join(rel);
    if let Some(parent) = full.parent() {
        fs::create_dir_all(parent).expect("create parent dirs");
    }
    fs::write(full, content).expect("write file");
}

fn assert_all_guards_valid(lib: &TransitionLibrary) {
    for action in &lib.actions {
        for branch in &action.branches {
            for guard in &branch.guards {
                assert!(
                    validate_predicate(&guard.predicate, &guard.value),
                    "invalid guard predicate in {} / {}: {} = {}",
                    action.action,
                    branch.id,
                    guard.predicate,
                    guard.value
                );
            }
        }
    }
}

#[test]
fn no_entry_point_drift_internal_modules_alone_emit_zero_actions() {
    let ids = FrontendRegistry::default().list_ids();
    assert_eq!(
        ids.len(),
        14,
        "registry must stay at the 14 pure trigger frontends; got {ids:?}"
    );
    assert!(
        !ids.contains(&"python-state"),
        "python-state must not be registered as a LanguageFrontend; got {ids:?}"
    );

    let tmp = make_temp_dir("internal_only");
    write_file(
        &tmp,
        "pkg/backup.py",
        r#"
import shutil
from pathlib import Path

def wipe_and_write(db_dir, data):
    shutil.rmtree(db_dir)
    Path(db_dir).write_bytes(data)
"#,
    );

    let err = extract_repo(&tmp).expect_err("internal-only Python module must not emit fake triggers");
    assert!(
        err.contains("no registered language frontend supports"),
        "unexpected error: {err}"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn python_cli_traces_cross_file_delete_before_replace_and_atomic_writes() {
    let tmp = make_temp_dir("cli_cross_file");

    write_file(&tmp, "pkg/__init__.py", "");
    write_file(
        &tmp,
        "pkg/backup.py",
        r#"
import os
import shutil

def restore_db_pages(src_tmp, db_dir):
    shutil.rmtree(db_dir)
    os.replace(src_tmp, db_dir)
"#,
    );
    write_file(
        &tmp,
        "pkg/store.py",
        r#"
import os
from pathlib import Path

def save_direct(target, payload):
    Path(target).write_bytes(payload)

def save_atomic(target, payload):
    tmp = Path(target).with_suffix(".tmp")
    tmp.write_bytes(payload)
    os.replace(tmp, target)
"#,
    );
    write_file(
        &tmp,
        "cli.py",
        r#"
import argparse
from pkg.backup import restore_db_pages
from pkg.store import (
    save_direct,
    save_atomic,
)

def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("restore")
    sub.add_parser("save-direct")
    sub.add_parser("save-atomic")
    args = parser.parse_args()
    if args.cmd == "restore":
        restore_db_pages(args.src, args.dst)
    elif args.cmd == "save-direct":
        save_direct(args.path, b"raw")
    elif args.cmd == "save-atomic":
        save_atomic(args.path, b"raw")

if __name__ == "__main__":
    main()
"#,
    );

    let lib = extract_repo(&tmp).expect("python-cli extraction should succeed");
    assert_all_guards_valid(&lib);

    let action_names: Vec<&str> = lib.actions.iter().map(|a| a.action.as_str()).collect();
    assert_eq!(
        action_names,
        vec!["cli.cli.restore", "cli.cli.save-atomic", "cli.cli.save-direct"],
        "expected only the 3 real Surface::Cli actions; got {action_names:?}"
    );
    for action in &lib.actions {
        assert!(!action.action.starts_with("py."));
        for tr in &action.triggers {
            assert_eq!(tr.surface, Surface::Cli);
        }
    }

    let report = audit_library(&lib);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "TLIB002" && f.action == "cli.cli.restore"),
        "expected TLIB002 on cli.cli.restore; findings: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "TLIB003" && f.action == "cli.cli.save-direct"),
        "expected TLIB003 on cli.cli.save-direct; findings: {:?}",
        report.findings
    );
    assert!(
        !report
            .findings
            .iter()
            .any(|f| f.rule_id == "TLIB003" && f.action == "cli.cli.save-atomic"),
        "expected 0 TLIB003 findings on cli.cli.save-atomic; findings: {:?}",
        report.findings
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn python_web_discovers_package_router_and_traces_cross_file_shared_state() {
    let tmp = make_temp_dir("web_shared_state");

    write_file(&tmp, "myapp/__init__.py", "");
    write_file(&tmp, "myapp/services/__init__.py", "");
    write_file(
        &tmp,
        "myapp/services/sessions.py",
        r#"
from pathlib import Path

_ACTIVE_SESSIONS = {}

def open_session(sid, user):
    _ACTIVE_SESSIONS[sid] = {"user": user, "state": "open"}
    Path("/var/lib/app/sessions.json").write_text("open")

def touch_session(sid):
    _ACTIVE_SESSIONS[sid] = {"state": "active"}

def pause_session(sid):
    _ACTIVE_SESSIONS[sid] = {"state": "paused"}

def close_session(sid):
    _ACTIVE_SESSIONS.pop(sid, None)
"#,
    );
    write_file(&tmp, "myapp/web_routers/__init__.py", "");
    write_file(
        &tmp,
        "myapp/web_routers/sessions.py",
        r#"
from fastapi import APIRouter
from myapp.services.sessions import (
    open_session,
    touch_session,
    pause_session,
    close_session,
)

router = APIRouter()

@router.post("/sessions/open")
def api_open(sid: str, user: str):
    open_session(sid, user)
    return {"ok": True}

@router.post("/sessions/touch")
def api_touch(sid: str):
    touch_session(sid)
    return {"ok": True}

@router.post("/sessions/pause")
def api_pause(sid: str):
    pause_session(sid)
    return {"ok": True}

@router.delete("/sessions/close")
def api_close(sid: str):
    close_session(sid)
    return {"ok": True}
"#,
    );

    let lib = extract_repo(&tmp).expect("python-web should discover package router");
    assert_all_guards_valid(&lib);

    assert_eq!(
        lib.actions.len(),
        4,
        "expected only the 4 real Surface::Http actions; got {:?}",
        lib.actions.iter().map(|a| &a.action).collect::<Vec<_>>()
    );
    for action in &lib.actions {
        assert!(!action.action.starts_with("py."));
        assert_eq!(action.triggers.len(), 1);
        assert_eq!(action.triggers[0].surface, Surface::Http);
    }

    let report = audit_library(&lib);
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "TS101" && f.rule_name == "SPAGHETTI_STATE_HUB"),
        "expected TS101 (SPAGHETTI_STATE_HUB); findings: {:?}",
        report.findings
    );
    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "TLIB003" && f.action == "http.post_sessions_open"),
        "expected TLIB003 on http.post_sessions_open; findings: {:?}",
        report.findings
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn python_cli_lazy_import_inside_function_and_determinism() {
    let tmp = make_temp_dir("cli_lazy_det");

    write_file(&tmp, "pkg/__init__.py", "");
    write_file(
        &tmp,
        "pkg/worker.py",
        r#"
import shutil

def run_purge(target_dir, confirmed):
    if not confirmed:
        return False
    shutil.rmtree(target_dir)
    return True
"#,
    );
    write_file(
        &tmp,
        "cli.py",
        r#"
import argparse

def main():
    parser = argparse.ArgumentParser()
    sub = parser.add_subparsers(dest="cmd")
    sub.add_parser("purge")
    args = parser.parse_args()
    if args.cmd == "purge":
        from pkg.worker import run_purge
        run_purge(args.target, args.confirm)

if __name__ == "__main__":
    main()
"#,
    );

    let lib1 = extract_repo(&tmp).expect("first extraction should succeed");
    let lib2 = extract_repo(&tmp).expect("second extraction should succeed");

    assert_all_guards_valid(&lib1);
    assert_all_guards_valid(&lib2);

    assert_eq!(lib1.actions.len(), 1);
    assert_eq!(lib1.actions[0].action, "cli.cli.purge");
    let has_delete = lib1.actions[0]
        .branches
        .iter()
        .flat_map(|b| &b.effects)
        .any(|e| e.op == EffectOp::Delete);
    assert!(
        has_delete,
        "lazy imported run_purge should propagate Delete effect; got {:?}",
        lib1.actions[0].branches
    );

    let has_confirm_guard = lib1.actions[0]
        .branches
        .iter()
        .flat_map(|b| &b.guards)
        .any(|g| g.predicate == "user.confirm_dialog");
    assert!(
        has_confirm_guard,
        "inlined run_purge should preserve GuardReturn confirm guard; got {:?}",
        lib1.actions[0].branches
    );

    let yaml1 = to_canonical_yaml(&lib1);
    let yaml2 = to_canonical_yaml(&lib2);
    assert_eq!(yaml1, yaml2, "canonical YAML output must be byte-identical across runs");

    let _ = fs::remove_dir_all(&tmp);
}
