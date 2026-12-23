use std::path::Path;

use tlib::frontend::{FrontendRegistry, LanguageFrontend};
use tlib::frontends::python_web::PythonWebFrontend;
use tlib::schema::{ActionTransition, EffectOp, Reversibility, Surface, TimingPhase, TransitionLibrary};
use tlib::vocab::validate_predicate;

fn extract_with_python_web(repo_root: &Path) -> TransitionLibrary {
    let mut reg = FrontendRegistry::empty();
    reg.register(Box::new(PythonWebFrontend));
    tlib::extract_repo_with_registry(&reg, repo_root, Some("python-web"), None)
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
            assert_eq!(tr.event, "http_request", "{} event must be http_request", action.action);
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

#[test]
fn pxe_control_flask_extraction_and_determinism() {
    let root = Path::new("/home/omar/workspace/pxe-control");
    assert!(root.is_dir(), "expected /home/omar/workspace/pxe-control on disk");
    assert!(PythonWebFrontend.supports(root));

    let lib1 = extract_with_python_web(root);
    let lib2 = extract_with_python_web(root);

    let json1 = serde_json::to_string_pretty(&lib1).expect("serialize lib1");
    let json2 = serde_json::to_string_pretty(&lib2).expect("serialize lib2");
    assert_eq!(json1, json2, "pxe-control extraction must be byte-deterministic");

    assert_http_triggers(&lib1);
    assert_all_guards_valid(&lib1);

    eprintln!(
        "pxe-control summary: {} actions, {} mapped, {} partial, {} not_mapped",
        lib1.summary.total_actions,
        lib1.summary.mapped_actions,
        lib1.summary.partial_actions,
        lib1.summary.not_mapped_surfaces,
    );

    // Every Flask route in app.py must be extracted.
    for selector in [
        "GET /healthz",
        "GET /",
        "GET /api/state",
        "POST /api/preview",
        "GET /api/diagnostics",
        "GET /api/diagnostics/<attempt>",
        "POST /api/install-switch",
        "POST /api/arm",
        "GET /boot/permit/<run>",
        "POST /api/disarm",
    ] {
        let _ = find_by_selector(&lib1, selector);
    }

    // POST /api/preview writes deployment bundle & control files.
    let preview = find_by_selector(&lib1, "POST /api/preview");
    let preview_fs_targets: Vec<&str> = preview
        .branches
        .iter()
        .flat_map(|b| &b.effects)
        .filter(|e| e.target.starts_with("fs:"))
        .map(|e| e.target.as_str())
        .collect();
    assert!(
        preview_fs_targets.iter().any(|t| t.contains("global.json")),
        "POST /api/preview should write global.json; got {preview_fs_targets:?}"
    );
    assert!(
        preview_fs_targets.iter().any(|t| t.contains("selected.json")),
        "POST /api/preview should write selected.json; got {preview_fs_targets:?}"
    );
    assert!(
        preview_fs_targets.iter().any(|t| t.contains("selected.cmd")),
        "POST /api/preview should write boot/selected.cmd; got {preview_fs_targets:?}"
    );
    assert!(
        preview_fs_targets.iter().any(|t| t.contains("profile.json")),
        "POST /api/preview should write profile.json; got {preview_fs_targets:?}"
    );

    // POST /api/install-switch writes global.json and validates JSON input.
    let switch = find_by_selector(&lib1, "POST /api/install-switch");
    assert!(
        switch
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.target.contains("global.json")),
        "POST /api/install-switch should write global.json"
    );
    assert!(
        switch
            .branches
            .iter()
            .flat_map(|b| &b.guards)
            .any(|g| g.predicate == "input.json_valid"),
        "POST /api/install-switch should normalize JSON payload guard to input.json_valid"
    );

    // POST /api/disarm writes global.json.
    let disarm = find_by_selector(&lib1, "POST /api/disarm");
    assert!(
        disarm
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.target.contains("global.json")),
        "POST /api/disarm should write global.json"
    );

    // POST /api/arm is retired and returns HTTP 410 Rejected.
    let arm = find_by_selector(&lib1, "POST /api/arm");
    assert!(
        arm.branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.op == EffectOp::Rejected),
        "POST /api/arm should emit Rejected effect for 410"
    );

    // Unrecognized Flask decorators must be recorded in not_mapped (never dropped).
    assert!(
        lib1.not_mapped
            .iter()
            .any(|n| n.kind.contains("before_request")),
        "expected @app.before_request in not_mapped; got {:?}",
        lib1.not_mapped
    );
}

#[test]
fn comfyui_aiohttp_extraction_timing_sinks_and_determinism() {
    let root = Path::new("/home/omar/workspace/comfyui");
    assert!(root.is_dir(), "expected /home/omar/workspace/comfyui on disk");
    assert!(PythonWebFrontend.supports(root));

    let lib1 = extract_with_python_web(root);
    let lib2 = extract_with_python_web(root);

    let json1 = serde_json::to_string_pretty(&lib1).expect("serialize lib1");
    let json2 = serde_json::to_string_pretty(&lib2).expect("serialize lib2");
    assert_eq!(json1, json2, "comfyui extraction must be byte-deterministic");

    assert_http_triggers(&lib1);
    assert_all_guards_valid(&lib1);

    eprintln!(
        "comfyui summary: {} actions, {} mapped, {} partial, {} not_mapped",
        lib1.summary.total_actions,
        lib1.summary.mapped_actions,
        lib1.summary.partial_actions,
        lib1.summary.not_mapped_surfaces,
    );

    // Internal routes from api_server/routes/internal/internal_routes.py must also be discovered.
    let _ = find_by_selector(&lib1, "GET /logs");
    let _ = find_by_selector(&lib1, "PATCH /logs/subscribe");
    let _ = find_by_selector(&lib1, "GET /files/{directory_type}");

    // POST /prompt -> Deferred CREATE proc:comfyui/prompt_queue with cancellable_by + on_cancel!
    let post_prompt = find_by_selector(&lib1, "POST /prompt");
    let enqueue_eff = post_prompt
        .branches
        .iter()
        .flat_map(|b| &b.effects)
        .find(|e| e.op == EffectOp::Create && e.target == "proc:comfyui/prompt_queue")
        .expect("POST /prompt must emit CREATE proc:comfyui/prompt_queue");
    assert_eq!(enqueue_eff.timing.when, TimingPhase::Deferred);
    assert_eq!(enqueue_eff.timing.delay.as_deref(), Some("async_worker_queue"));
    assert_eq!(
        enqueue_eff.timing.cancellable_by.as_deref(),
        Some("POST /api/jobs/cancel")
    );
    assert_eq!(
        enqueue_eff.timing.on_cancel.as_deref(),
        Some("aborts_queued_execution")
    );

    // POST /queue -> irreversible DELETE proc:comfyui/prompt_queue
    let post_queue = find_by_selector(&lib1, "POST /queue");
    assert!(
        post_queue.branches.iter().flat_map(|b| &b.effects).any(|e| {
            e.op == EffectOp::Delete
                && e.target == "proc:comfyui/prompt_queue"
                && e.reversible == Reversibility::No
        }),
        "POST /queue must emit irreversible DELETE proc:comfyui/prompt_queue"
    );

    // POST /history -> irreversible DELETE db:comfyui/history
    let post_history = find_by_selector(&lib1, "POST /history");
    assert!(
        post_history.branches.iter().flat_map(|b| &b.effects).any(|e| {
            e.op == EffectOp::Delete
                && e.target == "db:comfyui/history"
                && e.reversible == Reversibility::No
        }),
        "POST /history must emit irreversible DELETE db:comfyui/history"
    );

    // POST /interrupt -> STATE_CHANGE proc:comfyui/execution
    let post_interrupt = find_by_selector(&lib1, "POST /interrupt");
    assert!(
        post_interrupt.branches.iter().flat_map(|b| &b.effects).any(|e| {
            e.op == EffectOp::StateChange
                && e.target == "proc:comfyui/execution"
                && e.detail.as_deref() == Some("interrupt active workflow execution")
        }),
        "POST /interrupt must emit STATE_CHANGE proc:comfyui/execution"
    );

    // POST /free -> INVALIDATE proc:comfyui/vram_cache
    let post_free = find_by_selector(&lib1, "POST /free");
    assert!(
        post_free.branches.iter().flat_map(|b| &b.effects).any(|e| {
            e.op == EffectOp::Invalidate && e.target == "proc:comfyui/vram_cache"
        }),
        "POST /free must emit INVALIDATE proc:comfyui/vram_cache"
    );

    // GET /system_stats only READS get_free_memory() — must NOT falsely emit INVALIDATE vram_cache!
    let sys_stats = find_by_selector(&lib1, "GET /system_stats");
    assert!(
        !sys_stats
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.op == EffectOp::Invalidate && e.target == "proc:comfyui/vram_cache"),
        "GET /system_stats must not falsely invalidate vram_cache on get_free_memory()"
    );

    // POST /upload/image -> interprocedural fs: write via store_image_upload
    let upload_image = find_by_selector(&lib1, "POST /upload/image");
    assert!(
        upload_image
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.target.starts_with("fs:") && matches!(e.op, EffectOp::Create | EffectOp::Update)),
        "POST /upload/image must capture fs: write; got {:?}",
        upload_image.branches
    );

    // POST /upload/mask -> interprocedural fs: write via image_upload / image_save_function
    let upload_mask = find_by_selector(&lib1, "POST /upload/mask");
    assert!(
        upload_mask
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.target.starts_with("fs:") && matches!(e.op, EffectOp::Create | EffectOp::Update)),
        "POST /upload/mask must capture fs: write; got {:?}",
        upload_mask.branches
    );

    // POST /api/jobs/cancel -> JSON guard + interprocedural cancel effects
    let cancel_batch = find_by_selector(&lib1, "POST /api/jobs/cancel");
    assert!(
        cancel_batch
            .branches
            .iter()
            .flat_map(|b| &b.guards)
            .any(|g| g.predicate == "input.json_valid"),
        "POST /api/jobs/cancel must normalize JSONDecodeError guard to input.json_valid"
    );
    assert!(
        cancel_batch
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.target == "proc:comfyui/execution" || e.target == "proc:comfyui/prompt_queue"),
        "POST /api/jobs/cancel must trace into _cancel_job_by_id"
    );

    // POST /api/jobs/{job_id}/cancel -> interprocedural cancel effects via _cancel_job_by_id
    let cancel_one = find_by_selector(&lib1, "POST /api/jobs/{job_id}/cancel");
    assert!(
        cancel_one
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.target == "proc:comfyui/execution" || e.target == "proc:comfyui/prompt_queue"),
        "POST /api/jobs/{{job_id}}/cancel must trace into _cancel_job_by_id"
    );

    // Dynamic add_routes calls must be flagged in not_mapped.
    assert!(
        lib1.not_mapped.iter().any(|n| n.kind == "add_routes"),
        "expected dynamic add_routes entries in not_mapped"
    );
}

#[test]
fn supports_and_synthetic_helpers_subprocess_and_dynamic_routes() {
    let tmp = std::env::temp_dir().join(format!("tlib_pyweb_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("create tempdir");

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
