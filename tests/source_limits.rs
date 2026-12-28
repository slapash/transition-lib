use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::Value;

struct Repo(PathBuf);

impl Repo {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "trans_state_limits_{}_{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, path: &str, source: &str, bytes: usize) {
        let path = self.0.join(path);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut data = source.as_bytes().to_vec();
        data.resize(bytes, b' ');
        fs::write(path, data).unwrap();
    }

    fn run(&self, cmd: &str, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_trans-state"))
            .args([cmd, "--repo"])
            .arg(&self.0)
            .args(["--format", "json"])
            .args(args)
            .output()
            .unwrap()
    }
}

impl Drop for Repo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const HANDLER: &str =
    "const { ipcMain } = require('electron');\nipcMain.handle('prefs:set', () => true);";

#[test]
fn warns_once_for_eligible_files_only_and_preserves_json() {
    let repo = Repo::new();
    repo.write("electron/main.ts", HANDLER, 524_289);
    repo.write(
        "at_limit.js",
        "const { ipcRenderer } = require('electron');\nipcRenderer.invoke('prefs:set');",
        524_288,
    );
    for excluded in ["dist/ignored.js", "bundle.min.js", "other.bin"] {
        repo.write(excluded, "", 524_289);
    }
    let output = repo.run("extract", &[]);
    let err = String::from_utf8(output.stderr).unwrap();
    assert!(output.status.success(), "{err}");
    let manifest: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(err.contains("warning:") && err.contains("skipped"), "{err}");
    assert_eq!(err.matches("electron/main.ts").count(), 1, "{err}");
    assert!(err.contains("524289") && err.contains("524288"), "{err}");
    assert!(!err.contains("[y/N]"));
    for other in ["at_limit.js", "ignored.js", "bundle.min.js", "other.bin"] {
        assert!(!err.contains(other), "{err}");
    }
    let skips: Vec<_> = manifest["not_mapped"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| n["kind"] == "source_size_limit")
        .collect();
    assert_eq!(skips.len(), 1);
    assert_eq!(skips[0]["selector"], "electron/main.ts");
    assert!(manifest["source_hashes"]["electron/main.ts"].is_null());
}

#[test]
fn size_override_restores_cross_file_links() {
    let repo = Repo::new();
    repo.write("main.ts", HANDLER, 524_289);
    repo.write(
        "preload.js",
        "const { ipcRenderer } = require('electron');\nipcRenderer.invoke('prefs:set');",
        92,
    );
    let args = ["--frontend", "gui-electron"];
    let baseline = repo.run("extract", &args);
    let err = String::from_utf8(baseline.stderr).unwrap();
    assert!(err.contains("--max-file-bytes max"), "{err}");
    let partial: Value = serde_json::from_slice(&baseline.stdout).unwrap();
    assert!(
        partial["not_mapped"]
            .as_array()
            .unwrap()
            .iter()
            .any(|n| n["kind"] == "ipc_orphan_channel")
    );
    for limit in ["524289", "max"] {
        let output = repo.run("extract", &[args[0], args[1], "--max-file-bytes", limit]);
        let err = String::from_utf8(output.stderr).unwrap();
        assert!(output.status.success() && err.is_empty(), "{err}");
        let full: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(full["source_hashes"]["main.ts"].is_string());
        assert!(
            full["not_mapped"].as_array().unwrap().is_empty(),
            "{}",
            full["not_mapped"]
        );
    }
}

#[test]
fn a_single_retry_includes_only_files_within_the_hard_limit() {
    use trans_state::extract_repo_with_registry;
    use trans_state::frontend::{FrontendRegistry, MAX_FILE_BYTES};
    let repo = Repo::new();
    repo.write("main.ts", HANDLER, 524_289);
    fs::File::create(repo.0.join("huge.ts"))
        .unwrap()
        .set_len(MAX_FILE_BYTES + 1)
        .unwrap();
    let mut reg = FrontendRegistry::default();
    reg.on_skipped(|skipped, _| {
        assert_eq!(skipped.len(), 2);
        true
    });
    let extract = |registry: &FrontendRegistry| {
        extract_repo_with_registry(registry, &repo.0, None, None).unwrap()
    };
    let retry = extract(&reg);
    assert!(retry.source_hashes.contains_key("main.ts"));
    assert_eq!(retry.not_mapped.len(), 1);
    assert_eq!(retry.not_mapped[0].selector, "huge.ts");
    assert!(
        retry.not_mapped[0]
            .reason
            .contains(&MAX_FILE_BYTES.to_string())
    );
    let mut max = FrontendRegistry::default();
    max.set_file_limit("max".parse().unwrap());
    assert_eq!(retry, extract(&max));
}

#[test]
fn saved_reports_carry_coverage_warnings_not_audit_findings() {
    let repo = Repo::new();
    repo.write("index.html", "<html></html>", 13);
    repo.write("src/big.js", "// large file", 133);
    let output = repo.run(
        "extract",
        &["--frontend", "js-oxc", "--max-file-bytes", "128"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let manifest = repo.0.join("test.transitions.json");
    fs::write(&manifest, output.stdout).unwrap();
    for (cmd, format) in [
        ("audit", "json"),
        ("audit", "text"),
        ("audit", "sarif"),
        ("graph", "json"),
        ("graph", "dot"),
        ("graph", "mermaid"),
    ] {
        let out = Command::new(env!("CARGO_BIN_EXE_trans-state"))
            .args([cmd, "--manifest"])
            .arg(&manifest)
            .args(["--format", format])
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(
            out.status.success() && text.contains("src/big.js"),
            "{cmd} {format}: {text}"
        );
        if format == "json" {
            let report: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(report["warnings"].as_array().unwrap().len(), 1);
            if cmd == "audit" {
                assert_eq!(report["summary"]["total_findings"], 0);
            }
        }
        if format == "sarif" {
            let report: Value = serde_json::from_str(&text).unwrap();
            let run = &report["runs"][0];
            assert_eq!(
                run["invocations"][0]["toolExecutionNotifications"][0]["level"],
                "warning"
            );
            assert_eq!(run["results"], serde_json::json!([]));
        }
    }
}

#[test]
fn directly_lowered_sources_report_skips_too() {
    use trans_state::frontend::LanguageFrontend;
    use trans_state::frontends::gui_desktop_ipc::GuiElectronFrontend;
    let repo = Repo::new();
    repo.write("main.ts", HANDLER, 524_289);
    let ir = GuiElectronFrontend.lower(&repo.0).unwrap();
    assert!(
        ir.not_mapped
            .iter()
            .any(|item| item.kind == "source_size_limit" && item.selector == "main.ts")
    );
}

#[test]
fn skipped_files_are_not_entry_points() {
    let repo = Repo::new();
    repo.write("main.ts", HANDLER, 524_289);
    let out = repo.run("extract", &["--frontend", "gui-electron"]);
    assert!(out.status.success());
    let manifest: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(manifest["summary"]["total_entry_points"], 0);
    assert_eq!(manifest["summary"]["not_mapped_surfaces"], 0);
    assert_eq!(manifest["not_mapped"][0]["kind"], "source_size_limit");
}

#[test]
fn failed_automatic_detection_explains_size_exclusions_to_library_callers() {
    let repo = Repo::new();
    repo.write("main.ts", HANDLER, 524_289);
    let err = trans_state::extract_repo(&repo.0).unwrap_err();
    assert!(
        err.contains("main.ts") && err.contains("524289") && err.contains("524288"),
        "{err}"
    );
}

#[test]
fn invalid_limits_fail_before_scanning() {
    let repo = Repo::new();
    for bad in ["0", "16777217", "oops"] {
        let output = repo.run("extract", &["--max-file-bytes", bad]);
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("expected 1..=16777216"));
    }
}

#[test]
fn already_at_max_warns_without_suggesting_an_impossible_retry() {
    let repo = Repo::new();
    fs::File::create(repo.0.join("oversized.ts"))
        .unwrap()
        .set_len(16_777_217)
        .unwrap();
    let out = repo.run(
        "extract",
        &["--frontend", "gui-electron", "--max-file-bytes", "max"],
    );
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(out.status.success(), "{err}");
    assert!(
        err.contains("oversized.ts") && err.contains("16 MiB maximum"),
        "{err}"
    );
    assert!(
        !err.contains("--max-file-bytes max") && !err.contains("[y/N]"),
        "{err}"
    );
}
