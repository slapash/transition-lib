//! End-to-end integration tests for spaghetti state detection (TS101-TS104),
//! async/optimistic deadlock detection (TS201-TS202), and `trans-state graph` export.

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use trans_state::audit::audit_library;
use trans_state::extract_repo_with_registry;
use trans_state::frontend::FrontendRegistry;
use trans_state::graph::{
    build_transition_graph, format_graph_dot, format_graph_json, format_graph_mermaid,
};

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trans_state_spaghetti_{pid}_{n}_{label}"));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn detects_spaghetti_hub_asymmetric_flag_blind_overwrite_mutate_before_guard_and_deadlocks() {
    let dir = make_temp_dir("electron_spaghetti");
    let _guard = TempDirGuard(dir.clone());

    fs::write(
        dir.join("package.json"),
        r#"{ "name": "spaghetti-app", "dependencies": { "electron": "^35.0.0" } }"#,
    )
    .unwrap();

    fs::write(
        dir.join("preload.ts"),
        r#"import { contextBridge, ipcRenderer } from 'electron';
contextBridge.exposeInMainWorld('desktopApi', {
  a1: () => ipcRenderer.invoke('hub:a1'),
  a2: () => ipcRenderer.invoke('hub:a2'),
  a3: () => ipcRenderer.invoke('hub:a3'),
  a4: () => ipcRenderer.invoke('hub:a4'),
  setPending: () => ipcRenderer.send('auth:request'),
  readPending: () => ipcRenderer.invoke('auth:check'),
  resize: () => ipcRenderer.send('win:resize'),
  exportSignins: () => ipcRenderer.invoke('signin:export'),
});
"#,
    )
    .unwrap();

    fs::write(
        dir.join("renderer.ts"),
        r#"export async function startExport() {
  $route.set('progress');
  await window.desktopApi.exportSignins();
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("main.ts"),
        r#"import { ipcMain } from 'electron';
import { spawn } from 'node:child_process';

let hubState = 'init';
let pendingAuth = false;
const savedBounds = new Map();

ipcMain.handle('hub:a1', () => { hubState = 'a1'; });
ipcMain.handle('hub:a2', () => { hubState = 'a2'; });
ipcMain.handle('hub:a3', () => { hubState = 'a3'; });
ipcMain.handle('hub:a4', () => { hubState = 'a4'; });

ipcMain.on('auth:request', () => { pendingAuth = true; });
ipcMain.handle('auth:check', () => {
  if (pendingAuth) { return true; }
  return false;
});

ipcMain.on('win:resize', (win: any) => {
  savedBounds.delete(win);
  if (win.isMaximized()) { return; }
  win.setBounds({ x: 0, y: 0, width: 800, height: 600 });
});

ipcMain.handle('signin:export', () => new Promise((resolve) => {
  const child = spawn('python3', ['export.py']);
  setTimeout(() => {
    child.kill();
  }, 90000);
  child.on('close', () => resolve(true));
}));
"#,
    )
    .unwrap();

    let reg = FrontendRegistry::default();
    let lib = extract_repo_with_registry(&reg, &dir, Some("gui-electron"), Some("spaghetti-app"))
        .expect("extract spaghetti-app");

    let report = audit_library(&lib);
    let ids: Vec<&str> = report.findings.iter().map(|f| f.rule_id.as_str()).collect();

    assert!(ids.contains(&"TS101"), "missing TS101 (spaghetti hub): {ids:?}");
    assert!(ids.contains(&"TS102"), "missing TS102 (asymmetric flag): {ids:?}");
    assert!(ids.contains(&"TS103"), "missing TS103 (blind overwrite): {ids:?}");
    assert!(ids.contains(&"TS104"), "missing TS104 (mutate-before-guard): {ids:?}");
    assert!(ids.contains(&"TS201"), "missing TS201 (unsettled timeout kill): {ids:?}");
    assert!(ids.contains(&"TS202"), "missing TS202 (optimistic UI no catch): {ids:?}");

    let graph = build_transition_graph(&lib);
    assert!(graph.spaghetti_score > 0, "expected non-zero spaghetti score");
    assert_eq!(graph.spaghetti_hubs, 1);
    assert!(!graph.suggestions.is_empty());

    let mermaid = format_graph_mermaid(&graph);
    assert!(mermaid.contains("flowchart LR"));
    assert!(mermaid.contains("hubState"));

    let dot = format_graph_dot(&graph);
    assert!(dot.contains("digraph TransState"));

    let j = format_graph_json(&graph);
    assert!(j["spaghetti_score"].as_u64().unwrap() > 0);
}

#[test]
fn tauri_optimistic_ui_invoke_without_catch_triggers_ts202() {
    let dir = make_temp_dir("tauri_optimistic");
    let _guard = TempDirGuard(dir.clone());

    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("src-tauri/src")).unwrap();

    fs::write(
        dir.join("src-tauri/Cargo.toml"),
        r#"[package]
name = "installer"
version = "0.1.0"
edition = "2024"
[dependencies]
tauri = "2"
"#,
    )
    .unwrap();

    fs::write(
        dir.join("src-tauri/src/lib.rs"),
        r#"#[tauri::command]
fn start_bootstrap() -> Result<(), String> {
    Ok(())
}
fn main() {
    tauri::generate_handler![start_bootstrap];
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("src/store.ts"),
        r#"import { invoke } from '@tauri-apps/api/core';
export async function startInstall() {
  $route.set('progress');
  await invoke('start_bootstrap');
}
"#,
    )
    .unwrap();

    let reg = FrontendRegistry::default();
    let lib = extract_repo_with_registry(&reg, &dir, Some("gui-desktop-ipc"), Some("installer"))
        .expect("extract installer");

    let report = audit_library(&lib);
    assert!(
        report.findings.iter().any(|f| f.rule_id == "TS202"),
        "expected TS202 on Tauri optimistic startInstall, got: {:?}",
        report.findings
    );
}
