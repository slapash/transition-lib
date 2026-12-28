//! Comprehensive tests for `GuiDesktopIpcFrontend` (Electron + Tauri IPC extraction).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

use trans_state::extract_repo_with_registry;
use trans_state::frontend::{FrontendRegistry, LanguageFrontend};
use trans_state::frontends::gui_desktop_ipc::GuiDesktopIpcFrontend;
use trans_state::schema::{EffectOp, Outcome, Reversibility, Scope, Surface, TransitionLibrary};
use trans_state::vocab::validate_predicate;

static TMP_COUNTER: AtomicUsize = AtomicUsize::new(0);

fn make_temp_dir(label: &str) -> PathBuf {
    let n = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("trans_state_gui_desktop_ipc_{pid}_{n}_{label}"));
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

fn registry() -> FrontendRegistry {
    let mut reg = FrontendRegistry::empty();
    reg.register(Box::new(GuiDesktopIpcFrontend));
    reg
}

fn assert_all_guards_valid(lib: &TransitionLibrary) {
    for action in &lib.actions {
        for branch in &action.branches {
            for guard in &branch.guards {
                assert!(
                    validate_predicate(&guard.predicate, &guard.value),
                    "invalid predicate/value in {} / {}: {} = {}",
                    action.action,
                    branch.id,
                    guard.predicate,
                    guard.value
                );
            }
        }
    }
}

fn find_action<'a>(lib: &'a TransitionLibrary, name: &str) -> &'a trans_state::schema::ActionTransition {
    lib.actions
        .iter()
        .find(|a| a.action == name)
        .unwrap_or_else(|| {
            let names: Vec<&str> = lib.actions.iter().map(|a| a.action.as_str()).collect();
            panic!("missing action '{name}'; available: {names:?}");
        })
}

#[test]
fn electron_fixture_extracts_ipc_bridges_guards_effects_and_orphans() {
    let dir = make_temp_dir("electron");
    let _guard = TempDirGuard(dir.clone());

    fs::write(
        dir.join("package.json"),
        r#"{
  "name": "sample-electron",
  "version": "1.0.0",
  "main": "main.js",
  "dependencies": {
    "electron": "^31.0.0",
    "electron-store": "^8.1.0"
  }
}"#,
    )
    .unwrap();

    fs::write(
        dir.join("preload.js"),
        r#"const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('filesApi', {
  deleteDir: (p) => ipcRenderer.invoke('file:delete', p),
  trashFile: (p) => ipcRenderer.invoke('file:trash', p),
  saveTheme: (t) => ipcRenderer.send('prefs:theme', t),
});
"#,
    )
    .unwrap();

    fs::write(
        dir.join("renderer.js"),
        r#"const { ipcRenderer } = require('electron');

function triggerOrphan() {
  return ipcRenderer.invoke('orphan:channel');
}

function triggerDelete(path) {
  return window.filesApi.deleteDir(path);
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("main.js"),
        r#"const { app, BrowserWindow, ipcMain, dialog, shell, globalShortcut, Menu, clipboard, Notification } = require('electron');
const fs = require('fs');
const Store = require('electron-store');
const { exec } = require('child_process');

const store = new Store();
let win = null;

async function handleDelete(_event, targetPath) {
  const res = await dialog.showMessageBox({ message: 'Delete permanently?' });
  if (res.response === 1) return;
  fs.rmSync(targetPath, { recursive: true });
}

ipcMain.handle('file:delete', handleDelete);

ipcMain.handle('file:trash', async (_event, targetPath) => {
  await shell.trashItem(targetPath);
});

ipcMain.on('prefs:theme', (_event, theme) => {
  store.set('theme', theme);
  clipboard.writeText(theme);
  new Notification({ title: 'Theme updated' });
});

const dynamicCh = 'dyn:' + 'name';
ipcMain.handle(dynamicCh, () => {});

app.whenReady().then(() => {
  win = new BrowserWindow({ show: false });
  globalShortcut.register('CommandOrControl+Shift+O', () => {
    shell.openExternal('https://example.com');
  });
  Menu.buildFromTemplate([
    {
      label: 'File',
      submenu: [
        { label: 'Export Log', click: () => exec('tar') },
      ],
    },
  ]);
});
"#,
    )
    .unwrap();

    let fe = GuiDesktopIpcFrontend;
    assert_eq!(fe.id(), "gui-desktop-ipc");
    assert_eq!(fe.language(), "electron-tauri-gui");
    assert!(fe.supports(&dir));

    let lib = extract_repo_with_registry(&registry(), &dir, None, Some("sample-electron")).unwrap();
    assert_eq!(lib.frontends, vec!["gui-desktop-ipc"]);
    assert_all_guards_valid(&lib);

    // 1. file:delete: linked bridge + renderer + main, confirm dialog guard, cascade irreversible DELETE
    let del = find_action(&lib, "ui.ipc.file_delete");
    assert!(del.triggers.iter().any(|t| t.surface == Surface::Ui
        && t.selector == "bridge:filesApi.deleteDir"
        && t.evidence.iter().any(|e| e.starts_with("preload.js:"))));
    assert!(del.triggers.iter().any(|t| t.surface == Surface::Ui
        && t.selector == "ipc:file:delete"
        && t.evidence.iter().any(|e| e.starts_with("main.js:"))));
    assert!(del.triggers.iter().any(|t| t.evidence.iter().any(|e| e.starts_with("renderer.js:"))));

    let cancelled_br = del
        .branches
        .iter()
        .find(|b| b.outcome == Outcome::Noop)
        .expect("confirm cancelled noop branch");
    assert!(cancelled_br
        .guards
        .iter()
        .any(|g| g.predicate == "user.confirm_dialog" && g.value == "cancelled"));

    let deleted_br = del
        .branches
        .iter()
        .find(|b| {
            b.effects
                .iter()
                .any(|e| e.op == EffectOp::Delete && e.target.starts_with("fs:"))
        })
        .expect("delete branch");
    assert!(deleted_br
        .guards
        .iter()
        .any(|g| g.predicate == "user.confirm_dialog" && g.value == "accepted"));
    let del_eff = deleted_br
        .effects
        .iter()
        .find(|e| e.op == EffectOp::Delete)
        .unwrap();
    assert_eq!(del_eff.scope, Scope::Cascade);
    assert_eq!(del_eff.reversible, Reversibility::No);

    // 2. file:trash: reversible UPDATE fs:trash/...
    let trash = find_action(&lib, "ui.ipc.file_trash");
    let trash_eff = trash
        .branches
        .iter()
        .flat_map(|b| &b.effects)
        .find(|e| e.op == EffectOp::Update && e.target.starts_with("fs:trash/"))
        .expect("trash effect");
    assert_eq!(trash_eff.reversible, Reversibility::Yes);

    // 3. prefs:theme: electron_store + clipboard + notification
    let prefs = find_action(&lib, "ui.ipc.prefs_theme");
    let prefs_effs: Vec<_> = prefs.branches.iter().flat_map(|b| &b.effects).collect();
    assert!(prefs_effs.iter().any(|e| e.target == "config:electron_store/theme"));
    assert!(prefs_effs.iter().any(|e| e.target == "ui:clipboard"));
    assert!(prefs_effs.iter().any(|e| e.op == EffectOp::UiNotify));

    // 4. globalShortcut.register + shell.openExternal
    let sc = find_action(&lib, "ui.shortcut.CommandOrControl_Shift_O");
    assert_eq!(sc.triggers[0].role.as_deref(), Some("shortcut"));
    assert!(sc
        .branches
        .iter()
        .flat_map(|b| &b.effects)
        .any(|e| e.op == EffectOp::Create && e.target == "proc:open_external"));

    // 5. Menu.buildFromTemplate submenu item + child_process exec('tar')
    let menu = find_action(&lib, "ui.menu.Export_Log");
    assert_eq!(menu.triggers[0].role.as_deref(), Some("menu_item"));
    assert!(menu
        .branches
        .iter()
        .flat_map(|b| &b.effects)
        .any(|e| e.op == EffectOp::Create && e.target == "proc:tar"));

    // 6. Explicit not_mapped: orphan ipcRenderer.invoke('orphan:channel') and dynamic ipcMain.handle
    assert!(lib.not_mapped.iter().any(|nm| {
        nm.selector == "ipc:orphan:channel" && nm.evidence.starts_with("renderer.js:")
    }), "missing orphan channel in {:?}", lib.not_mapped);
    assert!(lib.not_mapped.iter().any(|nm| {
        nm.kind == "ipc_dynamic_channel" && nm.evidence.starts_with("main.js:")
    }), "missing dynamic channel in {:?}", lib.not_mapped);

    // 7. Byte-identical determinism
    let lib2 =
        extract_repo_with_registry(&registry(), &dir, None, Some("sample-electron")).unwrap();
    let j1 = serde_json::to_string(&lib).unwrap();
    let j2 = serde_json::to_string(&lib2).unwrap();
    assert_eq!(j1, j2, "extraction must be byte-deterministic");
}

#[test]
fn tauri_fixture_extracts_invokes_commands_effects_and_orphans() {
    let dir = make_temp_dir("tauri");
    let _guard = TempDirGuard(dir.clone());

    fs::create_dir_all(dir.join("src")).unwrap();
    fs::create_dir_all(dir.join("src-tauri/src")).unwrap();

    fs::write(
        dir.join("src-tauri/tauri.conf.json"),
        r#"{ "productName": "sample-tauri", "version": "0.1.0" }"#,
    )
    .unwrap();

    fs::write(
        dir.join("src/App.tsx"),
        r#"import { invoke } from '@tauri-apps/api/core';

export function App() {
  const onSave = () => invoke<void>("save_prefs", { theme: "dark" });
  return (
    <div>
      <button onClick={() => invoke("purge_cache")}>Purge</button>
      <button onClick={onSave}>Save</button>
      <button onClick={() => invoke("ghost_cmd")}>Ghost</button>
    </div>
  );
}
"#,
    )
    .unwrap();

    fs::write(
        dir.join("src-tauri/src/main.rs"),
        r#"use std::fs;
use std::path::Path;

fn helper_remove(dir: &str) {
    let _ = fs::remove_dir_all(dir);
}

#[tauri::command]
pub async fn purge_cache(path: String) -> Result<(), String> {
    if !Path::new(&path).exists() {
        return Ok(());
    }
    helper_remove(&path);
    Ok(())
}

#[tauri::command]
fn save_prefs(content: String) -> Result<(), String> {
    std::fs::write("prefs.json", content).map_err(|e| e.to_string())
}

#[tauri::command]
fn open_docs() {
    let _ = opener::open("https://tauri.app");
}

fn main() {
    let _ = tauri::generate_handler![purge_cache, save_prefs, open_docs];
}
"#,
    )
    .unwrap();

    let fe = GuiDesktopIpcFrontend;
    assert!(fe.supports(&dir));

    let lib = extract_repo_with_registry(&registry(), &dir, None, Some("sample-tauri")).unwrap();
    assert_eq!(lib.frontends, vec!["gui-desktop-ipc"]);
    assert_all_guards_valid(&lib);

    // 1. purge_cache: linked App.tsx + main.rs, os.path_exists guard, cascade irreversible DELETE
    let purge = find_action(&lib, "ui.tauri.purge_cache");
    assert!(purge.triggers.iter().any(|t| t.selector == "tauri:purge_cache"
        && t.role.as_deref() == Some("ipc_command")
        && t.evidence.iter().any(|e| e.starts_with("src/App.tsx:"))));
    assert!(purge.triggers.iter().any(|t| t.selector == "tauri:purge_cache"
        && t.evidence.iter().any(|e| e.starts_with("src-tauri/src/main.rs:"))));
    assert!(purge
        .branches
        .iter()
        .any(|b| b.guards.iter().any(|g| g.predicate == "os.path_exists" && g.value == false)));
    let purge_del = purge
        .branches
        .iter()
        .flat_map(|b| &b.effects)
        .find(|e| e.op == EffectOp::Delete)
        .expect("purge_cache must emit DELETE effect");
    assert_eq!(purge_del.scope, Scope::Cascade);
    assert_eq!(purge_del.reversible, Reversibility::No);

    // 2. save_prefs: linked invoke<void>("save_prefs") + std::fs::write
    let save = find_action(&lib, "ui.tauri.save_prefs");
    assert!(save.triggers.iter().any(|t| t.evidence.iter().any(|e| e.starts_with("src/App.tsx:"))));
    assert!(save
        .branches
        .iter()
        .flat_map(|b| &b.effects)
        .any(|e| e.op == EffectOp::Update && e.target.starts_with("fs:")));

    // 3. open_docs: opener::open -> proc:open_external
    let docs = find_action(&lib, "ui.tauri.open_docs");
    assert!(docs
        .branches
        .iter()
        .flat_map(|b| &b.effects)
        .any(|e| e.op == EffectOp::Create && e.target == "proc:open_external"));

    // 4. Unmatched invoke("ghost_cmd") -> explicit not_mapped
    assert!(lib.not_mapped.iter().any(|nm| {
        nm.selector == "tauri:ghost_cmd" && nm.evidence.starts_with("src/App.tsx:")
    }), "missing ghost_cmd in {:?}", lib.not_mapped);

    // 5. Determinism check
    let lib2 = extract_repo_with_registry(&registry(), &dir, None, Some("sample-tauri")).unwrap();
    assert_eq!(
        serde_json::to_string(&lib).unwrap(),
        serde_json::to_string(&lib2).unwrap()
    );
}

#[test]
fn real_hca_luanti_electron_desktop_app() {
    let desktop_dir = Path::new("/home/omar/workspace/hca-luanti-edu/desktop");
    if !desktop_dir.is_dir() {
        return;
    }

    let fe = GuiDesktopIpcFrontend;
    assert!(fe.supports(desktop_dir));

    let lib =
        extract_repo_with_registry(&registry(), desktop_dir, None, Some("hca-desktop")).unwrap();
    assert_all_guards_valid(&lib);

    for (action_name, expect_window_state) in [
        ("ui.ipc.overlay_hide", Some("ui:window/hide")),
        ("ui.ipc.overlay_open", Some("ui:window/show")),
        ("ui.ipc.overlay_state", None),
    ] {
        let action = find_action(&lib, action_name);
        assert!(
            action
                .triggers
                .iter()
                .any(|t| t.evidence.iter().any(|e| e.starts_with("preload.js:"))),
            "{action_name} missing preload.js trigger: {:?}",
            action.triggers
        );
        assert!(
            action
                .triggers
                .iter()
                .any(|t| t.evidence.iter().any(|e| e.starts_with("main.js:"))),
            "{action_name} missing main.js trigger: {:?}",
            action.triggers
        );
        if let Some(target) = expect_window_state {
            assert!(
                action.branches.iter().flat_map(|b| &b.effects).any(|e| {
                    e.op == EffectOp::StateChange && e.target == target
                }),
                "{action_name} missing STATE_CHANGE {target}; branches: {:?}",
                action.branches
            );
        }
    }

    // Determinism check
    let lib2 =
        extract_repo_with_registry(&registry(), desktop_dir, None, Some("hca-desktop")).unwrap();
    assert_eq!(
        serde_json::to_string(&lib).unwrap(),
        serde_json::to_string(&lib2).unwrap()
    );
}

#[test]
fn supports_returns_false_for_trans_state_plain_js_and_fake_rust_strings() {
    let fe = GuiDesktopIpcFrontend;

    // 1. trans-state itself must return false (even though gui_desktop_ipc.rs mentions tauri/electron!)
    assert!(!fe.supports(Path::new(env!("CARGO_MANIFEST_DIR"))));

    // 2. Plain non-Electron JS repo
    let plain_js = make_temp_dir("plain_js");
    let _g1 = TempDirGuard(plain_js.clone());
    fs::write(
        plain_js.join("package.json"),
        r#"{ "name": "plain-web", "dependencies": { "react": "^18.0.0" } }"#,
    )
    .unwrap();
    fs::write(
        plain_js.join("app.js"),
        r#"// not importing 'electron' here
const msg = "electron is mentioned in a string";
console.log(msg);
"#,
    )
    .unwrap();
    assert!(!fe.supports(&plain_js));

    // 3. Plain Rust repo mentioning #[tauri::command] ONLY inside comments/strings/raw strings
    let fake_rs = make_temp_dir("fake_rs");
    let _g2 = TempDirGuard(fake_rs.clone());
    fs::write(
        fake_rs.join("Cargo.toml"),
        r#"[package]
name = "plain-cli"
version = "0.1.0"
edition = "2024"
"#,
    )
    .unwrap();
    fs::write(
        fake_rs.join("main.rs"),
        r####"// #[tauri::command]
/* nested /* comment */ #[tauri::command] */
fn main() {
    let s = "#[tauri::command]";
    let r = r#"#[tauri::command]"#;
    let _c = '\'';
    println!("{s} {r}");
}
"####,
    )
    .unwrap();
    assert!(!fe.supports(&fake_rs));
}

#[test]
fn gui_electron_frontend_resolves_injected_ipc_const_channels_and_hof_handlers() {
    use trans_state::frontends::gui_desktop_ipc::GuiElectronFrontend;

    let dir = make_temp_dir("electron_upgrades");
    let _guard = TempDirGuard(dir.clone());

    fs::write(
        dir.join("package.json"),
        r#"{ "name": "hermes-style-electron", "dependencies": { "electron": "^35.0.0" } }"#,
    )
    .unwrap();

    fs::write(
        dir.join("preload.ts"),
        r#"import { contextBridge, ipcRenderer } from 'electron';
export const SIGNIN_REQ = 'app:signin:request';
contextBridge.exposeInMainWorld('desktopApi', {
  getBoot: () => ipcRenderer.invoke('app:boot:get'),
  requestSignIn: () => ipcRenderer.send(SIGNIN_REQ),
  connect: () => ipcRenderer.invoke('app:connect'),
});
"#,
    )
    .unwrap();

    fs::write(
        dir.join("main.ts"),
        r#"import { ipcMain, shell } from 'electron';
export const SIGNIN_REQ = 'app:signin:request';

export function wireBoot(ipc: any) {
  ipc.handle('app:boot:get', async () => ({ ok: true }));
}

export function wireSignIn(deps: { ipc: any }) {
  deps.ipc.on(SIGNIN_REQ, () => {
    shell.trashItem('/tmp/old-session');
  });
}

function withSentinel<T>(fn: T): T { return fn; }
ipcMain.handle('app:connect', withSentinel(async () => {
  shell.trashItem('/tmp/cache');
}));
"#,
    )
    .unwrap();

    let fe = GuiElectronFrontend;
    assert_eq!(fe.id(), "gui-electron");
    assert!(fe.supports(&dir));

    let reg = FrontendRegistry::default();
    assert!(reg.list_ids().contains(&"gui-electron"));

    let lib = extract_repo_with_registry(&reg, &dir, Some("gui-electron"), Some("hermes-style"))
        .expect("extract with gui-electron");

    assert_eq!(lib.frontends, vec!["gui-electron".to_string()]);
    assert!(
        lib.not_mapped.is_empty(),
        "expected 0 not_mapped surfaces, got: {:?}",
        lib.not_mapped
    );

    let boot = find_action(&lib, "ui.ipc.app_boot_get");
    assert_eq!(boot.unknown_count, 0);

    let signin = find_action(&lib, "ui.ipc.app_signin_request");
    assert!(
        signin
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.op == EffectOp::Update && e.target.contains("trash")),
        "expected trash effect from deps.ipc.on(SIGNIN_REQ, ...)"
    );

    let connect = find_action(&lib, "ui.ipc.app_connect");
    assert!(
        connect
            .branches
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.op == EffectOp::Update && e.target.contains("trash")),
        "expected trash effect from HOF-wrapped ipcMain.handle"
    );
}

#[test]
fn fs_promises_writefile_emits_non_transactional_and_test_files_are_skipped() {
    let dir = make_temp_dir("fs-promises-and-tests");
    let _guard = TempDirGuard(dir.clone());
    fs::write(
        dir.join("package.json"),
        r#"{"name":"fs-promises-app","dependencies":{"electron":"^35.0.0"}}"#,
    )
    .unwrap();
    fs::write(
        dir.join("main.ts"),
        r#"
import fs from 'node:fs'
import { ipcMain } from 'electron'

ipcMain.handle('fs:write', async (_event, filePath: string, text: string) => {
  await fs.promises.writeFile(filePath, text, 'utf8')
  return { ok: true }
})
"#,
    )
    .unwrap();
    fs::write(
        dir.join("main.test.ts"),
        r#"
import { ipcRenderer } from 'electron'
ipcRenderer.invoke('only:in:test:file')
"#,
    )
    .unwrap();

    let reg = registry();
    let lib = extract_repo_with_registry(&reg, &dir, Some("gui-desktop-ipc"), Some("fs-promises"))
        .expect("extract");
    let report = trans_state::audit::audit_library(&lib);

    assert!(
        report
            .findings
            .iter()
            .any(|f| f.rule_id == "TLIB003" && f.action == "ui.ipc.fs_write"),
        "expected TLIB003 on fs.promises.writeFile, got: {:?}",
        report.findings
    );
    assert!(
        lib.not_mapped
            .iter()
            .all(|nm| !nm.evidence.contains("main.test.ts")),
        "expected *.test.ts to be skipped, got not_mapped: {:?}",
        lib.not_mapped
    );
}
