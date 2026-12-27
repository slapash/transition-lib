# Language Frontends Guide

TransState registers **14 built-in `LanguageFrontend` plugins** in `FrontendRegistry::default()` ([src/frontend.rs](../src/frontend.rs)). Every frontend performs pure static lowering from source code on disk into the language-neutral `IrProgram` (`src/ir.rs`).

List all registered IDs from the CLI:

```bash
trans-state frontends
```

## Registered Frontends (All 14)

| # | Frontend ID | Source File | Targets & Extracted Surfaces |
| --- | --- | --- | --- |
| 1 | `js-oxc` | `src/frontends/js_oxc.rs` | Vanilla JS (via `oxc_parser`), HTML triggers, ServiceWorkers, PocketBase migrations/hooks/routes |
| 2 | `ts-nextjs` | `src/frontends/ts_nextjs.rs` | TypeScript/TSX (`oxc_parser`), Next.js API routes, React Query optimistic mutations, Prisma `schema.prisma` transitive `onDelete: Cascade` |
| 3 | `python-mcp` | `src/frontends/python_mcp.rs` | Python MCP `@server.tool()` and `@server.custom_route()` handlers |
| 4 | `python-cli` | `src/frontends/python_cli.rs` | Python `argparse` CLIs and scripts |
| 5 | `python-web` | `src/frontends/python_web.rs` | Flask and `aiohttp` routes, async job queues, interprocedural helper inlining |
| 6 | `shell-posix` | `src/frontends/shell_posix.rs` | POSIX/Bash scripts (`if/else`, `trap EXIT`, destructive ops, redirections) |
| 7 | `linux-os` | `src/frontends/linux_os.rs` | `systemd` `.service`/`.timer`, XDG `.desktop`, `docker-compose`, Polkit `.policy`, D-Bus `.service`/`.xml`, `udev` `.rules` |
| 8 | `rust` | `src/frontends/rust_lang.rs` | Rust `clap` `Subcommand` CLIs, HTTP routers, `std::fs`/`Command`/`TcpListener`/`unsafe` audit |
| 9 | `c-cli` | `src/frontends/c_cli.rs` | C CLI drivers (`OptionDef`/`OptionGroupDef`, GNU `struct option`, `getopt_long`, 1-hop helper delegation, POSIX/FFmpeg I/O sinks) |
| 10 | `gui-gtk` | `src/frontends/gui_gtk.rs` | Native GTK3/GTK4/Libadwaita GUIs (`.ui` GtkBuilder XML, `.blp` Blueprint, C/Rust/PyGObject `GActionEntry` & signals, `GFile` trash vs delete, `GSettings`, `GDBusProxy`) |
| 11 | `gui-qt` | `src/frontends/gui_qt.rs` | Native Qt5/Qt6 Widgets & QML GUIs (C++, Qt Designer `.ui`, `.qml`, PySide6/PyQt6, `QMessageBox`/`QFileDialog`, `QFile` trash vs delete, `QSettings`, `QDBusInterface`, `QThread`) |
| 12 | `gui-desktop-ipc` | `src/frontends/gui_desktop_ipc.rs` | Combined desktop IPC frontend (`electron-tauri-gui`): Electron (`contextBridge`/`ipcRenderer` ↔ `ipcMain`, `Menu`/`Tray`/`globalShortcut`, `dialog`/`shell`/`fs`) and Tauri (`invoke` ↔ `#[tauri::command]`) |
| 13 | `gui-electron` | `src/frontends/gui_desktop_ipc.rs` | Dedicated Electron GUI frontend (`electron-gui`): `contextBridge`/`ipcRenderer` ↔ `ipcMain`/injected `ipc`, string-const channels, HOF-wrapped handlers, `Menu`/`Tray`/`globalShortcut`, `dialog`/`shell`/`fs` |
| 14 | `gui-android` | `src/frontends/gui_android.rs` | Native Android GUIs — Jetpack Compose (`.kt`), XML layouts (`res/layout/*.xml`), Kotlin/Java Views & `AlertDialog.Builder`, `AndroidManifest.xml` components, `SharedPreferences`/DataStore/Room, runtime permissions, Intents/Services |

## Shared GUI Primitives (`src/frontends/gui_common.rs`)

All 5 GUI frontends (`gui-gtk`, `gui-qt`, `gui-desktop-ipc`, `gui-electron`, `gui-android`) reuse shared helpers in `src/frontends/gui_common.rs`:

- AT-SPI2 role and mnemonic normalization for consistent UI selectors and labels.
- Native OS/GUI effect and guard builders (trash vs. permanent delete, confirmation dialogs, settings/preferences writes, clipboard, D-Bus/IPC boundaries).

## Auto-Detection Behavior

When `--frontend` is omitted, `FrontendRegistry::lower_matching()` (`src/frontend.rs`) runs:

1. Evaluates `frontend.supports(repo_root)` across all 14 registered plugins.
2. **Electron deduplication rule:** If both `gui-desktop-ipc` and `gui-electron` match the same repository in auto mode, `gui-electron` is automatically dropped so Electron handlers are not lowered twice:

   ```rust
   if matched.iter().any(|f| f.id() == "gui-desktop-ipc") {
       matched.retain(|f| f.id() != "gui-electron");
   }
   ```

3. Lowers each matching frontend in registration order and merges their `entries`, `functions`, and `not_mapped` lists into a single `IrProgram` (with `not_mapped` sorted deterministically by `evidence`, then `selector`).
4. If no frontend matches, returns an error listing the available frontend IDs.

To target a single frontend explicitly (for example, to run only the dedicated `gui-electron` frontend or isolate a single stack in a polyglot repo), pass `--frontend <id>`:

```bash
trans-state extract --repo /path/to/repo --frontend gui-electron --format json --out app.transitions.json
trans-state audit --repo /path/to/repo --frontend gui-gtk --format text
```

## Adding a New `LanguageFrontend`

The symbolic walker (`src/walker.rs`), DSL schema (`src/schema.rs`), auditor (`src/audit.rs`), diff engine (`src/diff.rs`), and query service (`src/serve.rs`, `src/graphql.rs`) are completely frontend-agnostic. Adding a new language or GUI toolkit requires only 4 steps:

1. **Create the frontend module** at `src/frontends/<name>.rs` and expose it in `src/frontends/mod.rs`.
   - For GUI toolkits, reuse shared helpers from `src/frontends/gui_common.rs`.
2. **Implement `LanguageFrontend`** from `src/frontend.rs`:

   ```rust
   use std::path::Path;
   use crate::frontend::LanguageFrontend;
   use crate::ir::IrProgram;

   pub struct MyFrameworkFrontend;

   impl LanguageFrontend for MyFrameworkFrontend {
       fn id(&self) -> &'static str {
           "my-framework"
       }

       fn language(&self) -> &'static str {
           "my-language"
       }

       fn supports(&self, repo_root: &Path) -> bool {
           // Pure filesystem check — never spawn subprocesses or execute code
           repo_root.join("my-framework.toml").is_file()
       }

       fn lower(&self, repo_root: &Path) -> Result<IrProgram, String> {
           let mut ir = IrProgram::default();
           // Populate ir.entries, ir.functions, ir.not_mapped, ir.primary_source
           Ok(ir)
       }
   }
   ```

3. **Register it in `FrontendRegistry::default()`** (`src/frontend.rs`):

   ```rust
   reg.register(Box::new(MyFrameworkFrontend));
   ```

4. **Verify with tests:**
   - Add offline synthetic fixture tests covering `supports()`, lowered guards/effects, and explicit `not_mapped` / `UNKNOWN_EFFECT` cases.
   - Run `cargo test` and verify `trans-state frontends` lists the new ID.

> **Security invariant:** Implementations of `supports()` and `lower()` MUST be pure static analysis. Never execute target code, invoke external runtimes, or silently drop unresolved handlers/effects.
