# tlib — Static Software & OS Transition Compiler

`tlib` is a deterministic, LLM-free, pure-Rust static compiler that extracts **software and OS state-transition manifests** (`code -> IR -> DSL`) directly from source code — without executing the target application.

It produces versioned, SHA-256-verified `*.transitions.json` manifests and serves them over an HTTP/JSON query service, including a zero-dependency **GraphQL subset** endpoint, so agents or auditors can ask *what will happen before executing an action or CLI command*.

## Repository Contents (What Ships)

This repository ships **one reference extraction manifest** and the tool's own self-audit manifest:

- `manifests/ffmpeg.transitions.json` — extracted from FFmpeg, used as the reference example.
- `manifests/tlib.transitions.json` — `tlib`'s self-extraction, regenerated with `tlib extract`.

Author-extracted manifests for other applications and for Linux/Fedora OS surfaces are **not** included in this repository. OS manifest extraction is implemented in the `linux-os` frontend, but no OS manifests are published yet. Use `tlib extract` against a repository or system directory to generate your own.

## Key Properties

- **Pure static extraction:** Never executes target apps or spawns external runtimes (zero Python/Node runtime dependencies; zero external subprocesses).
- **Swappable language frontends:** 14 built-in `LanguageFrontend` plugins lowering into a single language-neutral IR (`IrProgram`), including 5 swappable native GUI frontends (`gui-gtk`, `gui-qt`, `gui-desktop-ipc`, `gui-electron`, `gui-android`) built on shared GUI primitives (`src/frontends/gui_common.rs`).
- **Explicit uncertainty (no silent drops):** Unresolved guards, effects, and unmapped surfaces are emitted explicitly as `UNKNOWN_CONDITION`, `UNKNOWN_EFFECT`, and `not_mapped`.
- **5-phase timing model:** `optimistic`, `immediate`, `deferred`, `recurring`, and `on_event`, plus `delay`, `cancellable_by`, `atomicity`, and `on_cancel`.
- **Shift-left provenance & regression diffing:** Every manifest records FIPS 180-4 SHA-256 `source_hashes` and supports structural/security diffs (`NONE` / `INFO` / `WARN` / `HIGH`).

## Language Frontends

Run `tlib frontends` to list all registered frontends:

| Frontend | Targets |
| --- | --- |
| `js-oxc` | Vanilla JS (via `oxc_parser`), HTML triggers, ServiceWorkers, PocketBase migrations/hooks/routes |
| `ts-nextjs` | TypeScript/TSX (`oxc_parser`), Next.js API routes, React Query optimistic mutations, Prisma `schema.prisma` transitive `onDelete: Cascade` |
| `python-mcp` | Python MCP `@server.tool()` and `@server.custom_route()` handlers |
| `python-cli` | Python `argparse` CLIs and scripts |
| `python-web` | Flask and `aiohttp` routes, async job queues, interprocedural helper inlining |
| `shell-posix` | POSIX/Bash scripts (`if/else`, `trap EXIT`, destructive ops, redirections) |
| `linux-os` | `systemd` `.service`/`.timer`, XDG `.desktop`, `docker-compose`, Polkit `.policy`, D-Bus `.service`/`.xml`, `udev` `.rules` |
| `rust` | Rust `clap` `Subcommand` CLIs, HTTP routers, `std::fs`/`Command`/`TcpListener`/`unsafe` audit |
| `c-cli` | C CLI drivers (`OptionDef`/`OptionGroupDef`, GNU `struct option`, `getopt_long`, 1-hop helper delegation, POSIX/FFmpeg I/O sinks) |
| `gui-gtk` | Native GTK3/GTK4/Libadwaita GUIs (`.ui` GtkBuilder XML, `.blp` Blueprint, C/Rust/PyGObject `GActionEntry` & signals, `GFile` trash vs delete, `GSettings`, `GDBusProxy`) |
| `gui-qt` | Native Qt5/Qt6 Widgets & QML GUIs (C++, Qt Designer `.ui`, `.qml`, PySide6/PyQt6, `QMessageBox`/`QFileDialog`, `QFile` trash vs delete, `QSettings`, `QDBusInterface`, `QThread`) |
| `gui-desktop-ipc` | Desktop IPC GUIs — Electron (`contextBridge`/`ipcRenderer` ↔ `ipcMain`, `Menu`/`Tray`/`globalShortcut`, `dialog`/`shell`/`fs`) and Tauri (`invoke` ↔ `#[tauri::command]`) |
| `gui-electron` | Dedicated Electron GUI frontend (`contextBridge`/`ipcRenderer` ↔ `ipcMain`/injected `ipc`, string-const channels, HOF-wrapped handlers, `Menu`/`Tray`/`globalShortcut`, `dialog`/`shell`/`fs`) |
| `gui-android` | Native Android GUIs — Jetpack Compose (`.kt`), XML layouts (`res/layout/*.xml`), Kotlin/Java Views & `AlertDialog.Builder`, `AndroidManifest.xml` components, `SharedPreferences`/DataStore/Room, runtime permissions, Intents/Services |

### Adding a New GUI Frontend

Every native GUI frontend implements `LanguageFrontend` (`src/frontend.rs`), reuses shared AT-SPI2 role/mnemonic normalization and native OS/GUI effect/guard helpers from `src/frontends/gui_common.rs`, and registers in `FrontendRegistry::default()`. Target a specific GUI frontend at extraction time with `--frontend <id>` (e.g., `--frontend gui-gtk`, `--frontend gui-qt`, `--frontend gui-desktop-ipc`, `--frontend gui-android`), or omit `--frontend` for auto-detection.

## Quick Start

The test suite runs offline and uses only the shipped manifests or synthetic fixtures; it does not require external repositories or system directories.

Build and test:

```bash
cargo build
cargo test
```

List registered frontends:

```bash
cargo run -- frontends
```

Query the bundled FFmpeg reference manifest ([manifests/ffmpeg.transitions.json](manifests/ffmpeg.transitions.json)) before running a concrete CLI command:

```bash
cargo run -- before-cmd \
  --dir manifests \
  --cmd "ffmpeg -y -i in.mp4 out.mp4" \
  --given '{"os.path_exists": true}'
```

Run a GraphQL query against the shipped manifests:

```bash
cargo run -- graphql \
  --dir manifests \
  --query 'query($g: JSON) { beforeCommand(cmd: "ffmpeg -y -i in.mp4 out.mp4", given: $g) { matchedApp matchedAction status hasIrreversible blocksOnStdin transitions { id outcome effects { op target reversible timing { onCancel } } } } }' \
  --variables '{"g":{"os.path_exists":true}}'
```

Start the HTTP/JSON + GraphQL query service:

```bash
cargo run -- serve --dir manifests --bind 127.0.0.1:8787
```

Endpoints exposed by `tlib serve`:

- `GET /health`
- `GET /v1/apps`
- `POST /v1/resolve`
- `POST /v1/before`
- `POST /v1/before-command`
- `POST /graphql`
- `GET /graphql/sdl`

## GraphQL Support (Custom Subset)

The `/graphql` endpoint and the `tlib graphql` command are **not** a full GraphQL server and are not compatible with standard GraphQL clients or tooling that expects introspection. They implement a small, zero-dependency subset over the transition manifests:

- Supported: `query` operations, named operations, variables, aliases, nested field selections, `resolve`, `before`, `beforeCommand`, `apps`, `action` (with `transitions`, `missingConditions`, `hasIrreversible`, `hasUnknown`), and SDL output at `GET /graphql/sdl`.
- Not supported: mutations, subscriptions, introspection (`__schema`, `__type`, `__typename`), fragments, directives, and the full GraphQL type system.
- The schema is also available inside queries through the custom `__schemaSdl` field on the root query type.

Treat it as a convenient query language for this tool's own API, not as a general-purpose GraphQL implementation.

## Extracting a Repository

```bash
cargo run -- extract \
  --repo /path/to/repo \
  --app my-app \
  --format json \
  --out manifests/my-app.transitions.json
```

To refresh the self-audit manifest:

```bash
cargo run -- extract \
  --repo . \
  --app tlib \
  --format json \
  --out manifests/tlib.transitions.json
```

Verify provenance hashes, audit transitions (text/JSON/SARIF 2.1.0), or diff two manifests:

```bash
cargo run -- audit --repo /path/to/repo --format text
cargo run -- audit --repo /path/to/repo --format sarif --fail-on high --out audit.sarif
cargo run -- verify-hashes --repo /path/to/repo --manifest manifests/my-app.transitions.json
cargo run -- diff --old manifests/my-app-v1.transitions.json --new manifests/my-app-v2.transitions.json
```

## Specification

See [spec/dsl-v0.md](spec/dsl-v0.md) for the transition DSL specification.

## License

MIT — see [LICENSE](LICENSE).
