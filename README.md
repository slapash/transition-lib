<p align="center">
  <img src="assets/banner.svg" alt="TransState — Static Software & OS Transition Compiler + Auditor" width="100%" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/rust-pure%20static-22D3EE?style=flat-square&logo=rust&logoColor=0B0F17" alt="Pure Rust" />
  <img src="https://img.shields.io/badge/frontends-14%20swappable-0F172A?style=flat-square" alt="14 Frontends" />
  <img src="https://img.shields.io/badge/audit-SARIF%202.1.0-F59E0B?style=flat-square" alt="SARIF 2.1.0" />
  <img src="https://img.shields.io/badge/execution-zero%20subprocesses-10B981?style=flat-square" alt="Zero Execution" />
  <img src="https://img.shields.io/badge/license-MIT-64748B?style=flat-square" alt="MIT License" />
</p>

**TransState** (`trans-state`, formerly `tlib`) is a deterministic, LLM-free, pure-Rust **static software & OS state-transition compiler and security auditor** (`code -> IR -> DSL -> audit/query`).

It extracts versioned, SHA-256-verified `*.transitions.json` manifests directly from source code—without ever executing the target application—so engineers, CI pipelines, and AI agents can **predict side effects before running a command** and **audit IPC, atomicity, and shared-state bugs in seconds**.

---

## Why TransState?

- **Pure static extraction:** Zero runtime execution, zero external subprocesses, zero Python/Node runtime dependencies.
- **14 swappable frontends:** CLI, Web, Linux OS (`systemd`, Polkit, D-Bus, `udev`), GTK, Qt, Electron (`gui-electron`), Electron+Tauri (`gui-desktop-ipc`), and Android (`gui-android`) all lower into one language-neutral IR (`IrProgram`).
- **Cross-file resolution & shared-state tracking:** Indexes exported string constants and helper function summaries across JS/TS modules and tracks mutable module-level state (`state:<module>:<var>`) to surface multi-action contention hotspots.
- **Deterministic static auditor (`trans-state audit`):** 14 rules (`TLIB001`–`TLIB008`, `TS101`–`TS104`, `TS201`–`TS202`) flagging unguarded irreversible mutations, delete-before-rename, non-transactional writes, IPC mode mismatches, spaghetti state hubs, asymmetric flags, blind overwrites, mutate-before-guard bugs, unsettled timeout `.kill()` deadlocks, and optimistic UI invokes without `try/catch` — in **text**, **JSON**, or **SARIF 2.1.0**.
- **Visual Spaghetti X-Ray (`trans-state graph`):** Exports the bipartite `Action ↔ State` graph to color-coded **Mermaid**, **Graphviz DOT**, or **JSON** with a deterministic **Spaghetti Score (0–100)** and refactoring suggestions.
- **Explicit uncertainty (never silently drops):** Unresolved guards, effects, and dynamic surfaces are emitted explicitly as `UNKNOWN_CONDITION`, `UNKNOWN_EFFECT`, and `not_mapped`.
- **Native stdio MCP server (`trans-state mcp`):** Drop-in Model Context Protocol JSON-RPC 2.0 server exposing `trans_state_audit`, `trans_state_graph`, `trans_state_before_command`, and `trans_state_frontends` for AI coding agents.
- **Queryable over CLI, HTTP/JSON, and GraphQL subset:** Query `before(action, given)`, `before-cmd`, `resolve`, `diff`, and `verify-hashes`.

---

## Quick Start

```bash
cargo build
cargo test
```

List all 14 registered frontends:

```bash
cargo run -- frontends
```

### 1. Audit Any Repository (Text, JSON, or SARIF 2.1.0)

```bash
# Human-readable terminal audit
cargo run -- audit --repo /path/to/electron-app --frontend gui-electron --format text

# CI gate with SARIF 2.1.0 output (exits with code 2 if any High/Critical finding exists)
cargo run -- audit --repo /path/to/repo --format sarif --fail-on high --out audit.sarif

# Export visual Action <-> State graph + Spaghetti Score (Mermaid, DOT, or JSON)
cargo run -- graph --repo /path/to/electron-app --frontend gui-electron --format mermaid --out state-graph.mmd
```

### 2. Extract a Transition Manifest

```bash
cargo run -- extract \
  --repo /path/to/repo \
  --app my-app \
  --format json \
  --out manifests/my-app.transitions.json
```

**Skipped sources.** GUI and vanilla JavaScript discovery use a **512 KiB per-file**
limit. TransState lists skipped paths, sizes and the active limit on stderr. In an
interactive terminal it asks once whether to retry just those files at **16 MiB**.
Press Enter to decline. Accepting adds eligible files before analysis so cross-file
references resolve without a second full scan. Files above 16 MiB stay excluded.

Pipes, CI and MCP never wait for input. To change the limit, run the source command
with `--max-file-bytes` (bytes from `1` to `16777216`, or `max`):

```bash
cargo run -- extract --repo . --max-file-bytes 1048576 --format json
cargo run -- audit --repo . --max-file-bytes max --format text
```

A manifest records remaining skips under `not_mapped` with kind `source_size_limit`.
Audit and graph reports carry these as coverage warnings, not findings. To fill a gap,
rescan with `--repo`; `--manifest` only reads saved results. Rust callers can configure
`FrontendRegistry::set_file_limit` and optionally handle the batch with `on_skipped`.

Refresh TransState's own self-audit manifest:

```bash
cargo run -- extract \
  --repo . \
  --app trans-state \
  --format json \
  --out manifests/trans-state.transitions.json
```

### 3. Predict a Command Before Running It (`before-cmd`)

Query the bundled FFmpeg reference manifest ([manifests/ffmpeg.transitions.json](manifests/ffmpeg.transitions.json)):

```bash
cargo run -- before-cmd \
  --dir manifests \
  --cmd "ffmpeg -y -i in.mp4 out.mp4" \
  --given '{"os.path_exists": true}'
```

### 4. Query via GraphQL Subset or HTTP Service

```bash
cargo run -- graphql \
  --dir manifests \
  --query 'query($g: JSON) { beforeCommand(cmd: "ffmpeg -y -i in.mp4 out.mp4", given: $g) { matchedApp matchedAction status hasIrreversible blocksOnStdin transitions { id outcome effects { op target reversible timing { onCancel } } } } }' \
  --variables '{"g":{"os.path_exists":true}}'

cargo run -- serve --dir manifests --bind 127.0.0.1:8787
```

Endpoints exposed by `trans-state serve`: `GET /health`, `GET /v1/apps`, `POST /v1/resolve`, `POST /v1/before`, `POST /v1/before-command`, `POST /graphql`, `GET /graphql/sdl`.

### 5. Run as an MCP Server for AI Agents (`trans-state mcp`)

```bash
cargo run -- mcp
```

Exposes `trans_state_audit`, `trans_state_graph`, `trans_state_before_command`, and `trans_state_frontends` over stdio JSON-RPC 2.0.

### 6. Verify Provenance Hashes & Diff Releases

```bash
cargo run -- verify-hashes --repo /path/to/repo --manifest manifests/my-app.transitions.json
cargo run -- diff --old manifests/my-app-v1.transitions.json --new manifests/my-app-v2.transitions.json
```

---

## Supported Frontends (14)

| Frontend | Targets |
| --- | --- |
| `js-oxc` | Vanilla JS (`oxc_parser`), HTML triggers, ServiceWorkers, PocketBase hooks/routes |
| `ts-nextjs` | TypeScript/TSX, Next.js API routes, React Query optimistic mutations, Prisma `onDelete: Cascade` |
| `python-mcp` | Python MCP `@server.tool()` and `@server.custom_route()` handlers |
| `python-cli` | Python `argparse` CLIs and scripts |
| `python-web` | Flask & `aiohttp` routes, async job queues, interprocedural helper inlining |
| `shell-posix` | POSIX/Bash scripts (`if/else`, `trap EXIT`, destructive ops, redirections) |
| `linux-os` | `systemd` `.service`/`.timer`, XDG `.desktop`, `docker-compose`, Polkit, D-Bus, `udev` |
| `rust` | Rust `clap` `Subcommand` CLIs, HTTP routers, `std::fs`/`Command`/`TcpListener`/`unsafe` audit |
| `c-cli` | C CLI drivers (`OptionDef`, GNU `struct option`, `getopt_long`, POSIX/FFmpeg I/O sinks) |
| `gui-gtk` | GTK3/GTK4/Libadwaita (`.ui`, `.blp`, C/Rust/PyGObject `GActionEntry`, `GFile`, `GSettings`, `GDBusProxy`) |
| `gui-qt` | Qt5/Qt6 Widgets & QML (C++, `.ui`, `.qml`, PySide6/PyQt6, `QMessageBox`, `QSettings`, `QDBusInterface`) |
| `gui-desktop-ipc` | Combined Electron + Tauri IPC extraction |
| `gui-electron` | Dedicated Electron frontend (cross-file imports/consts, injected `ipc`, HOF handlers, shared-state tracking) |
| `gui-android` | Jetpack Compose (`.kt`), XML layouts, Kotlin/Java Views, `AndroidManifest.xml`, Room/DataStore/Intents |

See [docs/FRONTENDS.md](docs/FRONTENDS.md) for extraction details and how to add a new `LanguageFrontend`.

---

## Documentation

| Document | Contents |
| --- | --- |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | `code -> IR -> DSL -> audit/query` pipeline, cross-file export index, shared-state graph, provenance |
| [docs/AUDIT-RULES.md](docs/AUDIT-RULES.md) | All 14 deterministic audit rules (`TLIB001`–`TLIB008`, `TS101`–`TS104`, `TS201`–`TS202`), SARIF 2.1.0 & CI |
| [docs/FRONTENDS.md](docs/FRONTENDS.md) | All 14 frontends, auto-detection rules, and frontend authoring guide |
| [docs/ART-DIRECTION.md](docs/ART-DIRECTION.md) | TransState visual identity, color tokens, logo/banner usage, diagramming conventions |
| [spec/dsl-v0.md](spec/dsl-v0.md) | Formal transition DSL v0 specification |

---

## Shipped Reference Manifests

- [manifests/ffmpeg.transitions.json](manifests/ffmpeg.transitions.json) — reference extraction from FFmpeg.
- [manifests/trans-state.transitions.json](manifests/trans-state.transitions.json) — TransState's own self-audit manifest.

## License

MIT — see [LICENSE](LICENSE).
