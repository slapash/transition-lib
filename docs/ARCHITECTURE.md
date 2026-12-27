# TransState Architecture

TransState (`trans-state`, library crate `trans_state`) is a deterministic, LLM-free, pure-Rust static compiler that extracts **software and OS state-transition manifests** directly from source code without executing the target program.

Pipeline overview: **`code -> IR -> DSL -> audit / query`**

## End-to-End Compiler Pipeline

```mermaid
flowchart LR
  subgraph Input["Target Repository / OS Configs (read-only)"]
    SRC["Source files<br/>(JS/TS, Py, Rust, C, Shell, UI, systemd)"]
  end

  subgraph FE["Swappable Frontends (src/frontend.rs)"]
    REG["FrontendRegistry<br/>(14 LanguageFrontend plugins)"]
    GUI["Shared GUI Primitives<br/>(src/frontends/gui_common.rs)"]
  end

  subgraph Core["Language-Neutral Core"]
    IR["IrProgram<br/>(src/ir.rs)"]
    WALK["Symbolic Walker<br/>(src/walker.rs)"]
    HASH["FIPS 180-4 SHA-256<br/>(src/hash.rs)"]
    SCHEMA["TransitionLibrary DSL<br/>(src/schema.rs)"]
  end

  subgraph Out["Outputs & Consumers"]
    MAN["*.transitions.json / YAML<br/>(src/yaml.rs)"]
    AUDIT["Static Auditor TLIB001-TLIB008<br/>(src/audit.rs)"]
    DIFF["Structural Diff<br/>(src/diff.rs)"]
    SERVE["HTTP/JSON + GraphQL Service<br/>(src/serve.rs, src/graphql.rs)"]
  end

  SRC --> REG
  GUI -.-> REG
  REG -->|"IrProgram"| IR
  IR --> WALK
  SRC -->|"source bytes"| HASH
  WALK --> SCHEMA
  HASH -->|"source_hashes"| SCHEMA
  SCHEMA --> MAN
  SCHEMA --> AUDIT
  MAN --> DIFF
  MAN --> SERVE
```

## Module Map

| Module | Responsibility |
| --- | --- |
| `src/frontend.rs` | `LanguageFrontend` trait and `FrontendRegistry` managing all 14 built-in plugins and auto-detection. |
| `src/frontends/*.rs` | Language- and framework-specific static lowerers producing `IrProgram`. |
| `src/frontends/gui_common.rs` | Shared AT-SPI2 role/mnemonic normalization and native OS/GUI effect/guard helpers for all GUI frontends. |
| `src/ir.rs` | Language-neutral `IrProgram`, `IrEntry`, `IrMutation`, and `IrStmt` (`GuardReturn`, `BranchSplit`, `TryMutation`, `Emit`, `Call`). |
| `src/walker.rs` | Symbolic path explorer over `IrProgram` producing guarded branches, effects, outcomes, and timing metadata. |
| `src/schema.rs` | Versioned DSL types (`TransitionLibrary`, `ActionTransition`, `Effect`, `EffectOp`, `ConditionGuard`, `Reversibility`, `Atomicity`, `NotMappedSurface`). |
| `src/vocab.rs` | Normalized vocabulary helpers for predicates, scopes, and canonical naming. |
| `src/hash.rs` | Pure-Rust FIPS 180-4 SHA-256 source-file hashing and manifest provenance verification (`verify-hashes`). |
| `src/audit.rs` | Deterministic static security, atomicity, IPC, and shared-state auditor (`TLIB001`–`TLIB008`) outputting text, JSON, and SARIF 2.1.0. |
| `src/diff.rs` | Structural and security regression diffing between two manifests (`NONE` / `INFO` / `WARN` / `HIGH`). |
| `src/cli_bind.rs` | Concrete CLI command binding (`before-cmd`), e.g. parsing `ffmpeg -y -i in.mp4 out.mp4` against extracted CLI option definitions. |
| `src/compose.rs` | `ServiceIndex` manifest store, cross-action composition (`depth`), `before()` evaluation, and field projection. |
| `src/query.rs` | Core transition query helpers. |
| `src/graphql.rs` | Zero-dependency custom GraphQL query subset executor and SDL generator. |
| `src/serve.rs` | Blocking HTTP/JSON + GraphQL server (`trans-state serve`). |
| `src/yaml.rs` | Canonical YAML emitter for manifests and query results. |

## Zero-Execution Security Guarantees

TransState is designed to safely inspect untrusted repositories and privileged OS definitions:

1. **No target execution:** Frontends only read files from disk and run pure-Rust parsers (such as `oxc_parser` for JS/TS/JSX/TSX). Target code is never imported, evaluated, or executed.
2. **Zero external runtime dependencies:** No Python, Node.js, JVM, or shell subprocesses are spawned during extraction, auditing, diffing, or serving.
3. **Explicit uncertainty (no silent drops):** Anything that cannot be statically resolved is preserved explicitly in the manifest instead of omitted:
   - Unresolved conditions emit `UNKNOWN_CONDITION`.
   - Unresolved side effects emit `UNKNOWN_EFFECT` (`EffectOp::UnknownEffect`).
   - Unmapped handlers, orphan IPC channels, or unsupported surfaces are recorded in `not_mapped` (`NotMappedSurface`).
4. **Read-only provenance:** `extract` and `verify-hashes` never modify the target repository.

## Language-Neutral IR (`src/ir.rs`)

Every frontend lowers into the same `IrProgram` containing:

- `entries`: Canonical action IDs (e.g., `ui.deleteEvent`, `mcp.delete_event`, `ui.ipc.<channel>`) mapped to `IrEntry { action, handler_name, triggers }`.
- `functions`: Named callable bodies lowered as `Vec<IrStmt>`.
- `not_mapped`: Discovered surfaces that could not be lowered (`NotMappedSurface`).
- `primary_source`: Fallback source file path for unresolved handlers.

The symbolic walker (`src/walker.rs`) operates solely on `IrStmt`:

- `GuardReturn`: Early-return conditional guard splitting the execution into an exit branch (`true_guard`) and a continuation branch (`false_guard`).
- `BranchSplit`: Two-way conditional split (`if` / `else`).
- `TryMutation`: Fallible persistent/external mutation with `after_success`, `on_error`, and optional `error_predicate` (defaults to `net.backend_reachable`).
- `Emit`: Direct side effect already resolved by the frontend or adapter.
- `Call`: Interprocedural call into another lowered function in `IrProgram::functions`.

## Cross-File JS/TS Export & Call-Graph Indexing

In Electron/desktop IPC extraction (`src/frontends/gui_desktop_ipc.rs`), TransState builds a repository-wide **`ElectronExportIndex`** before lowering individual handlers:

1. **First pass (export discovery):** Scans JS/TS modules to collect exported functions (`export_index.exported_funcs`) and module exports.
2. **Alias resolution:** Uses `JsFileAliases::from_program_with_exports(&prog, &rel, &export_index, &known_files)` to resolve local and cross-file imported identifiers, constants, and re-exports.
3. **Interprocedural lowering:** Passes the shared `export_index` into handler lowering so IPC handlers that delegate to helper modules preserve their guards, side effects, and source evidence across file boundaries.

## Shared-State Contention Tracking

When frontends detect writes to module-level mutable variables or state objects (for example in `src/frontends/gui_desktop_ipc.rs`), they emit:

```text
EffectOp::StateChange  target: "state:<module_stem>:<var_name>"
```

During static auditing (`src/audit.rs`), `audit_library` aggregates every `EffectOp::StateChange` whose target begins with `"state:"` into a `state_writers` map keyed by target and action name. When **two or more distinct actions** mutate the same `state:<module>:<var>` target, TransState:

- Increments `AuditSummary::shared_state_hotspots`.
- Emits a **`TLIB007` (`SHARED_STATE_CONTENTION`)** finding listing all contending actions and source locations.

## SHA-256 Provenance (`src/hash.rs`)

TransState embeds a pure-Rust implementation of **FIPS 180-4 SHA-256** (zero external crypto crates):

- Every extracted manifest records `source_hashes` covering the files referenced during extraction.
- `trans-state verify-hashes --repo <path> --manifest <file>` recomputes SHA-256 digests directly from disk and reports any drift, missing files, or tampered entries.
- Combined with `trans-state diff --old <v1> --new <v2>`, teams get verifiable CI provenance from source commit to manifest artifact.

## HTTP/JSON & GraphQL Query Service

Start the query service over any directory of `*.transitions.json` manifests:

```bash
trans-state serve --dir manifests --bind 127.0.0.1:8787
```

| Endpoint | Method | Purpose |
| --- | --- | --- |
| `/health` | `GET` | Liveness check |
| `/v1/apps` | `GET` | List loaded app manifests |
| `/v1/resolve` | `POST` | Resolve a UI selector/label, CLI command, MCP tool, or D-Bus name to action IDs |
| `/v1/before` | `POST` | Evaluate `before(action, given)` with optional cross-action composition `depth` and field projection |
| `/v1/before-command` | `POST` | Parse a concrete CLI command and predict its transition outcome |
| `/graphql` | `POST` | Execute queries against the custom zero-dependency GraphQL subset |
| `/graphql/sdl` | `GET` | Retrieve the schema definition language (SDL) |

### GraphQL Subset Scope

The `/graphql` endpoint and `trans-state graphql` CLI command implement a **compact, zero-dependency subset** tailored to transition manifests:

- **Supported:** `query` operations, named operations, variables, aliases, nested field selections, `resolve`, `before`, `beforeCommand`, `apps`, `action` (`transitions`, `missingConditions`, `hasIrreversible`, `hasUnknown`), SDL at `GET /graphql/sdl`, and custom `__schemaSdl` root field.
- **Not supported:** mutations, subscriptions, standard introspection (`__schema`, `__type`, `__typename`), fragments, directives, and the full GraphQL type system.
