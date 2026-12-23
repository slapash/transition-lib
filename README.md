# tlib — Static Software & OS Transition Compiler

`tlib` is a deterministic, LLM-free, pure-Rust static compiler that extracts **software and OS state-transition manifests** (`code -> IR -> DSL`) directly from source code — without executing the target application.

It produces versioned, SHA-256-verified `*.transitions.json` manifests and serves them over a zero-dependency **GraphQL + HTTP/JSON query service** so agents or auditors can ask *what will happen before executing an action or CLI command*.

## Key Properties

- **Pure static extraction:** Never executes target apps or spawns external runtimes (zero Python/Node runtime dependencies; zero external subprocesses).
- **Swappable language frontends:** 9 built-in `LanguageFrontend` plugins lowering into a single language-neutral IR (`IrProgram`).
- **Explicit uncertainty (no silent drops):** Unresolved guards, effects, and unmapped surfaces are emitted explicitly as `UNKNOWN_CONDITION`, `UNKNOWN_EFFECT`, and `not_mapped`.
- **5-phase timing model:** `optimistic`, `immediate`, `deferred`, `recurring`, and `on_event`, plus `delay`, `cancellable_by`, `atomicity`, `on_cancel`, and `blocks_on_stdin`.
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

## Quick Start

Build and test:

```bash
cargo build
cargo test
```

List registered frontends:

```bash
cargo run -- frontends
```

Query the included FFmpeg test manifest ([manifests/ffmpeg.transitions.json](manifests/ffmpeg.transitions.json)) before running a concrete CLI command:

```bash
cargo run -- before-cmd \
  --dir manifests \
  --cmd "ffmpeg -y -i in.mp4 out.mp4" \
  --given '{"os.path_exists": true}'
```

Run a GraphQL query against a manifest directory:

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
- `GET /v1/resolve`
- `POST /v1/before`
- `POST /v1/before-command`
- `POST /graphql`
- `GET /graphql/sdl`

## Extracting a Repository

```bash
cargo run -- extract \
  --repo /path/to/repo \
  --app my-app \
  --format json \
  --out manifests/my-app.transitions.json
```

Verify provenance hashes or diff two manifests:

```bash
cargo run -- verify-hashes --repo /path/to/repo --manifest manifests/my-app.transitions.json
cargo run -- diff --old manifests/my-app-v1.transitions.json --new manifests/my-app-v2.transitions.json
```

## Specification

See [spec/dsl-v0.md](spec/dsl-v0.md) for the transition DSL specification.
