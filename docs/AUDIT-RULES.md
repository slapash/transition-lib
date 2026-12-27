# TransState Static Audit Rules (`TLIB001`–`TLIB008`)

`audit_library()` in [src/audit.rs](../src/audit.rs) runs 8 deterministic static security, atomicity, IPC, and shared-state rules over any `TransitionLibrary` produced by any of the 14 frontends.

Output formats: `text`, `json`, and `sarif` (SARIF 2.1.0).

## Rule Reference Summary

| Rule ID | Rule Name | Severity | SARIF Level | Scope |
| --- | --- | --- | --- | --- |
| `TLIB001` | `UNGUARDED_IRREVERSIBLE` | `high` | `error` | All actions |
| `TLIB002` | `DESTRUCTIVE_BEFORE_RENAME` | `high` | `error` | All actions |
| `TLIB003` | `NON_TRANSACTIONAL_WRITE` | `medium` | `warning` | All actions |
| `TLIB004` | `IPC_MODE_MISMATCH` | `high` | `error` | `ui.ipc.*` / `ui.tauri.*` |
| `TLIB005` | `IPC_ORPHAN_CHANNEL` | `medium` | `warning` | `not_mapped` entries |
| `TLIB006` | `HIGH_RISK_IPC_NO_GUARD` | `medium` | `warning` | `ui.ipc.*` / `ui.tauri.*` |
| `TLIB007` | `SHARED_STATE_CONTENTION` | `medium` | `warning` | `state:<module>:<var>` |
| `TLIB008` | `UNKNOWN_EFFECT_ON_MUTATING_ACTION` | `low` | `note` | All actions |

## Severity-to-SARIF Mapping

From `AuditSeverity::sarif_level()` in `src/audit.rs`:

| `AuditSeverity` | SARIF `level` |
| --- | --- |
| `critical` | `error` |
| `high` | `error` |
| `medium` | `warning` |
| `low` | `note` |
| `info` | `note` |

## Detailed Rule Specifications

### `TLIB001` — `UNGUARDED_IRREVERSIBLE`

- **Severity:** `high` (`error`)
- **Trigger:** Any effect in a branch has `eff.reversible == Reversibility::No` while `branch.guards.is_empty()`.
- **Why it matters:** Irreversible mutations (permanent deletes, overwrites, destructive commands) without confirmation, authorization, or validation guards can cause unrecoverable data loss from a single accidental trigger or malformed request.

**Before (triggers `TLIB001`):**

```js
ipcMain.handle("project:delete", async (_event, targetPath) => {
  await fs.promises.rm(targetPath, { recursive: true, force: true });
});
```

**After (passes `TLIB001`):**

```js
ipcMain.handle("project:delete", async (event, targetPath) => {
  if (!isTrustedSender(event.senderFrame)) throw new Error("Forbidden");
  const { response } = await dialog.showMessageBox({
    type: "warning",
    buttons: ["Cancel", "Delete"],
    defaultId: 0,
  });
  if (response !== 1) return { cancelled: true };
  await fs.promises.rm(targetPath, { recursive: true, force: true });
});
```

---

### `TLIB002` — `DESTRUCTIVE_BEFORE_RENAME`

- **Severity:** `high` (`error`)
- **Trigger:** Within the same branch, an `EffectOp::Delete` precedes an `EffectOp::Create` or `EffectOp::Update` on the same normalized target stem (stripping `fs:` / `file:` prefixes and quotes).
- **Why it matters:** Deleting the existing file/state before writing its replacement creates a crash window where failure mid-sequence destroys the prior valid data.

**Before (triggers `TLIB002`):**

```js
await fs.promises.unlink(configPath);
await fs.promises.writeFile(configPath, JSON.stringify(data));
```

**After (passes `TLIB002`):**

```js
const tmpPath = `${configPath}.tmp`;
await fs.promises.writeFile(tmpPath, JSON.stringify(data));
await fs.promises.rename(tmpPath, configPath); // atomic replace on POSIX
```

---

### `TLIB003` — `NON_TRANSACTIONAL_WRITE`

- **Severity:** `medium` (`warning`)
- **Trigger:** An `EffectOp::Update` carries `eff.timing.atomicity == Some(Atomicity::NonTransactionalSideEffect)`.
- **Why it matters:** A direct in-place overwrite can leave the target file truncated or corrupted on crash, power loss, or disk-full conditions.

**Before (triggers `TLIB003`):**

```js
await fs.promises.writeFile(statePath, serialized);
```

**After (passes `TLIB003`):**

```js
const tmp = `${statePath}.tmp`;
const handle = await fs.promises.open(tmp, "w");
try {
  await handle.writeFile(serialized);
  await handle.sync();
} finally {
  await handle.close();
}
await fs.promises.rename(tmp, statePath);
```

---

### `TLIB004` — `IPC_MODE_MISMATCH`

- **Severity:** `high` (`error`)
- **Trigger:** On IPC actions (`ui.ipc.*` or `ui.tauri.*`):
  - `invoke` paired with `on` (and no `handle`) — renderer Promise hangs indefinitely.
  - `send` paired with `handle` (and no `on`) — fire-and-forget messages do not match.
- **Why it matters:** Mismatched Electron request/response (`invoke`/`handle`) vs. fire-and-forget (`send`/`on`) primitives silently break UI actions or deadlock renderer callers.

**Before (triggers `TLIB004`):**

```js
// preload.js
contextBridge.exposeInMainWorld("api", {
  saveFile: (data) => ipcRenderer.invoke("file:save", data),
});

// main.js
ipcMain.on("file:save", (_event, data) => writeState(data));
```

**After (passes `TLIB004`):**

```js
// main.js
ipcMain.handle("file:save", async (_event, data) => writeState(data));
```

---

### `TLIB005` — `IPC_ORPHAN_CHANNEL`

- **Severity:** `medium` (`warning`)
- **Trigger:** Any `not_mapped` entry with `kind == "ipc_orphan_channel"` or `kind == "tauri_orphan_invoke"`.
- **Why it matters:** Dead renderer/preload bridge methods or unregistered backend handlers create broken UI features and drift between frontend and backend contracts.

**Before (triggers `TLIB005`):**

```js
// preload.js calls a channel with no ipcMain.handle/on listener
ipcRenderer.invoke("workspace:export-legacy");
```

**After (passes `TLIB005`):**

Either register the missing `ipcMain.handle("workspace:export-legacy", ...)` listener or remove the unused preload method.

---

### `TLIB006` — `HIGH_RISK_IPC_NO_GUARD`

- **Severity:** `medium` (`warning`)
- **Trigger:** On IPC actions (`ui.ipc.*` or `ui.tauri.*`), an unguarded branch (`branch.guards.is_empty()`) targets any of:
  - `fs:trash/*`
  - `ui:clipboard`
  - `proc:*`
  - `shell:*`
- **Why it matters:** Exposing OS-level trash, clipboard, subprocess, or shell operations over IPC without validating sender origin or path/input bounds expands the blast radius of renderer bugs or XSS.

**Before (triggers `TLIB006`):**

```js
ipcMain.handle("shell:open-path", (_event, p) => shell.openPath(p));
```

**After (passes `TLIB006`):**

```js
ipcMain.handle("shell:open-path", (event, p) => {
  if (!isTrustedOrigin(event.senderFrame?.url)) throw new Error("Untrusted sender");
  if (!isInsideWorkspace(p)) throw new Error("Path outside workspace");
  return shell.openPath(p);
});
```

---

### `TLIB007` — `SHARED_STATE_CONTENTION`

- **Severity:** `medium` (`warning`)
- **Trigger:** Two or more distinct actions emit `EffectOp::StateChange` targeting the same `state:<module>:<var>` identifier.
- **Why it matters:** Concurrent or interleaved calls across windows/handlers can race or clobber module-level mutable state.

**Before (triggers `TLIB007`):**

```js
let currentProject = null;

ipcMain.handle("project:open", (_e, proj) => {
  currentProject = proj;
});

ipcMain.handle("project:reset", () => {
  currentProject = null;
});
```

**After (remediation):**

Consolidate writes through a single state reducer/mutex or scope state per window/session, and verify interleaved calls cannot leave inconsistent state.

---

### `TLIB008` — `UNKNOWN_EFFECT_ON_MUTATING_ACTION`

- **Severity:** `low` (`note`)
- **Trigger:** An action contains both at least one mutating effect (`EffectOp::Create`, `EffectOp::Update`, or `EffectOp::Delete`) and at least one `EffectOp::UnknownEffect`.
- **Why it matters:** Dynamic dispatch or unresolved calls alongside mutations prevent TransState from guaranteeing all side effects of the action are visible in the manifest.

**Before (triggers `TLIB008`):**

```js
ipcMain.handle("task:run", async (_e, cmd, args) => {
  await fs.promises.writeFile(logFile, `running ${cmd}\n`);
  return execFile(cmd, args); // dynamic target -> UNKNOWN_EFFECT
});
```

**After (passes `TLIB008`):**

```js
const ALLOWED_TASKS = { format: ["prettier", ["--write", "."]] };

ipcMain.handle("task:run", async (_e, taskName) => {
  const spec = ALLOWED_TASKS[taskName];
  if (!spec) throw new Error("Unsupported task");
  await fs.promises.writeFile(logFile, `running ${taskName}\n`);
  return execFile(spec[0], spec[1]);
});
```

## CLI Usage & `--fail-on` Exit Codes

Run against a repository on the fly or against a pre-extracted `*.transitions.json` manifest:

```bash
# Human-readable terminal summary
trans-state audit --repo /path/to/repo --format text

# Machine-readable JSON report
trans-state audit --manifest manifests/app.transitions.json --format json --out audit.json

# SARIF 2.1.0 for GitHub Code Scanning, failing CI on high or critical findings
trans-state audit --repo /path/to/repo --format sarif --fail-on high --out audit.sarif
```

| Flag / Condition | Exit Code |
| --- | --- |
| No findings (or `--fail-on` omitted) | `0` |
| Findings exist, all below `--fail-on` threshold | `0` |
| At least one finding meets or exceeds `--fail-on` (`critical`, `high`, `medium`, `low`) | `2` |
| Invalid arguments, missing repo/manifest, or I/O error | `1` |

## GitHub Actions SARIF 2.1.0 Workflow

Drop this workflow into `.github/workflows/transstate-audit.yml` to run deterministic audits and upload findings to GitHub Code Scanning:

```yaml
name: TransState Audit

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read
  security-events: write

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - name: Checkout repository
        uses: actions/checkout@v4

      - name: Install Rust toolchain
        uses: dtolnay/rust-toolchain@stable

      - name: Build TransState CLI
        run: cargo build --release --manifest-path /path/to/transition-lib/Cargo.toml

      - name: Run static transition audit (SARIF 2.1.0)
        run: |
          /path/to/transition-lib/target/release/trans-state audit \
            --repo . \
            --format sarif \
            --fail-on high \
            --out transstate-audit.sarif

      - name: Upload SARIF to GitHub Code Scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: transstate-audit.sarif
```
