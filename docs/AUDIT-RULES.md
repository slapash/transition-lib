# TransState Static Audit Rules (`TLIB001`–`TLIB008`, `TS101`–`TS104`, `TS201`–`TS202`)

`audit_library()` in [src/audit.rs](../src/audit.rs) runs 14 deterministic static security, atomicity, IPC, shared-state, state-machine, and async-deadlock rules over any `TransitionLibrary` produced by any of the 14 frontends.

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
| `TLIB007` | `SHARED_STATE_CONTENTION` | `medium` | `warning` | `state:<module>:<var>` (2–3 writers) |
| `TLIB008` | `UNKNOWN_EFFECT_ON_MUTATING_ACTION` | `low` | `note` | All actions |
| `TS101` | `SPAGHETTI_STATE_HUB` | `high` (>=5) / `medium` (4) | `error` / `warning` | `state:<module>:<var>` (4+ writers) |
| `TS102` | `ASYMMETRIC_STATE_FLAG` | `medium` | `warning` | `state:<module>:<var>` |
| `TS103` | `BLIND_STATE_OVERWRITE` | `medium` | `warning` | `state:<module>:<var>` |
| `TS104` | `MUTATE_BEFORE_GUARD` | `high` | `error` | `pattern:mutate_before_guard:*` |
| `TS201` | `UNSETTLED_TIMEOUT_KILL` | `high` | `error` | `pattern:unsettled_timeout_kill:*` |
| `TS202` | `OPTIMISTIC_UI_NO_ROLLBACK` | `high` | `error` | `pattern:optimistic_no_catch:*` |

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
- **Trigger:** Two or three distinct writer actions (excluding `read ` effects) emit `EffectOp::StateChange` targeting the same `state:<module>:<var>` identifier. When 4 or more distinct writer actions exist, `TS101` (`SPAGHETTI_STATE_HUB`) fires instead to avoid duplicate noise.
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

---

### `TS101` — `SPAGHETTI_STATE_HUB`

- **Severity:** `high` (`error`) if `>= 5` distinct writer actions, `medium` (`warning`) if `4`
- **Trigger:** A `state:<module>:<var>` target has `>= 4` distinct writer actions (counting `EffectOp::StateChange` effects whose `detail` does not start with `"read "`). Supersedes `TLIB007` at 4+ writers.
- **Why it matters:** Fragmenting mutations across many handlers makes valid state transitions hard to reason about and increases the risk of ordering bugs and invalid intermediate states.
- **Remediation:** Extract this shared state into a dedicated reducer/FSM module owning all transitions.

**Before (triggers `TS101`):**

```js
let sessionState = "idle";
ipcMain.handle("a", () => { sessionState = "starting"; });
ipcMain.handle("b", () => { sessionState = "running"; });
ipcMain.handle("c", () => { sessionState = "paused"; });
ipcMain.handle("d", () => { sessionState = "stopped"; });
```

**After (passes `TS101`):**

```js
// All transitions owned by sessionMachine.transition(event)
ipcMain.handle("session:event", (_e, ev) => sessionMachine.transition(ev));
```

---

### `TS102` — `ASYMMETRIC_STATE_FLAG`

- **Severity:** `medium` (`warning`)
- **Trigger:** A `state:<module>:<var>` target has at least 1 writer and at least 1 reader (`detail` starting with `"read "`) across actions, and 0 clearers (`detail` starting with `"clear "` or containing `".delete"` or `".clear"`).
- **Why it matters:** Flags, locks, or maps that are set and read but never reset can permanently stick an app in a busy, stale, or blocked state after errors or cancellations.
- **Remediation:** Ensure terminal, cancel, and completion transitions explicitly clear/reset this state.

**Before (triggers `TS102`):**

```js
const inFlight = new Set();
ipcMain.handle("job:start", (_e, id) => {
  if (inFlight.has(id)) return;
  inFlight.add(id);
  return runJob(id);
});
```

**After (passes `TS102`):**

```js
const inFlight = new Set();
ipcMain.handle("job:start", async (_e, id) => {
  if (inFlight.has(id)) return;
  inFlight.add(id);
  try {
    return await runJob(id);
  } finally {
    inFlight.delete(id);
  }
});
```

---

### `TS103` — `BLIND_STATE_OVERWRITE`

- **Severity:** `medium` (`warning`)
- **Trigger:** A `state:<module>:<var>` target has `>= 2` distinct writer actions and at least one writer action writes it without reading it first (not present in `readers`).
- **Why it matters:** Blindly overwriting shared state across multiple handlers can silently drop concurrent updates or clobber another window's session.
- **Remediation:** Merge or compare existing state before overwriting, or isolate state per window/session.

**Before (triggers `TS103`):**

```js
let settings = {};
ipcMain.handle("settings:setTheme", (_e, theme) => { settings = { theme }; });
ipcMain.handle("settings:setFont", (_e, font) => { settings = { font }; });
```

**After (passes `TS103`):**

```js
ipcMain.handle("settings:update", (_e, patch) => {
  settings = { ...settings, ...patch };
});
```

---

### `TS104` — `MUTATE_BEFORE_GUARD`

- **Severity:** `high` (`error`)
- **Trigger:** An effect has `target.starts_with("pattern:mutate_before_guard:")`.
- **Why it matters:** Mutating in-memory or on-disk state before evaluating early-return guards or completing fallible I/O leaves state corrupted when the guard rejects or the operation throws.
- **Remediation:** Evaluate all early-return guards and complete fallible I/O before mutating in-memory or on-disk state.

**Before (triggers `TS104`):**

```js
activeItem = nextItem;
if (!isValid(nextItem)) return { error: "invalid" };
```

**After (passes `TS104`):**

```js
if (!isValid(nextItem)) return { error: "invalid" };
activeItem = nextItem;
```

---

### `TS201` — `UNSETTLED_TIMEOUT_KILL`

- **Severity:** `high` (`error`)
- **Trigger:** An effect has `target.starts_with("pattern:unsettled_timeout_kill:")`.
- **Why it matters:** Sending `SIGTERM` on timeout without escalating to `SIGKILL`, closing stdio pipes, or settling the Promise can leave a child process hung and permanently deadlock serial task queues.
- **Remediation:** Escalate SIGTERM to SIGKILL, close stdio pipes, and settle the Promise on timeout so serial queues cannot deadlock.

**Before (triggers `TS201`):**

```js
const timer = setTimeout(() => {
  child.kill("SIGTERM");
}, timeoutMs);
```

**After (passes `TS201`):**

```js
const timer = setTimeout(() => {
  child.kill("SIGTERM");
  setTimeout(() => child.kill("SIGKILL"), 2000).unref();
  child.stdout?.destroy();
  child.stderr?.destroy();
  settleOnce(new Error("Command timed out"));
}, timeoutMs);
```

---

### `TS202` — `OPTIMISTIC_UI_NO_ROLLBACK`

- **Severity:** `high` (`error`)
- **Trigger:** An effect has `target.starts_with("pattern:optimistic_no_catch:")`.
- **Why it matters:** Updating UI or route state before an async IPC/network call without catching rejections leaves the UI desynchronized from backend truth when the call fails.
- **Remediation:** Wrap async IPC/network invokes in try/catch and roll back optimistic UI/route state on rejection.

**Before (triggers `TS202`):**

```js
setSaved(true);
await window.api.saveItem(item);
```

**After (passes `TS202`):**

```js
const prev = saved;
setSaved(true);
try {
  await window.api.saveItem(item);
} catch (err) {
  setSaved(prev);
  showError(err);
}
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
