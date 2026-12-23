# Transition Library DSL v0 — Specification & Clean Vocabulary

**Scope:** Universal, OS-ready transition DSL v0. First vertical slice targets
`calendar-app` (`ui.deleteEvent`), designed so the same schema scales without
breaking changes to ComfyUI and Linux OS actions.

## 1. Core Principles (Invariants)

1. **Deterministic & LLM-free extraction:** Running extraction twice on the same
   commit MUST produce byte-identical output.
2. **Never guess:**
   - Unrecognized branch condition → `UNKNOWN_CONDITION` (with raw source + `file:line`).
   - Unresolvable call / dynamic target → `UNKNOWN_EFFECT` (with `file:line`).
   - Unanalyzed surface → `NOT_MAPPED`.
   - None of these may ever appear as an empty effect list (`[]`).
3. **Every effect & branch carries `evidence`:** `relative/path:line`.
4. **Universal resource URIs:** Targets use domain-neutral schemes so policy
   rules work identically across web apps, services, and OS tools:
   - `db:<engine>/<collection>/<selector>` (e.g. `db:pocketbase/events/:id`)
   - `ui:<surface>/<selector>` (e.g. `ui:dom/#eventDialog`, `ui:dom/#toast`)
   - `storage:<kind>/<key>` (e.g. `storage:localStorage/hca-cal-snap:*`)
   - `ipc:<kind>/<channel>` (e.g. `ipc:service_worker/cache`, `ipc:broadcast_channel/cal-sync`)
   - `net:<proto>/<endpoint>` (e.g. `net:http/DELETE /api/collections/events/records/:id`)
   - *(OS-ready)* `fs:<path>`, `proc:<unit|pid>`, `dbus:<service/path>`, `pkg:<manager/name>`

## 2. Clean Condition Vocabulary (v0)

All branch guards MUST normalize into this canonical vocabulary (or explicitly
emit `UNKNOWN_CONDITION`). Each predicate declares its domain and an `observe`
hint telling an agent how to check its current value before acting.

| Predicate | Values | Meaning |
| --- | --- | --- |
| `ui.editing_event` | `bool` | An existing event is currently loaded in the edit dialog |
| `user.confirm_dialog` | `"accepted" \| "cancelled"` | User response to the native confirmation prompt |
| `auth.session_valid` | `bool` | Caller holds a valid authenticated session |
| `auth.role` | `"owner" \| "member" \| "superuser" \| "none"` | Caller privilege level |
| `net.backend_reachable` | `bool` | Backend API is reachable and responds without transport/5xx error |
| `db.record_exists` | `bool` | Target record exists at execution time |
| `storage.writable` | `bool` | Local persistent storage accepts writes (quota/privacy check) |
| `ipc.channel_available` | `bool` | Cross-tab / IPC channel is supported and open |

## 3. Effect Operations & Timing Layer

### Operations (`op`)
- `CREATE`, `UPDATE`, `DELETE` — persistent data/resource mutations
- `STATE_CHANGE` — UI or runtime state change (e.g., modal closed, view re-rendered)
- `UI_NOTIFY` — transient user feedback (toast/banner)
- `INVALIDATE` — cache invalidation
- `PUBLISH` — event/message emission over IPC or realtime bus
- `REJECTED` — operation explicitly refused with no data mutation
- `UNKNOWN_EFFECT` — side effect whose target or behavior cannot be proven statically

### Timing (`timing`)
- `when`: `"optimistic" | "immediate" | "deferred" | "recurring" | "on_event"`
- `delay` *(optional)*: e.g. `"350ms"`, `"1500ms"`, `"2800ms"`, `"async_message"`, `"unknown"`
- `cancellable_by` *(optional)*: action ID or `null` / `"unknown"`
- `atomicity` *(optional)*: `"atomic" | "non_transactional_side_effect" | "racy"`
