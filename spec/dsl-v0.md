# Transition Library DSL v0 (`dsl_version: "0.1"`)

This specification defines the JSON manifest format emitted by `trans-state extract` and consumed by
`trans-state before`, `before-cmd`, `resolve`, `diff`, `verify-hashes`, `graphql`, and `serve`.

The DSL is language-neutral: manifests describe **what an external actor can trigger**, **which
conditions guard each resulting branch**, and **which side effects occur, when, and whether they
are reversible**. It is produced statically; TransState never executes the target application.

## 1. Top-level manifest (`TransitionLibrary`)

A manifest is a single UTF-8 JSON object. Field order in generated manifests is deterministic.

| Field | Type | Notes |
| --- | --- | --- |
| `dsl_version` | string | Always `"0.1"` for this version of the DSL. |
| `app` | string | Application identifier supplied at extraction time (e.g. `"ffmpeg"`, `"trans-state"`). |
| `commit` | string | Source revision identifier recorded at extraction time (short git hash when available). |
| `frontends` | array of string | Frontend IDs that contributed actions, sorted/deduplicated. |
| `summary` | object | See §1.1. |
| `source_hashes` | object (map path → hex) | Optional; omitted when empty. Relative evidence file paths mapped to lowercase FIPS 180-4 SHA-256 digests. |
| `actions` | array of `ActionTransition` | See §2. |
| `not_mapped` | array of `NotMappedSurface` | Always present (possibly empty). Explicit unmapped findings; see §4. |

### 1.1 `summary`

| Field | Type | Meaning |
| --- | --- | --- |
| `total_entry_points` | integer | Total triggers across all actions. |
| `total_actions` | integer | `actions.length`. |
| `mapped_actions` | integer | Actions with `status == "MAPPED"`. |
| `partial_actions` | integer | Actions with `status == "PARTIAL"`. |
| `not_mapped_surfaces` | integer | `not_mapped.length`. |
| `actions_with_irreversible_effects` | integer | Actions containing at least one effect with `reversible == "no"`. |
| `total_unknowns` | integer | Sum of `unknown_count` over all actions. |

## 2. `ActionTransition`

| Field | Type | Notes |
| --- | --- | --- |
| `dsl_version` | string | `"0.1"`. |
| `app` | string | Same application identifier as the manifest. |
| `commit` | string | Same commit as the manifest. |
| `action` | string | Stable action identifier, e.g. `cli.ffmpeg`, `ui.deleteEvent`. |
| `status` | enum | `MAPPED`, `PARTIAL`, or `NOT_MAPPED` (see §2.4). |
| `triggers` | array of `Trigger` | Entry points that invoke the action. |
| `branches` | array of `Branch` | Alternative guarded outcomes. |
| `unknown_count` | integer | Number of unknown guards/effects/surfaces recorded for this action. |

### 2.1 `Trigger`

| Field | Type | Notes |
| --- | --- | --- |
| `surface` | enum | `ui`, `mcp`, `http`, `cli`, `dbus`, `hook`. |
| `selector` | string | Selector, route, tool name, command token, D-Bus name, etc. |
| `event` | string | Event/verb (e.g. `click`, `http_request`, `exec`, `call`). |
| `evidence` | array of string | Provenance references, normally `relative/path:line`. |
| `role` | string | Optional. UI role (e.g. `button`). |
| `label` | string | Optional. Human-visible label. |
| `context` | string | Optional. Enclosing UI context (e.g. `dialog#eventDialog`). |

Optional fields are omitted from JSON when absent.

### 2.2 `Branch`, `ConditionGuard`, `Effect`, `Timing`

A `Branch` is one possible execution outcome:

| Field | Type | Notes |
| --- | --- | --- |
| `id` | string | Branch identifier, unique within the action. |
| `guards` | array of `ConditionGuard` | All guards must hold for the branch to apply. |
| `effects` | array of `Effect` | Side effects on this branch (may be empty for no-op/rejection). |
| `outcome` | enum | `noop`, `mutated`, `rejected`, `unknown`. |
| `evidence` | array of string | `path:line` provenance for the branch. |
| `next_actions` | array of string | Optional; omitted when empty. Follow-up actions/commands unlocked by this branch. |
| `blocks_on_stdin` | boolean | Optional; true when the branch may wait for interactive stdin (e.g. CLI prompt). |

`ConditionGuard`:

| Field | Type | Notes |
| --- | --- | --- |
| `predicate` | string | A canonical vocabulary predicate (§3), or `UNKNOWN_CONDITION`. |
| `value` | JSON | Required value (boolean, string, etc. according to predicate domain). |
| `evidence` | string | `path:line`. |
| `raw_expr` | string | Optional. Original source expression for auditability. |

`Effect`:

| Field | Type | Notes |
| --- | --- | --- |
| `op` | enum | `CREATE`, `UPDATE`, `DELETE`, `STATE_CHANGE`, `UI_NOTIFY`, `INVALIDATE`, `PUBLISH`, `REJECTED`, `UNKNOWN_EFFECT`. |
| `target` | string | Resource URI (see §2.3). |
| `reversible` | enum | `yes`, `no`, `unknown`. |
| `timing` | `Timing` | Temporal/transactional behavior. |
| `evidence` | array of string | `path:line` provenance. |
| `scope` | enum | `single`, `collection`, `cascade`, `query`, `session`, `global`, `unknown`. |
| `detail` | string | Optional extra description (e.g. syscall or helper name). |
| `expires` | string | Optional expiry/retention annotation. |

`Timing`:

| Field | Type | Notes |
| --- | --- | --- |
| `when` | enum | `optimistic`, `immediate`, `deferred`, `recurring`, `on_event`. |
| `delay` | string | Optional delay annotation. |
| `cancellable_by` | string | Optional command/action that cancels the effect; indexing also surfaces it in `next_actions`. |
| `atomicity` | enum | Optional: `atomic`, `non_transactional_side_effect`, `racy`. |
| `on_cancel` | string | Optional rollback/cleanup behavior if cancelled. |

### 2.3 Effect targets

`target` is a `scheme:identifier` URI. Schemes used by built-in frontends include:

- `db:` persistent database records/collections (e.g. `db:pocketbase/events/:id`)
- `fs:` filesystem paths
- `net:` network/remote targets (e.g. `net:ssh/host/path`)
- `proc:` process/system resources (e.g. `proc:systemd/unit`, `proc:exec/script`)
- `ui:` DOM or runtime UI state
- `storage:` browser storage
- `ipc:` channels, events, service-worker caches
- `dbus:` D-Bus names, `polkit:` Polkit action IDs

Unknown or synthetic targets may use `proc:external/...`; unresolved effects must use
`op: "UNKNOWN_EFFECT"` and `reversible: "unknown"` rather than inventing certainty.

### 2.4 Mapping status

- `MAPPED`: the frontend resolved the action's triggers, guards, and effects without unknowns.
- `PARTIAL`: the action is present but contains at least one unknown guard/effect/surface or
  incomplete mapping (`unknown_count > 0`).
- `NOT_MAPPED`: a queried action does not exist in an indexed library. In query results,
  `status` is `NOT_MAPPED` and `hasUnknown` is `true`.

## 3. Condition vocabulary

Guards use a closed, upfront vocabulary. Built-in predicates (`src/vocab.rs`):

| Predicate | Domain |
| --- | --- |
| `ui.editing_event`, `ui.view_changed`, `ui.page_visible`, `ui.dialog_open` | bool |
| `user.confirm_dialog` | enum: `accepted`, `cancelled` |
| `user.confirm_title_matches` | bool |
| `auth.session_valid`, `auth.token_valid`, `auth.email_invited` | bool |
| `auth.role` | enum: `owner`, `member`, `superuser`, `none` |
| `input.title_non_empty`, `input.date_valid`, `input.time_valid`, `input.time_range_valid`, `input.people_resolved`, `input.color_valid`, `input.place_non_empty`, `input.place_is_new`, `input.has_changes`, `input.json_valid` | bool |
| `db.record_exists`, `db.person_linkable`, `net.backend_reachable`, `storage.writable` | bool |
| `ipc.clipboard_allowed`, `ipc.channel_available`, `ipc.is_remote_message` | bool |
| `sw.dev_mode` | bool |
| `sw.message_type` | enum: `stale`, `skip-waiting`, `other` |
| `http.method_is_get` | bool |
| `os.path_exists`, `os.env_set`, `os.is_root`, `os.is_container`, `os.secrets_present` | bool |
| `os.polkit_auth` | enum: `yes`, `no`, `auth_self`, `auth_self_keep`, `auth_admin`, `auth_admin_keep` |
| `os.dbus_activated` | bool |
| `os.udev_action` | enum: `add`, `remove`, `change`, `bind`, `unbind`, `any` |
| `cli.arg_provided`, `cli.target_unique`, `cli.recursive`, `cli.interactive`, `cli.stdin_tty` | bool |
| `cli.overwrite_mode` | enum: `force`, `never`, `prompt` |
| `cli.output_kind` | enum: `file`, `null`, `stream`, `stdout` |
| `app.demo_mode`, `app.search_configured`, `queue.job_exists` | bool |

If static extraction cannot map a condition, it must emit `UNKNOWN_CONDITION` with `raw_expr`
and mark the action partial; it must never guess a predicate value.

## 4. `NotMappedSurface`

Explicit records for discovered entry points that could not be lowered:

| Field | Type | Notes |
| --- | --- | --- |
| `surface` | enum | Same values as `Trigger.surface`. |
| `kind` | string | Source construct (e.g. `add_url_rule`, `@app.custom_hook`). |
| `selector` | string | Best-effort selector (may be empty). |
| `evidence` | string | `path:line`. |
| `reason` | string | Why mapping was not possible. |

The extractor must not silently drop discovered surfaces; unresolved surfaces appear here and are
counted by `summary.not_mapped_surfaces`.

## 5. Evaluation semantics

Given a map of predicate values `given`:

1. A branch **matches** when every guard predicate present in `given` equals the guard's `value`.
   Guards whose predicate is absent from `given` are treated as unknown, not as failures.
2. A missing condition is reported only when multiple branches match and the absent predicate has
   differing possible values across them (or the predicate is `UNKNOWN_CONDITION`).
3. `has_irreversible` is true when any matching branch contains an effect with
   `reversible: "no"`.
4. `has_unknown` is true when any matching branch contains `UNKNOWN_EFFECT`, an effect with
   `reversible: "unknown"`, or an `UNKNOWN_CONDITION` guard.
5. Unknown action lookups return `status: NOT_MAPPED`, `has_unknown: true`, and no matching
   branches.

`trans-state before` answers for a known `(app, action)`. `trans-state before-cmd` first maps a CLI command line
to an action via manifest triggers (or built-in CLI heuristics when no manifest matches) and then
applies the same semantics.

## 6. Provenance and verification

- Evidence strings are `relative/path:line`, relative to the repository root used for extraction.
- `source_hashes` keys are relative POSIX paths; values are lowercase SHA-256 hex digests.
- `verify-hashes` recomputes digests and returns `ok`, `checked`, `mismatched`
  (`path`, `expected`, `actual`), and `missing_files`.
- Paths that are absolute, contain `..`, or escape the repository root are rejected and reported
  as missing files rather than read.
- Extraction is deterministic: repeating extraction on the same source produces byte-identical
  output.

## 7. Regression diff (`trans-state diff`)

`diff_libraries(old, new)` reports `risk_level` and structured change lists:

- `risk_level`:
  - `HIGH`: any new irreversible effect, or any dropped guard whose predicate starts with `auth.`,
    `user.confirm`, or `os.polkit`.
  - `WARN`: any other dropped guard, an increase in `total_unknowns`, or new `not_mapped` entries.
  - `INFO`: added/removed actions, added guards, or removed irreversible effects.
  - `NONE`: otherwise.
- Change lists: `added_actions`, `removed_actions`, `new_irreversible_effects`,
  `removed_irreversible_effects`, `dropped_guards`, `added_guards`, `new_unknowns`, `new_not_mapped`.

Guard add/drop comparison considers guards on `mutated` branches and requires both old and new
versions of the action to have at least one `mutated` branch.

## 8. Query interfaces (informative)

- HTTP: `GET /health`, `GET /v1/apps`, `POST /v1/resolve`, `POST /v1/before`,
  `POST /v1/before-command`, `POST /graphql`, `GET /graphql/sdl`.
- Request/response bodies are JSON. The server binds to the address passed to `--bind`
  (default loopback example `127.0.0.1:8787`).
- `POST /graphql` implements a **custom GraphQL subset**, not a spec-complete GraphQL server:
  queries, variables, aliases, nested selection, and JSON object literals are supported; mutations,
  subscriptions, introspection, fragments, and directives are not supported. `GET /graphql/sdl`
  returns the served SDL, and the custom root field `__schemaSdl` returns it in-band.

## 9. Explicit limitations

- Manifests are static approximations. They do not model runtime data flow, dynamic dispatch
  beyond frontend heuristics, or behavior of external binaries invoked through opaque commands;
  such cases surface as unknowns/`not_mapped` rather than inferred facts.
- Frontend coverage is finite (see `trans-state frontends`). Unsupported languages yield no actions or
  explicit `not_mapped` records where the frontend can still discover entry points.
- The HTTP server is intentionally minimal (single-threaded, bounded request bodies and I/O
  timeouts) and is not hardened as a public internet service.
- Only the FFmpeg reference manifest and the `trans-state` self-audit manifest are shipped in this
  repository; other applications and OS manifests are not published here.
