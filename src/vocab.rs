//! Canonical upfront condition vocabulary and agent observation hints.

use serde_json::Value;

#[derive(Debug, Clone, Copy)]
pub struct PredicateSpec {
    pub name: &'static str,
    pub observe: &'static str,
    pub kind: PredicateDomain,
}

#[derive(Debug, Clone, Copy)]
pub enum PredicateDomain {
    Bool,
    Enum(&'static [&'static str]),
}

pub const VOCABULARY: &[PredicateSpec] = &[
    // UI state
    PredicateSpec {
        name: "ui.editing_event",
        observe: "Check whether #btnDelete is visible (not hidden) inside #eventDialog.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "ui.view_changed",
        observe: "Compare target view against active tab's data-view.",
        kind: PredicateDomain::Bool,
    },
    // User interaction
    PredicateSpec {
        name: "user.confirm_dialog",
        observe: "Depends on the agent/user choosing OK or Cancel on the confirm dialog.",
        kind: PredicateDomain::Enum(&["accepted", "cancelled"]),
    },
    PredicateSpec {
        name: "user.confirm_title_matches",
        observe: "Compare confirm_title argument against existing event's exact title.",
        kind: PredicateDomain::Bool,
    },
    // Auth & authorization
    PredicateSpec {
        name: "auth.session_valid",
        observe: "Check pb.authStore.isValid / whether #appScreen is visible instead of #authScreen.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "auth.token_valid",
        observe: "Check whether the MCP Bearer token exists in mcp_tokens, is not revoked, and links to a person.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "auth.email_invited",
        observe: "Check whether the signing-in email exists in the allowed_emails collection.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "auth.role",
        observe: "Inspect authenticated account role or token claims.",
        kind: PredicateDomain::Enum(&["owner", "member", "superuser", "none"]),
    },
    // Input validation
    PredicateSpec {
        name: "input.title_non_empty",
        observe: "Check that event title is non-empty after trimming whitespace.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "input.date_valid",
        observe: "Check that date matches YYYY-MM-DD.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "input.time_valid",
        observe: "Check that start/end times match 24h HH:MM.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "input.time_range_valid",
        observe: "For span events, check that end time is strictly after start time.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "input.people_resolved",
        observe: "Check that all facilitator names/emoji match rows in the people collection.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "input.color_valid",
        observe: "Check that color is one of blue, green, amber, rose, violet, slate.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "input.place_non_empty",
        observe: "Check that place name is non-empty after trimming whitespace.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "input.place_is_new",
        observe: "Check whether place name is absent from the existing places collection (case-insensitive).",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "input.has_changes",
        observe: "Check that at least one mutable field was provided in the update payload.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "input.json_valid",
        observe: "Check that the HTTP request body parses as valid JSON matching the endpoint schema.",
        kind: PredicateDomain::Bool,
    },
    // Database / persistence / system state
    PredicateSpec {
        name: "db.record_exists",
        observe: "Query GET /api/collections/events/records/:id.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "db.person_linkable",
        observe: "Check if a row in people contains the user's email and has no linked user yet.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "net.backend_reachable",
        observe: "Check navigator.onLine and GET /api/health == 200.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "storage.writable",
        observe: "Check browser storage availability / non-private quota.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "ipc.clipboard_allowed",
        observe: "Check browser clipboard-write permission in secure context.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "ipc.channel_available",
        observe: "Check 'BroadcastChannel' in window and navigator.serviceWorker.controller != null.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "ipc.is_remote_message",
        observe: "Check BroadcastChannel message payload has type === 'stale' and origin !== 'local'.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "ui.page_visible",
        observe: "Check document.visibilityState === 'visible'.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "ui.dialog_open",
        observe: "Check whether #eventDialog.open is true.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "sw.dev_mode",
        observe: "Check whether sw.js VERSION starts with '_' (unstamped dev build).",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "sw.message_type",
        observe: "Check postMessage data.type sent to the service worker.",
        kind: PredicateDomain::Enum(&["stale", "skip-waiting", "other"]),
    },
    PredicateSpec {
        name: "http.method_is_get",
        observe: "Check request.method === 'GET' and same-origin non-/api/ path.",
        kind: PredicateDomain::Bool,
    },
    // OS / CLI / systemd predicates
    PredicateSpec {
        name: "os.path_exists",
        observe: "Check stat() / test -e <path> on the target filesystem.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "os.env_set",
        observe: "Check whether the required environment variable is non-empty.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "os.is_root",
        observe: "Check effective UID == 0 (or systemd User=root).",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "os.is_container",
        observe: "Check systemd-detect-virt --container (ConditionVirtualization).",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "os.secrets_present",
        observe: "Check that required credential file (e.g. .secrets/admin.env) exists and is readable.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "cli.arg_provided",
        observe: "Check that required CLI positional argument or flag was supplied.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "cli.target_unique",
        observe: "Check that lookup needle matches exactly one record.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "os.polkit_auth",
        observe: "Check Polkit authorization result for the active session/caller (allow_active / allow_any).",
        kind: PredicateDomain::Enum(&["yes", "no", "auth_self", "auth_self_keep", "auth_admin", "auth_admin_keep"]),
    },
    PredicateSpec {
        name: "os.dbus_activated",
        observe: "Check whether the D-Bus service name is currently active or bus-activatable.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "os.udev_action",
        observe: "Check the kernel uevent ACTION (add, remove, change, bind, unbind).",
        kind: PredicateDomain::Enum(&["add", "remove", "change", "bind", "unbind", "any"]),
    },
    PredicateSpec {
        name: "cli.overwrite_mode",
        observe: "Check CLI overwrite flags (-y force, -n never, or interactive prompt).",
        kind: PredicateDomain::Enum(&["force", "never", "prompt"]),
    },
    PredicateSpec {
        name: "cli.output_kind",
        observe: "Check target output scheme/muxer (file, null, stream, stdout).",
        kind: PredicateDomain::Enum(&["file", "null", "stream", "stdout"]),
    },
    PredicateSpec {
        name: "cli.recursive",
        observe: "Check whether a recursive flag (-r / -R / --recursive) is set.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "cli.interactive",
        observe: "Check whether an interactive prompt flag (-i) or non-interactive override (-f / -nostdin) is set.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "cli.stdin_tty",
        observe: "Check isatty(STDIN_FILENO); non-TTY agents hang if a command waits for interactive stdin.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "app.demo_mode",
        observe: "Check NEXT_PUBLIC_DEMO / server demo mode configuration.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "app.search_configured",
        observe: "Check whether Meilisearch / search index backend is configured.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "queue.job_exists",
        observe: "Check whether the target job/prompt ID exists in the active or pending queue.",
        kind: PredicateDomain::Bool,
    },
    // Native GUI predicates
    PredicateSpec {
        name: "ui.document_modified",
        observe: "Check whether the active document/editor buffer has unsaved changes.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "ui.selection_non_empty",
        observe: "Check whether at least one item/row/text span is selected in the active view.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "user.file_dialog",
        observe: "Depends on the user/agent selecting a path or cancelling the native file chooser dialog.",
        kind: PredicateDomain::Enum(&["selected", "cancelled"]),
    },
    PredicateSpec {
        name: "os.trash_supported",
        observe: "Check whether the target filesystem supports moving items to the OS trash bin.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "ipc.channel_authorized",
        observe: "Check whether the desktop IPC channel/command is permitted by preload/capability policy.",
        kind: PredicateDomain::Bool,
    },
    PredicateSpec {
        name: "android.permission_granted",
        observe: "Check whether the required Android runtime permission is granted via checkSelfPermission / requestPermissions.",
        kind: PredicateDomain::Bool,
    },
];

pub fn validate_predicate(name: &str, value: &Value) -> bool {
    if name == "UNKNOWN_CONDITION" {
        return true;
    }
    let Some(spec) = VOCABULARY.iter().find(|p| p.name == name) else {
        return false;
    };
    match spec.kind {
        PredicateDomain::Bool => value.is_boolean(),
        PredicateDomain::Enum(allowed) => value.as_str().is_some_and(|s| allowed.contains(&s)),
    }
}

pub fn observe_hint(name: &str) -> &'static str {
    VOCABULARY
        .iter()
        .find(|p| p.name == name)
        .map(|p| p.observe)
        .unwrap_or("Unmapped condition — inspect source evidence directly.")
}
