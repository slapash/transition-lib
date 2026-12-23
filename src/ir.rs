//! Language-neutral Transition IR.
//!
//! Every swappable `LanguageFrontend` (JS/TS via oxc, Python, C, Bash, systemd, ...)
//! lowers source code into this IR. The symbolic walker (`walker.rs`) operates ONLY
//! on `IrProgram` and never depends on any language AST.

use std::collections::BTreeMap;

use crate::schema::{
    ConditionGuard, Effect, EffectOp, NotMappedSurface, Outcome, Reversibility, Scope, Trigger,
};

#[derive(Debug, Clone, Default)]
pub struct IrProgram {
    /// Entry points keyed by canonical action ID (e.g. "ui.deleteEvent", "mcp.delete_event", "hook.users.onRecordCreate").
    pub entries: BTreeMap<String, IrEntry>,
    /// Named callable bodies lowered from source functions/procedures.
    pub functions: BTreeMap<String, Vec<IrStmt>>,
    /// Discovered entry points or side-effectful surfaces that could NOT be lowered.
    /// Guarantees nothing in the codebase silently disappears.
    pub not_mapped: Vec<NotMappedSurface>,
    /// Source file path fallback when a handler is unresolved.
    pub primary_source: String,
}

#[derive(Debug, Clone)]
pub struct IrEntry {
    pub action: String,
    pub handler_name: String,
    pub triggers: Vec<Trigger>,
}

#[derive(Debug, Clone)]
pub struct IrMutation {
    pub op: EffectOp,
    pub op_name: String,
    pub target: String,
    pub scope: Scope,
    pub reversible: Reversibility,
    pub call_evidence: String,
    /// Precondition guards required by backend/OS/framework rules (e.g. PocketBase rule, POSIX perms).
    pub rule_guards: Vec<ConditionGuard>,
    pub rule_evidence: Option<String>,
    pub rule_reject_detail: String,
    /// Additional effects implied by schema/OS rules (e.g. cascadeDelete, hooks, realtime SSE fan-out).
    pub implied_effects: Vec<Effect>,
}

#[derive(Debug, Clone)]
pub enum IrStmt {
    /// Early-return conditional guard: if `true_guard` holds, emit `before_return` and exit;
    /// otherwise continue with `false_guard`.
    GuardReturn {
        true_guard: ConditionGuard,
        false_guard: ConditionGuard,
        before_return: Vec<IrStmt>,
        exit_outcome: Outcome,
        branch_id: Option<String>,
    },
    /// Two-way conditional split (e.g. `if (state.editing) { update } else { create }`).
    BranchSplit {
        then_guard: ConditionGuard,
        else_guard: ConditionGuard,
        then_body: Vec<IrStmt>,
        else_body: Vec<IrStmt>,
    },
    /// Fallible external/persistent mutation wrapped in error handling.
    TryMutation {
        mutation: IrMutation,
        after_success: Vec<IrStmt>,
        on_error: Vec<IrStmt>,
        catch_evidence: String,
        /// Optional override for error-path condition (defaults to `net.backend_reachable`).
        error_predicate: Option<String>,
    },
    /// Direct side effect already resolved by the frontend/adapter.
    Emit(Effect),
    /// Interprocedural call to another lowered function in `IrProgram::functions`.
    Call {
        callee: String,
        evidence: String,
    },
}
