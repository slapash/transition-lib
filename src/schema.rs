//! Core Transition Library DSL v0 types.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Surface {
    Ui,
    Mcp,
    Http,
    Cli,
    Dbus,
    Hook,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EffectOp {
    Create,
    Update,
    Delete,
    StateChange,
    UiNotify,
    Invalidate,
    Publish,
    Rejected,
    UnknownEffect,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TimingPhase {
    Optimistic,
    Immediate,
    Deferred,
    Recurring,
    OnEvent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Atomicity {
    Atomic,
    NonTransactionalSideEffect,
    Racy,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scope {
    Single,
    Collection,
    Cascade,
    Query,
    Session,
    Global,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Reversibility {
    Yes,
    No,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Noop,
    Mutated,
    Rejected,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum MappingStatus {
    Mapped,
    Partial,
    NotMapped,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trigger {
    pub surface: Surface,
    pub selector: String,
    pub event: String,
    pub evidence: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Timing {
    pub when: TimingPhase,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub delay: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cancellable_by: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub atomicity: Option<Atomicity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_cancel: Option<String>,
}

impl Timing {
    pub fn immediate() -> Self {
        Self {
            when: TimingPhase::Immediate,
            delay: None,
            cancellable_by: None,
            atomicity: None,
            on_cancel: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Effect {
    pub op: EffectOp,
    pub target: String,
    pub reversible: Reversibility,
    pub timing: Timing,
    pub evidence: Vec<String>,
    pub scope: Scope,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConditionGuard {
    pub predicate: String,
    pub value: Value,
    pub evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_expr: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Branch {
    pub id: String,
    pub guards: Vec<ConditionGuard>,
    pub effects: Vec<Effect>,
    pub outcome: Outcome,
    pub evidence: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub next_actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocks_on_stdin: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionTransition {
    pub dsl_version: String,
    pub app: String,
    pub commit: String,
    pub action: String,
    pub status: MappingStatus,
    pub triggers: Vec<Trigger>,
    pub branches: Vec<Branch>,
    pub unknown_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotMappedSurface {
    pub surface: Surface,
    pub kind: String,
    pub selector: String,
    pub evidence: String,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LibrarySummary {
    pub total_entry_points: usize,
    pub total_actions: usize,
    pub mapped_actions: usize,
    pub partial_actions: usize,
    pub not_mapped_surfaces: usize,
    pub actions_with_irreversible_effects: usize,
    pub total_unknowns: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitionLibrary {
    pub dsl_version: String,
    pub app: String,
    pub commit: String,
    pub frontends: Vec<String>,
    pub summary: LibrarySummary,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub source_hashes: BTreeMap<String, String>,
    pub actions: Vec<ActionTransition>,
    pub not_mapped: Vec<NotMappedSurface>,
}

pub(crate) const SIZE_LIMIT_KIND: &str = "source_size_limit";

impl TransitionLibrary {
    /// Keep incomplete coverage separate from findings, severity gates and graph scores.
    pub fn coverage_warnings(&self) -> Vec<String> {
        self.not_mapped
            .iter()
            .filter(|item| item.kind == SIZE_LIMIT_KIND)
            .map(|item| format!("{:?}: {}", item.selector, item.reason.escape_debug()))
            .collect()
    }
}
