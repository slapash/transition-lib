//! Deterministic Action <-> State Transition Graph, Spaghetti Score,
//! Refactoring Suggester, and Mermaid / DOT / JSON exporters for TransState.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::schema::{EffectOp, Reversibility, TransitionLibrary};

const MERMAID_STATE_CAP: usize = 30;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StateNode {
    pub id: String,
    pub module: String,
    pub var: String,
    pub writers: Vec<String>,
    pub readers: Vec<String>,
    pub clearers: Vec<String>,
    pub evidence: Vec<String>,
    pub is_spaghetti_hub: bool,
    pub is_asymmetric: bool,
    pub has_blind_overwrite: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GraphEdge {
    pub from_action: String,
    pub to_state: String,
    /// `"write"` | `"read"` | `"clear"`
    pub kind: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RefactorSuggestion {
    pub severity: String,
    pub category: String,
    pub target: String,
    pub message: String,
    pub evidence: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitionGraph {
    pub app: String,
    pub commit: String,
    pub frontends: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Deterministic coupling / defect score clamped to `0..=100`.
    pub spaghetti_score: u32,
    pub total_actions: usize,
    pub total_state_nodes: usize,
    pub spaghetti_hubs: usize,
    pub states: Vec<StateNode>,
    pub edges: Vec<GraphEdge>,
    pub suggestions: Vec<RefactorSuggestion>,
}

#[derive(Default)]
struct StateAcc {
    writers: BTreeSet<String>,
    readers: BTreeSet<String>,
    clearers: BTreeSet<String>,
    evidence: BTreeSet<String>,
}

fn parse_state_target(target: &str) -> (String, String) {
    let rest = target.strip_prefix("state:").unwrap_or(target);
    if let Some((module, var)) = rest.rsplit_once(':') {
        (module.to_string(), var.to_string())
    } else {
        (String::new(), rest.to_string())
    }
}

fn classify_state_effect(detail: Option<&str>) -> &'static str {
    let d = detail.unwrap_or("").trim();
    if d.starts_with("read ") {
        "read"
    } else if d.starts_with("clear ") {
        "clear"
    } else {
        "write"
    }
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

fn dedup_sorted(values: impl IntoIterator<Item = String>) -> Vec<String> {
    values.into_iter().collect::<BTreeSet<_>>().into_iter().collect()
}

/// Build the deterministic Action <-> State transition graph and compute the
/// spaghetti score and refactoring suggestions for `lib`.
pub fn build_transition_graph(lib: &TransitionLibrary) -> TransitionGraph {
    let mut state_map: BTreeMap<String, StateAcc> = BTreeMap::new();
    let mut edge_map: BTreeMap<(String, String, String), BTreeSet<String>> = BTreeMap::new();

    let mut pattern_mutate_before_guard: BTreeMap<String, (String, BTreeSet<String>)> =
        BTreeMap::new();
    let mut pattern_unsettled_timeout_kill: BTreeMap<String, (String, BTreeSet<String>)> =
        BTreeMap::new();
    let mut pattern_optimistic_no_catch: BTreeMap<String, (String, BTreeSet<String>)> =
        BTreeMap::new();
    let mut unguarded_irreversible_count: u32 = 0;

    for action in &lib.actions {
        for branch in &action.branches {
            let unguarded = branch.guards.is_empty();

            for eff in &branch.effects {
                if eff.reversible == Reversibility::No && unguarded {
                    unguarded_irreversible_count = unguarded_irreversible_count.saturating_add(1);
                }

                if eff.target.starts_with("pattern:mutate_before_guard:") {
                    let entry = pattern_mutate_before_guard
                        .entry(eff.target.clone())
                        .or_insert_with(|| (action.action.clone(), BTreeSet::new()));
                    entry.1.extend(eff.evidence.iter().cloned());
                } else if eff.target.starts_with("pattern:unsettled_timeout_kill:") {
                    let entry = pattern_unsettled_timeout_kill
                        .entry(eff.target.clone())
                        .or_insert_with(|| (action.action.clone(), BTreeSet::new()));
                    entry.1.extend(eff.evidence.iter().cloned());
                } else if eff.target.starts_with("pattern:optimistic_no_catch:") {
                    let entry = pattern_optimistic_no_catch
                        .entry(eff.target.clone())
                        .or_insert_with(|| (action.action.clone(), BTreeSet::new()));
                    entry.1.extend(eff.evidence.iter().cloned());
                }

                if eff.op == EffectOp::StateChange && eff.target.starts_with("state:") {
                    let kind = classify_state_effect(eff.detail.as_deref());
                    let acc = state_map.entry(eff.target.clone()).or_default();
                    match kind {
                        "read" => {
                            acc.readers.insert(action.action.clone());
                        }
                        "clear" => {
                            acc.clearers.insert(action.action.clone());
                        }
                        _ => {
                            acc.writers.insert(action.action.clone());
                        }
                    }
                    acc.evidence.extend(eff.evidence.iter().cloned());

                    edge_map
                        .entry((action.action.clone(), eff.target.clone(), kind.to_string()))
                        .or_default()
                        .extend(eff.evidence.iter().cloned());
                }
            }
        }
    }

    let mut states: Vec<StateNode> = Vec::with_capacity(state_map.len());
    let mut suggestions: Vec<RefactorSuggestion> = Vec::new();

    let mut hub_count: usize = 0;
    let mut blind_overwrite_count: u32 = 0;
    let mut asymmetric_count: u32 = 0;

    for (id, acc) in state_map {
        let (module, var) = parse_state_target(&id);
        let writers: Vec<String> = acc.writers.into_iter().collect();
        let readers: Vec<String> = acc.readers.into_iter().collect();
        let clearers: Vec<String> = acc.clearers.into_iter().collect();
        let evidence: Vec<String> = acc.evidence.into_iter().collect();

        let is_spaghetti_hub = writers.len() >= 4;
        let is_asymmetric = !writers.is_empty() && !readers.is_empty() && clearers.is_empty();
        let has_blind_overwrite =
            writers.len() >= 2 && writers.iter().any(|w| !readers.contains(w));

        if is_spaghetti_hub {
            hub_count += 1;
            suggestions.push(RefactorSuggestion {
                severity: "high".to_string(),
                category: "spaghetti_hub".to_string(),
                target: id.clone(),
                message: format!(
                    "State '{}' is written by {} distinct actions ({}); consolidate writes behind a single reducer, state machine, or serialized command queue.",
                    id,
                    writers.len(),
                    writers.join(", ")
                ),
                evidence: evidence.clone(),
            });
        }

        if is_asymmetric {
            asymmetric_count = asymmetric_count.saturating_add(1);
            suggestions.push(RefactorSuggestion {
                severity: "medium".to_string(),
                category: "asymmetric_flag".to_string(),
                target: id.clone(),
                message: format!(
                    "State '{}' is written ({}) and read ({}) but never explicitly cleared; add a cleanup/reset path on completion, cancel, or error.",
                    id,
                    writers.join(", "),
                    readers.join(", ")
                ),
                evidence: evidence.clone(),
            });
        }

        if has_blind_overwrite {
            blind_overwrite_count = blind_overwrite_count.saturating_add(1);
            let blind_writers: Vec<&str> = writers
                .iter()
                .filter(|w| !readers.contains(w))
                .map(String::as_str)
                .collect();
            suggestions.push(RefactorSuggestion {
                severity: "medium".to_string(),
                category: "blind_overwrite".to_string(),
                target: id.clone(),
                message: format!(
                    "State '{}' is written by actions that never read it first ({}); guard transitions with current-state checks or compare-and-set semantics.",
                    id,
                    blind_writers.join(", ")
                ),
                evidence: evidence.clone(),
            });
        }

        states.push(StateNode {
            id,
            module,
            var,
            writers,
            readers,
            clearers,
            evidence,
            is_spaghetti_hub,
            is_asymmetric,
            has_blind_overwrite,
        });
    }

    for (target, (action_name, ev)) in &pattern_mutate_before_guard {
        suggestions.push(RefactorSuggestion {
            severity: "high".to_string(),
            category: "mutate_before_guard".to_string(),
            target: target.clone(),
            message: format!(
                "Action '{}' mutates state before checking its guard condition ({}); move validation before the mutation or roll back on rejection.",
                action_name, target
            ),
            evidence: ev.iter().cloned().collect(),
        });
    }

    for (target, (action_name, ev)) in &pattern_unsettled_timeout_kill {
        suggestions.push(RefactorSuggestion {
            severity: "high".to_string(),
            category: "unsettled_timeout_kill".to_string(),
            target: target.clone(),
            message: format!(
                "Action '{}' kills or aborts a timed operation without settling state/listeners ({}); ensure timeout paths clear in-flight flags and resolve/reject callers.",
                action_name, target
            ),
            evidence: ev.iter().cloned().collect(),
        });
    }

    for (target, (action_name, ev)) in &pattern_optimistic_no_catch {
        suggestions.push(RefactorSuggestion {
            severity: "high".to_string(),
            category: "optimistic_no_catch".to_string(),
            target: target.clone(),
            message: format!(
                "Action '{}' performs an optimistic update without a catch/rollback path ({}); revert state and notify the user when the async operation fails.",
                action_name, target
            ),
            evidence: ev.iter().cloned().collect(),
        });
    }

    let raw_score: u32 = (hub_count as u32)
        .saturating_mul(15)
        .saturating_add(blind_overwrite_count.saturating_mul(8))
        .saturating_add(asymmetric_count.saturating_mul(6))
        .saturating_add((pattern_mutate_before_guard.len() as u32).saturating_mul(10))
        .saturating_add((pattern_unsettled_timeout_kill.len() as u32).saturating_mul(12))
        .saturating_add((pattern_optimistic_no_catch.len() as u32).saturating_mul(12))
        .saturating_add(unguarded_irreversible_count.saturating_mul(5));
    let spaghetti_score = raw_score.min(100);

    let edges: Vec<GraphEdge> = edge_map
        .into_iter()
        .map(|((from_action, to_state, kind), ev)| GraphEdge {
            from_action,
            to_state,
            kind,
            evidence: dedup_sorted(ev),
        })
        .collect();

    suggestions.sort_by(|a, b| {
        severity_rank(&b.severity)
            .cmp(&severity_rank(&a.severity))
            .then_with(|| a.category.cmp(&b.category))
            .then_with(|| a.target.cmp(&b.target))
    });

    let total_state_nodes = states.len();

    TransitionGraph {
        app: lib.app.clone(),
        commit: lib.commit.clone(),
        frontends: lib.frontends.clone(),
        warnings: lib.coverage_warnings(),
        spaghetti_score,
        total_actions: lib.actions.len(),
        total_state_nodes,
        spaghetti_hubs: hub_count,
        states,
        edges,
        suggestions,
    }
}

fn sanitize_id(prefix: &str, index: usize) -> String {
    format!("{prefix}_{index}")
}

fn escape_mermaid_label(s: &str) -> String {
    s.replace('"', "'")
        .replace('\n', " ")
        .replace('\r', " ")
        .replace('[', "(")
        .replace(']', ")")
        .replace('{', "(")
        .replace('}', ")")
}

fn escape_dot_string(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('"', "\\\"")
        .replace('\n', "\\n")
        .replace('\r', "")
}

/// Render the transition graph as a styled Mermaid `flowchart LR` diagram.
///
/// Caps output to the top 30 most-connected state nodes so large repositories
/// remain readable.
pub fn format_graph_mermaid(g: &TransitionGraph) -> String {
    let mut out = String::new();
    out.push_str("flowchart LR\n");
    for warning in &g.warnings {
        out.push_str(&format!("  %% warning: {warning}\n"));
    }
    out.push_str("  classDef state fill:#151C2C,stroke:#334155,color:#F8FAFC\n");
    out.push_str("  classDef hub fill:#1F121A,stroke:#F43F5E,color:#F8FAFC\n");
    out.push_str("  classDef action fill:#0B0F17,stroke:#22D3EE,color:#22D3EE\n");
    out.push_str("  classDef warn fill:#1C1917,stroke:#F59E0B,color:#F59E0B\n");

    let mut ranked_states: Vec<&StateNode> = g.states.iter().collect();
    ranked_states.sort_by(|a, b| {
        let deg_a = a.writers.len() + a.readers.len() + a.clearers.len();
        let deg_b = b.writers.len() + b.readers.len() + b.clearers.len();
        deg_b
            .cmp(&deg_a)
            .then_with(|| b.is_spaghetti_hub.cmp(&a.is_spaghetti_hub))
            .then_with(|| a.id.cmp(&b.id))
    });
    ranked_states.truncate(MERMAID_STATE_CAP);

    let included_states: BTreeSet<&str> = ranked_states.iter().map(|s| s.id.as_str()).collect();
    let mut state_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut action_ids: BTreeMap<&str, String> = BTreeMap::new();

    for (idx, state) in ranked_states.iter().enumerate() {
        let nid = sanitize_id("S", idx);
        let label = escape_mermaid_label(&state.id);
        let class_name = if state.is_spaghetti_hub {
            "hub"
        } else if state.is_asymmetric || state.has_blind_overwrite {
            "warn"
        } else {
            "state"
        };
        out.push_str(&format!("  {nid}[\"{label}\"]:::{class_name}\n"));
        state_ids.insert(state.id.as_str(), nid);
    }

    let mut next_action_idx = 0usize;
    for edge in &g.edges {
        if !included_states.contains(edge.to_state.as_str()) {
            continue;
        }
        let aid = action_ids
            .entry(edge.from_action.as_str())
            .or_insert_with(|| {
                let id = sanitize_id("A", next_action_idx);
                next_action_idx += 1;
                let label = escape_mermaid_label(&edge.from_action);
                out.push_str(&format!("  {id}([\"{label}\"]):::action\n"));
                id
            })
            .clone();
        let sid = &state_ids[edge.to_state.as_str()];
        let arrow = match edge.kind.as_str() {
            "read" => "-.->|read|",
            "clear" => "==>|clear|",
            _ => "-->|write|",
        };
        out.push_str(&format!("  {aid} {arrow} {sid}\n"));
    }

    out
}

/// Render the transition graph as a valid Graphviz DOT `digraph TransState`.
pub fn format_graph_dot(g: &TransitionGraph) -> String {
    let mut out = String::new();
    out.push_str("digraph TransState {\n");
    for warning in &g.warnings {
        out.push_str(&format!("  // warning: {warning}\n"));
    }
    out.push_str("  rankdir=LR;\n");
    out.push_str("  graph [bgcolor=\"#0B0F17\", fontcolor=\"#F8FAFC\", label=\"");
    out.push_str(&escape_dot_string(&format!(
        "{} (commit {}, spaghetti_score={})",
        g.app, g.commit, g.spaghetti_score
    )));
    out.push_str("\", labelloc=t];\n");
    out.push_str("  node [fontname=\"monospace\", fontsize=10];\n");
    out.push_str("  edge [fontname=\"monospace\", fontsize=9];\n");

    let mut state_ids: BTreeMap<&str, String> = BTreeMap::new();
    for (idx, state) in g.states.iter().enumerate() {
        let nid = sanitize_id("S", idx);
        let (fill, stroke) = if state.is_spaghetti_hub {
            ("#1F121A", "#F43F5E")
        } else if state.is_asymmetric || state.has_blind_overwrite {
            ("#1C1917", "#F59E0B")
        } else {
            ("#151C2C", "#334155")
        };
        let label = escape_dot_string(&state.id);
        out.push_str(&format!(
            "  {nid} [label=\"{label}\", shape=box, style=filled, fillcolor=\"{fill}\", color=\"{stroke}\", fontcolor=\"#F8FAFC\"];\n"
        ));
        state_ids.insert(state.id.as_str(), nid);
    }

    let mut action_ids: BTreeMap<&str, String> = BTreeMap::new();
    let mut next_action_idx = 0usize;
    for edge in &g.edges {
        let Some(sid) = state_ids.get(edge.to_state.as_str()) else {
            continue;
        };
        let aid = action_ids
            .entry(edge.from_action.as_str())
            .or_insert_with(|| {
                let id = sanitize_id("A", next_action_idx);
                next_action_idx += 1;
                let label = escape_dot_string(&edge.from_action);
                out.push_str(&format!(
                    "  {id} [label=\"{label}\", shape=ellipse, style=filled, fillcolor=\"#0B0F17\", color=\"#22D3EE\", fontcolor=\"#22D3EE\"];\n"
                ));
                id
            })
            .clone();
        let (style, color, label) = match edge.kind.as_str() {
            "read" => ("dashed", "#94A3B8", "read"),
            "clear" => ("bold", "#10B981", "clear"),
            _ => ("solid", "#F59E0B", "write"),
        };
        out.push_str(&format!(
            "  {aid} -> {sid} [label=\"{label}\", style={style}, color=\"{color}\", fontcolor=\"{color}\"];\n"
        ));
    }

    out.push_str("}\n");
    out
}

/// Serialize the transition graph to a `serde_json::Value`.
pub fn format_graph_json(g: &TransitionGraph) -> Value {
    serde_json::to_value(g).expect("TransitionGraph is always JSON-serializable")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{
        ActionTransition, Branch, Effect, LibrarySummary, MappingStatus, Outcome, Scope, Timing,
    };

    fn make_state_effect(target: &str, detail: &str, ev: &str) -> Effect {
        Effect {
            op: EffectOp::StateChange,
            target: target.to_string(),
            reversible: Reversibility::Yes,
            timing: Timing::immediate(),
            evidence: vec![ev.to_string()],
            scope: Scope::Session,
            detail: Some(detail.to_string()),
            expires: None,
        }
    }

    fn make_action(name: &str, effects: Vec<Effect>) -> ActionTransition {
        ActionTransition {
            dsl_version: "0".to_string(),
            app: "demo".to_string(),
            commit: "abc123".to_string(),
            action: name.to_string(),
            status: MappingStatus::Mapped,
            triggers: vec![],
            branches: vec![Branch {
                id: "b0".to_string(),
                guards: vec![],
                effects,
                outcome: Outcome::Mutated,
                evidence: vec![],
                next_actions: vec![],
                blocks_on_stdin: None,
            }],
            unknown_count: 0,
        }
    }

    #[test]
    fn builds_graph_flags_and_score() {
        let lib = TransitionLibrary {
            dsl_version: "0".to_string(),
            app: "demo".to_string(),
            commit: "abc123".to_string(),
            frontends: vec!["ts".to_string()],
            summary: LibrarySummary {
                total_entry_points: 4,
                total_actions: 4,
                mapped_actions: 4,
                partial_actions: 0,
                not_mapped_surfaces: 0,
                actions_with_irreversible_effects: 0,
                total_unknowns: 0,
            },
            source_hashes: BTreeMap::new(),
            actions: vec![
                make_action(
                    "a1",
                    vec![
                        make_state_effect("state:app:busy", "read busy", "a.ts:1"),
                        make_state_effect("state:app:busy", "write busy = true", "a.ts:2"),
                    ],
                ),
                make_action(
                    "a2",
                    vec![make_state_effect("state:app:busy", "write busy = true", "a.ts:10")],
                ),
                make_action(
                    "a3",
                    vec![make_state_effect("state:app:busy", "write busy = false", "a.ts:20")],
                ),
                make_action(
                    "a4",
                    vec![
                        make_state_effect("state:app:busy", "write busy = true", "a.ts:30"),
                        Effect {
                            op: EffectOp::StateChange,
                            target: "pattern:optimistic_no_catch:a4".to_string(),
                            reversible: Reversibility::No,
                            timing: Timing::immediate(),
                            evidence: vec!["a.ts:31".to_string()],
                            scope: Scope::Session,
                            detail: None,
                            expires: None,
                        },
                    ],
                ),
            ],
            not_mapped: vec![],
        };

        let g = build_transition_graph(&lib);
        assert_eq!(g.total_actions, 4);
        assert_eq!(g.total_state_nodes, 1);
        assert_eq!(g.spaghetti_hubs, 1);

        let node = &g.states[0];
        assert_eq!(node.module, "app");
        assert_eq!(node.var, "busy");
        assert!(node.is_spaghetti_hub);
        assert!(node.is_asymmetric);
        assert!(node.has_blind_overwrite);
        // 15 (hub) + 8 (blind) + 6 (asym) + 12 (optimistic_no_catch) + 5 (unguarded irrev) = 46
        assert_eq!(g.spaghetti_score, 46);
        assert_eq!(g.suggestions.len(), 4);

        let mmd = format_graph_mermaid(&g);
        assert!(mmd.starts_with("flowchart LR\n"));
        assert!(mmd.contains(":::hub"));
        assert!(mmd.contains("-.->|read|"));
        assert!(mmd.contains("-->|write|"));

        let dot = format_graph_dot(&g);
        assert!(dot.starts_with("digraph TransState {"));
        assert!(dot.contains("style=dashed"));

        let json = format_graph_json(&g);
        assert_eq!(json["spaghetti_score"], 46);
    }
}
