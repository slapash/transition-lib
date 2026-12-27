//! Transition library structural & security-regression diff (`trans-state diff`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::schema::{ActionTransition, EffectOp, NotMappedSurface, Outcome, Reversibility, TransitionLibrary};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RiskLevel {
    None,
    Info,
    Warn,
    High,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct EffectRef {
    pub action: String,
    pub branch_id: String,
    pub op: EffectOp,
    pub target: String,
    pub reversible: Reversibility,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardChange {
    pub action: String,
    pub predicate: String,
    pub value: Value,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransitionDiff {
    pub from_app: String,
    pub from_commit: String,
    pub to_app: String,
    pub to_commit: String,
    pub risk_level: RiskLevel,
    pub added_actions: Vec<String>,
    pub removed_actions: Vec<String>,
    pub new_irreversible_effects: Vec<EffectRef>,
    pub removed_irreversible_effects: Vec<EffectRef>,
    pub dropped_guards: Vec<GuardChange>,
    pub added_guards: Vec<GuardChange>,
    pub new_unknowns: usize,
    pub new_not_mapped: Vec<String>,
}

fn is_high_risk_guard(predicate: &str) -> bool {
    predicate.starts_with("auth.")
        || predicate.starts_with("user.confirm")
        || predicate.starts_with("os.polkit")
}

fn canonical_json(value: &Value) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "null".to_string())
}

fn collect_irreversible_effects(
    lib: &TransitionLibrary,
) -> BTreeMap<(String, EffectOp, String), EffectRef> {
    let mut map: BTreeMap<(String, EffectOp, String), EffectRef> = BTreeMap::new();
    for action in &lib.actions {
        for branch in &action.branches {
            for effect in &branch.effects {
                if effect.reversible == Reversibility::No {
                    let key = (action.action.clone(), effect.op, effect.target.clone());
                    let candidate = EffectRef {
                        action: action.action.clone(),
                        branch_id: branch.id.clone(),
                        op: effect.op,
                        target: effect.target.clone(),
                        reversible: effect.reversible,
                    };
                    match map.get(&key) {
                        Some(existing) if existing.branch_id <= candidate.branch_id => {}
                        _ => {
                            map.insert(key, candidate);
                        }
                    }
                }
            }
        }
    }
    map
}

fn collect_mutated_guards(actions: &[&ActionTransition]) -> (bool, BTreeMap<(String, String), Value>) {
    let mut has_mutated = false;
    let mut guards = BTreeMap::new();
    for action in actions {
        for branch in &action.branches {
            if branch.outcome == Outcome::Mutated {
                has_mutated = true;
                for guard in &branch.guards {
                    let key = (guard.predicate.clone(), canonical_json(&guard.value));
                    guards.entry(key).or_insert_with(|| guard.value.clone());
                }
            }
        }
    }
    (has_mutated, guards)
}

fn format_not_mapped(nm: &NotMappedSurface) -> String {
    let selector = nm.selector.trim();
    let evidence = nm.evidence.trim();
    match (selector.is_empty(), evidence.is_empty()) {
        (false, false) => format!("{selector} ({evidence})"),
        (false, true) => selector.to_string(),
        (true, false) => evidence.to_string(),
        (true, true) => nm.kind.clone(),
    }
}

/// Computes a deterministic structural and security-regression diff between two transition libraries.
pub fn diff_libraries(old: &TransitionLibrary, new: &TransitionLibrary) -> TransitionDiff {
    let mut old_by_action: BTreeMap<&str, Vec<&ActionTransition>> = BTreeMap::new();
    for a in &old.actions {
        old_by_action.entry(a.action.as_str()).or_default().push(a);
    }
    let mut new_by_action: BTreeMap<&str, Vec<&ActionTransition>> = BTreeMap::new();
    for a in &new.actions {
        new_by_action.entry(a.action.as_str()).or_default().push(a);
    }

    let added_actions: Vec<String> = new_by_action
        .keys()
        .filter(|name| !old_by_action.contains_key(*name))
        .map(|s| (*s).to_string())
        .collect();
    let removed_actions: Vec<String> = old_by_action
        .keys()
        .filter(|name| !new_by_action.contains_key(*name))
        .map(|s| (*s).to_string())
        .collect();

    let old_irrev = collect_irreversible_effects(old);
    let new_irrev = collect_irreversible_effects(new);

    let mut new_irreversible_effects: Vec<EffectRef> = new_irrev
        .iter()
        .filter(|(key, _)| !old_irrev.contains_key(*key))
        .map(|(_, eff)| eff.clone())
        .collect();
    new_irreversible_effects.sort();

    let mut removed_irreversible_effects: Vec<EffectRef> = old_irrev
        .iter()
        .filter(|(key, _)| !new_irrev.contains_key(*key))
        .map(|(_, eff)| eff.clone())
        .collect();
    removed_irreversible_effects.sort();

    let mut dropped_guards = Vec::new();
    let mut added_guards = Vec::new();

    for (action_name, old_list) in &old_by_action {
        let Some(new_list) = new_by_action.get(action_name) else {
            continue;
        };
        let (old_has_mutated, old_guards) = collect_mutated_guards(old_list);
        let (new_has_mutated, new_guards) = collect_mutated_guards(new_list);

        if old_has_mutated && new_has_mutated {
            for ((predicate, val_key), value) in &old_guards {
                if !new_guards.contains_key(&(predicate.clone(), val_key.clone())) {
                    dropped_guards.push(GuardChange {
                        action: (*action_name).to_string(),
                        predicate: predicate.clone(),
                        value: value.clone(),
                    });
                }
            }
        }

        for ((predicate, val_key), value) in &new_guards {
            if !old_guards.contains_key(&(predicate.clone(), val_key.clone())) {
                added_guards.push(GuardChange {
                    action: (*action_name).to_string(),
                    predicate: predicate.clone(),
                    value: value.clone(),
                });
            }
        }
    }

    dropped_guards.sort_by(|a, b| {
        (&a.action, &a.predicate, canonical_json(&a.value))
            .cmp(&(&b.action, &b.predicate, canonical_json(&b.value)))
    });
    added_guards.sort_by(|a, b| {
        (&a.action, &a.predicate, canonical_json(&a.value))
            .cmp(&(&b.action, &b.predicate, canonical_json(&b.value)))
    });

    let new_unknowns = new
        .summary
        .total_unknowns
        .saturating_sub(old.summary.total_unknowns);

    let old_not_mapped: BTreeSet<String> = old.not_mapped.iter().map(format_not_mapped).collect();
    let new_not_mapped_set: BTreeSet<String> =
        new.not_mapped.iter().map(format_not_mapped).collect();
    let new_not_mapped: Vec<String> = new_not_mapped_set
        .difference(&old_not_mapped)
        .cloned()
        .collect();

    let risk_level = if !new_irreversible_effects.is_empty()
        || dropped_guards
            .iter()
            .any(|g| is_high_risk_guard(&g.predicate))
    {
        RiskLevel::High
    } else if !dropped_guards.is_empty() || new_unknowns > 0 || !new_not_mapped.is_empty() {
        RiskLevel::Warn
    } else if !added_actions.is_empty()
        || !removed_actions.is_empty()
        || !added_guards.is_empty()
        || !removed_irreversible_effects.is_empty()
    {
        RiskLevel::Info
    } else {
        RiskLevel::None
    };

    TransitionDiff {
        from_app: old.app.clone(),
        from_commit: old.commit.clone(),
        to_app: new.app.clone(),
        to_commit: new.commit.clone(),
        risk_level,
        added_actions,
        removed_actions,
        new_irreversible_effects,
        removed_irreversible_effects,
        dropped_guards,
        added_guards,
        new_unknowns,
        new_not_mapped,
    }
}
