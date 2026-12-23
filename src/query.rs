//! Online query engine: `before(app, action, given)`.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

use crate::schema::{ActionTransition, Branch, EffectOp, MappingStatus, Reversibility};
use crate::vocab::observe_hint;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MissingCondition {
    pub predicate: String,
    pub possible_values: Vec<Value>,
    pub observe: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BeforeResult {
    pub app: String,
    pub commit: String,
    pub action: String,
    pub status: MappingStatus,
    pub given: BTreeMap<String, Value>,
    pub matching_branches: Vec<Branch>,
    pub missing_conditions: Vec<MissingCondition>,
    pub has_irreversible: bool,
    pub has_unknown: bool,
}

#[derive(Debug, Default)]
pub struct TransitionStore {
    by_key: BTreeMap<(String, String), ActionTransition>,
}

impl TransitionStore {
    pub fn new(transitions: Vec<ActionTransition>) -> Self {
        let mut store = Self::default();
        for tr in transitions {
            store.add(tr);
        }
        store
    }

    pub fn add(&mut self, tr: ActionTransition) {
        self.by_key
            .insert((format!("{}@{}", tr.app, tr.commit), tr.action.clone()), tr.clone());
        self.by_key.insert((tr.app.clone(), tr.action.clone()), tr);
    }

    pub fn before(
        &self,
        app: &str,
        action: &str,
        given: &BTreeMap<String, Value>,
    ) -> BeforeResult {
        let Some(tr) = self.by_key.get(&(app.to_string(), action.to_string())) else {
            let (app_name, commit) = match app.split_once('@') {
                Some((a, c)) => (a.to_string(), c.to_string()),
                None => (app.to_string(), "unknown".to_string()),
            };
            return BeforeResult {
                app: app_name,
                commit,
                action: action.to_string(),
                status: MappingStatus::NotMapped,
                given: given.clone(),
                matching_branches: vec![],
                missing_conditions: vec![],
                has_irreversible: false,
                has_unknown: true,
            };
        };

        let matched: Vec<Branch> = tr
            .branches
            .iter()
            .filter(|b| branch_matches(b, given))
            .cloned()
            .collect();

        let mut missing_map: BTreeMap<String, Vec<Value>> = BTreeMap::new();
        if matched.len() > 1 {
            for br in &matched {
                for g in &br.guards {
                    if given.contains_key(&g.predicate) {
                        continue;
                    }
                    let vals = missing_map.entry(g.predicate.clone()).or_default();
                    if !vals.contains(&g.value) {
                        vals.push(g.value.clone());
                    }
                }
            }
        }

        let missing_conditions = missing_map
            .into_iter()
            .filter(|(pred, vals)| vals.len() > 1 || pred == "UNKNOWN_CONDITION")
            .map(|(pred, vals)| MissingCondition {
                observe: observe_hint(&pred).to_string(),
                predicate: pred,
                possible_values: vals,
            })
            .collect();

        let has_irreversible = matched
            .iter()
            .flat_map(|b| &b.effects)
            .any(|e| e.reversible == Reversibility::No);

        let has_unknown = matched.iter().flat_map(|b| &b.effects).any(|e| {
            e.op == EffectOp::UnknownEffect || e.reversible == Reversibility::Unknown
        }) || matched
            .iter()
            .flat_map(|b| &b.guards)
            .any(|g| g.predicate == "UNKNOWN_CONDITION");

        BeforeResult {
            app: tr.app.clone(),
            commit: tr.commit.clone(),
            action: tr.action.clone(),
            status: tr.status,
            given: given.clone(),
            matching_branches: matched,
            missing_conditions,
            has_irreversible,
            has_unknown,
        }
    }
}

fn branch_matches(branch: &Branch, given: &BTreeMap<String, Value>) -> bool {
    for g in &branch.guards {
        if let Some(val) = given.get(&g.predicate)
            && val != &g.value
        {
            return false;
        }
    }
    true
}
