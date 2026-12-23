//! Multi-manifest transition index, trigger resolution, cross-action link composition,
//! and selective field projection.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::query::{MissingCondition, TransitionStore};
use crate::schema::{
    ActionTransition, Branch, EffectOp, MappingStatus, Surface, TransitionLibrary, Trigger,
};

pub const MAX_COMPOSE_DEPTH: usize = 4;

const EXEC_WRAPPER_BINS: &[&str] = &["sh", "bash", "env", "python", "python3", "node", "sudo"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppInfo {
    pub app: String,
    pub commit: String,
    pub frontends: Vec<String>,
    pub total_actions: usize,
    pub not_mapped_surfaces: usize,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedTrigger {
    pub app: String,
    pub commit: String,
    pub action: String,
    pub trigger: Trigger,
    pub status: MappingStatus,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct BeforeRequest {
    pub app: String,
    pub action: String,
    #[serde(default)]
    pub given: BTreeMap<String, Value>,
    #[serde(default)]
    pub depth: usize,
    #[serde(default)]
    pub fields: Option<Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkedEffect {
    pub via_target: String,
    pub app: String,
    pub commit: String,
    pub action: String,
    pub status: MappingStatus,
    pub has_irreversible: bool,
    pub has_unknown: bool,
    pub matching_branches: Vec<Branch>,
    pub missing_conditions: Vec<MissingCondition>,
    pub linked_effects: Vec<LinkedEffect>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ComposedBeforeResult {
    pub app: String,
    pub commit: String,
    pub action: String,
    pub status: MappingStatus,
    pub given: BTreeMap<String, Value>,
    pub matching_branches: Vec<Branch>,
    pub missing_conditions: Vec<MissingCondition>,
    pub has_irreversible: bool,
    pub has_unknown: bool,
    pub linked_effects: Vec<LinkedEffect>,
}

#[derive(Debug, Default)]
pub struct ServiceIndex {
    store: TransitionStore,
    apps: BTreeMap<String, AppInfo>,
    actions: BTreeMap<(String, String), ActionTransition>,
    /// Maps normalized resource keys (`systemd:<unit>`, `dbus:<name>`, `polkit:<id>`, `exec:<token>`)
    /// to `(app@commit, action)` pairs across all loaded manifests.
    resource_links: BTreeMap<String, BTreeSet<(String, String)>>,
}

impl ServiceIndex {
    pub fn new() -> Self {
        Self::default()
    }

    /// Indexes all actions in a `TransitionLibrary` under both `app@commit` and `app`,
    /// builds the trigger view, and registers cross-action resource links.
    pub fn add_library(&mut self, lib: TransitionLibrary) {
        let app_key = format!("{}@{}", lib.app, lib.commit);
        let replacing = self.apps.contains_key(&app_key);

        if replacing {
            self.actions.retain(|(k, _), _| k != &app_key);
        }

        self.apps.insert(
            app_key.clone(),
            AppInfo {
                app: lib.app,
                commit: lib.commit,
                frontends: lib.frontends,
                total_actions: lib.summary.total_actions,
                not_mapped_surfaces: lib.summary.not_mapped_surfaces,
            },
        );

        let mut inserted_keys = Vec::new();
        for tr in lib.actions {
            let key = (app_key.clone(), tr.action.clone());
            inserted_keys.push(key.clone());
            if !replacing {
                register_action_links(&mut self.resource_links, &app_key, &tr);
            }
            self.actions.insert(key, tr);
        }

        if replacing {
            self.rebuild_link_index();
        }

        self.populate_next_actions(&app_key, &inserted_keys);

        for key in inserted_keys {
            if let Some(tr) = self.actions.get(&key) {
                self.store.add(tr.clone());
            }
        }
    }

    /// Look up a single indexed `ActionTransition` by `app@commit` or bare `app` name.
    pub fn get_action(&self, app: &str, action: &str) -> Option<&ActionTransition> {
        if let Some(tr) = self.actions.get(&(app.to_string(), action.to_string())) {
            return Some(tr);
        }
        let prefix = format!("{app}@");
        self.actions
            .iter()
            .find(|((k, act), _)| k.starts_with(&prefix) && act == action)
            .map(|(_, tr)| tr)
    }

    /// Loads every `*.transitions.json` file in `dir` in sorted filename order.
    pub fn load_json_dir(&mut self, dir: &Path) -> Result<usize, String> {
        let rd = fs::read_dir(dir)
            .map_err(|e| format!("failed to read directory {}: {e}", dir.display()))?;
        let mut paths = Vec::new();
        for entry in rd {
            let entry =
                entry.map_err(|e| format!("failed to read entry in {}: {e}", dir.display()))?;
            let path = entry.path();
            if path.is_file()
                && path
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".transitions.json"))
            {
                paths.push(path);
            }
        }
        paths.sort();

        let mut loaded = 0;
        for path in paths {
            let raw = fs::read_to_string(&path)
                .map_err(|e| format!("failed to read {}: {e}", path.display()))?;
            let lib: TransitionLibrary = serde_json::from_str(&raw)
                .map_err(|e| format!("failed to parse {}: {e}", path.display()))?;
            self.add_library(lib);
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Lists all loaded manifests in deterministic order.
    pub fn list_apps(&self) -> Vec<AppInfo> {
        self.apps.values().cloned().collect()
    }

    /// Resolves a live UI selector/label, CLI command, MCP tool, D-Bus name, or desktop
    /// launcher against all indexed triggers.
    pub fn resolve(
        &self,
        surface: Option<Surface>,
        query: &str,
        app: Option<&str>,
    ) -> Vec<ResolvedTrigger> {
        let needle = query.trim().to_lowercase();
        if needle.is_empty() {
            return Vec::new();
        }

        let mut ranked: Vec<(u8, ResolvedTrigger)> = Vec::new();

        for tr in self.actions.values() {
            if let Some(app_filter) = app {
                let qualified = format!("{}@{}", tr.app, tr.commit);
                if tr.app != app_filter && qualified != app_filter {
                    continue;
                }
            }

            let action_lower = tr.action.to_lowercase();
            let action_exact = action_lower == needle;
            let action_sub = action_lower.contains(&needle);

            for trigger in &tr.triggers {
                if surface.is_some_and(|s| trigger.surface != s) {
                    continue;
                }

                let sel_lower = trigger.selector.to_lowercase();
                let label_lower = trigger.label.as_deref().map(str::to_lowercase);
                let ctx_lower = trigger.context.as_deref().map(str::to_lowercase);

                let is_exact = action_exact
                    || sel_lower == needle
                    || label_lower.as_deref() == Some(needle.as_str())
                    || ctx_lower.as_deref() == Some(needle.as_str());

                let is_match = is_exact
                    || action_sub
                    || sel_lower.contains(&needle)
                    || label_lower.as_deref().is_some_and(|l| l.contains(&needle))
                    || ctx_lower.as_deref().is_some_and(|c| c.contains(&needle));

                if is_match {
                    let rank = if is_exact { 0 } else { 1 };
                    ranked.push((
                        rank,
                        ResolvedTrigger {
                            app: tr.app.clone(),
                            commit: tr.commit.clone(),
                            action: tr.action.clone(),
                            trigger: trigger.clone(),
                            status: tr.status,
                        },
                    ));
                }
            }
        }

        ranked.sort_by(|(ra, a), (rb, b)| {
            ra.cmp(rb)
                .then_with(|| a.app.cmp(&b.app))
                .then_with(|| a.commit.cmp(&b.commit))
                .then_with(|| a.action.cmp(&b.action))
                .then_with(|| a.trigger.selector.cmp(&b.trigger.selector))
        });

        ranked.into_iter().map(|(_, r)| r).collect()
    }

    /// Evaluates `before(app, action, given)` and optionally follows cross-action
    /// resource links up to `req.depth` (clamped to `MAX_COMPOSE_DEPTH = 4`).
    pub fn before_composed(&self, req: &BeforeRequest) -> ComposedBeforeResult {
        let base = self.store.before(&req.app, &req.action, &req.given);
        let depth = req.depth.min(MAX_COMPOSE_DEPTH);

        let mut has_irreversible = base.has_irreversible;
        let mut has_unknown = base.has_unknown;
        let mut linked_effects = Vec::new();

        if depth > 0 {
            let mut visited = BTreeSet::new();
            visited.insert((format!("{}@{}", base.app, base.commit), base.action.clone()));
            self.expand_links(
                &base.matching_branches,
                &req.given,
                depth,
                &mut visited,
                &mut linked_effects,
                &mut has_irreversible,
                &mut has_unknown,
            );
        }

        ComposedBeforeResult {
            app: base.app,
            commit: base.commit,
            action: base.action,
            status: base.status,
            given: base.given,
            matching_branches: base.matching_branches,
            missing_conditions: base.missing_conditions,
            has_irreversible,
            has_unknown,
            linked_effects,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn expand_links(
        &self,
        branches: &[Branch],
        given: &BTreeMap<String, Value>,
        remaining_depth: usize,
        visited: &mut BTreeSet<(String, String)>,
        out: &mut Vec<LinkedEffect>,
        parent_irreversible: &mut bool,
        parent_unknown: &mut bool,
    ) {
        if remaining_depth == 0 {
            return;
        }

        for branch in branches {
            for eff in &branch.effects {
                for (linked_app_key, linked_action) in self.resolve_effect_targets(&eff.target) {
                    let node_key = (linked_app_key.clone(), linked_action.clone());
                    if !visited.insert(node_key) {
                        continue;
                    }

                    let child = self.store.before(&linked_app_key, &linked_action, given);
                    let mut child_irreversible = child.has_irreversible;
                    let mut child_unknown = child.has_unknown;
                    let mut nested = Vec::new();

                    if remaining_depth > 1 {
                        self.expand_links(
                            &child.matching_branches,
                            given,
                            remaining_depth - 1,
                            visited,
                            &mut nested,
                            &mut child_irreversible,
                            &mut child_unknown,
                        );
                    }

                    *parent_irreversible |= child_irreversible;
                    *parent_unknown |= child_unknown;

                    out.push(LinkedEffect {
                        via_target: eff.target.clone(),
                        app: child.app,
                        commit: child.commit,
                        action: child.action,
                        status: child.status,
                        has_irreversible: child_irreversible,
                        has_unknown: child_unknown,
                        matching_branches: child.matching_branches,
                        missing_conditions: child.missing_conditions,
                        linked_effects: nested,
                    });
                }
            }
        }
    }

    fn resolve_effect_targets(&self, target: &str) -> Vec<(String, String)> {
        let mut keys = Vec::new();
        if let Some(unit) = target.strip_prefix("proc:systemd/") {
            let unit = unit.trim();
            if !unit.is_empty() {
                keys.push(format!("systemd:{unit}"));
            }
        } else if let Some(name) = target.strip_prefix("dbus:") {
            let name = name.trim();
            if !name.is_empty() {
                keys.push(format!("dbus:{name}"));
                if let Some((bus, _)) = name.split_once('/') {
                    keys.push(format!("dbus:{bus}"));
                }
            }
        } else if let Some(id) = target.strip_prefix("polkit:") {
            let id = id.trim();
            if !id.is_empty() {
                keys.push(format!("polkit:{id}"));
            }
        } else if let Some(spec) = target.strip_prefix("proc:exec/") {
            let spec = spec.trim();
            if !spec.is_empty() {
                keys.push(format!("exec:{spec}"));
                let norm = strip_dot_slash(spec);
                if norm != spec {
                    keys.push(format!("exec:{norm}"));
                }
                if let Some(base) = Path::new(norm).file_name().and_then(|n| n.to_str())
                    && !base.is_empty()
                    && !EXEC_WRAPPER_BINS.contains(&base)
                {
                    keys.push(format!("exec:{base}"));
                }
            }
        }

        let mut out = BTreeSet::new();
        for key in keys {
            if let Some(targets) = self.resource_links.get(&key) {
                for t in targets {
                    out.insert(t.clone());
                }
            }
        }
        out.into_iter().collect()
    }

    fn rebuild_link_index(&mut self) {
        self.resource_links.clear();
        for ((app_key, _), tr) in &self.actions {
            register_action_links(&mut self.resource_links, app_key, tr);
        }
    }

    fn populate_next_actions(&mut self, app_key: &str, inserted_keys: &[(String, String)]) {
        // 1. Index same-app `dialog#<id>` and `form#<id>` contexts -> action IDs.
        let mut context_actions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for ((k, _), tr) in &self.actions {
            if k != app_key {
                continue;
            }
            for trigger in &tr.triggers {
                if let Some(ctx) = trigger.context.as_deref()
                    && (ctx.starts_with("dialog#") || ctx.starts_with("form#"))
                {
                    context_actions
                        .entry(ctx.to_string())
                        .or_default()
                        .insert(tr.action.clone());
                }
            }
        }

        // 2. Index exact trigger selectors and action IDs across the whole index for `cancellable_by`.
        let mut selector_to_actions: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut action_names: BTreeSet<String> = BTreeSet::new();
        for tr in self.actions.values() {
            action_names.insert(tr.action.clone());
            for trigger in &tr.triggers {
                let sel = trigger.selector.trim().to_ascii_lowercase();
                if !sel.is_empty() {
                    selector_to_actions
                        .entry(sel)
                        .or_default()
                        .insert(tr.action.clone());
                }
            }
        }

        // 3. Populate `branch.next_actions` deterministically without dropping existing entries.
        for key in inserted_keys {
            let Some(tr) = self.actions.get_mut(key) else {
                continue;
            };
            let current_action = tr.action.clone();
            for branch in &mut tr.branches {
                let mut additions = BTreeSet::new();
                for eff in &branch.effects {
                    // Rule 1: UI modal/dialog open unlocks actions scoped to `dialog#<id>` or `form#<id>`.
                    if eff.op == EffectOp::StateChange
                        && let Some(id) = eff.target.strip_prefix("ui:dom/#")
                        && !id.is_empty()
                        && eff
                            .detail
                            .as_deref()
                            .is_some_and(|d| d.to_ascii_lowercase().contains("open"))
                    {
                        for ctx_key in [format!("dialog#{id}"), format!("form#{id}")] {
                            if let Some(targets) = context_actions.get(&ctx_key) {
                                for target_action in targets {
                                    if target_action != &current_action {
                                        additions.insert(target_action.clone());
                                    }
                                }
                            }
                        }
                    }

                    // Rule 2: `timing.cancellable_by` resolves to indexed action(s) or preserves the command.
                    if let Some(cancel_cmd) = eff.timing.cancellable_by.as_deref() {
                        let trimmed = cancel_cmd.trim();
                        if !trimmed.is_empty() {
                            let lower = trimmed.to_ascii_lowercase();
                            let mut resolved_any = false;
                            if let Some(actions) = selector_to_actions.get(&lower) {
                                for target_action in actions {
                                    if target_action != &current_action {
                                        additions.insert(target_action.clone());
                                        resolved_any = true;
                                    }
                                }
                            }
                            if !resolved_any && action_names.contains(trimmed) && trimmed != current_action {
                                additions.insert(trimmed.to_string());
                                resolved_any = true;
                            }
                            if !resolved_any {
                                additions.insert(trimmed.to_string());
                            }
                        }
                    }
                }

                if !additions.is_empty() {
                    let mut merged: BTreeSet<String> =
                        branch.next_actions.iter().cloned().collect();
                    let before_len = merged.len();
                    merged.extend(additions);
                    if merged.len() != before_len {
                        branch.next_actions = merged.into_iter().collect();
                    }
                }
            }
        }
    }
}

/// Projects `result` to ONLY the requested top-level JSON fields when `fields` is `Some`.
pub fn project_fields(result: &ComposedBeforeResult, fields: Option<&[String]>) -> Value {
    let full = serde_json::to_value(result).unwrap_or(Value::Null);
    let Some(requested) = fields else {
        return full;
    };
    let Value::Object(mut map) = full else {
        return full;
    };
    let mut projected = serde_json::Map::new();
    for key in requested {
        if let Some(val) = map.remove(key) {
            projected.insert(key.clone(), val);
        }
    }
    Value::Object(projected)
}

fn strip_dot_slash(s: &str) -> &str {
    s.strip_prefix("./").unwrap_or(s)
}

fn insert_link(
    index: &mut BTreeMap<String, BTreeSet<(String, String)>>,
    key: String,
    app_key: &str,
    action: &str,
) {
    index
        .entry(key)
        .or_default()
        .insert((app_key.to_string(), action.to_string()));
}

fn register_exec_token(
    index: &mut BTreeMap<String, BTreeSet<(String, String)>>,
    token: &str,
    app_key: &str,
    action: &str,
) {
    let t = token.trim();
    if t.is_empty() {
        return;
    }
    insert_link(index, format!("exec:{t}"), app_key, action);
    let norm = strip_dot_slash(t);
    if norm != t && !norm.is_empty() {
        insert_link(index, format!("exec:{norm}"), app_key, action);
    }
    if let Some(base) = Path::new(norm).file_name().and_then(|n| n.to_str())
        && !base.is_empty()
        && !EXEC_WRAPPER_BINS.contains(&base)
    {
        insert_link(index, format!("exec:{base}"), app_key, action);
    }
}

fn register_action_links(
    index: &mut BTreeMap<String, BTreeSet<(String, String)>>,
    app_key: &str,
    tr: &ActionTransition,
) {
    // Allow `proc:exec/<action>` to resolve directly to matching actions.
    insert_link(index, format!("exec:{}", tr.action), app_key, &tr.action);

    for trigger in &tr.triggers {
        let sel = trigger.selector.trim();

        // Systemd unit links: trigger selector contains `systemctl start <unit>`.
        if let Some(pos) = sel.find("systemctl start ") {
            let rest = &sel[pos + "systemctl start ".len()..];
            if let Some(unit) = rest.split_whitespace().next()
                && !unit.is_empty()
            {
                insert_link(index, format!("systemd:{unit}"), app_key, &tr.action);
            }
        }

        // D-Bus name links: `os.dbus.*` or `dbus:<name>`.
        if let Some(name) = sel.strip_prefix("dbus:") {
            let name = name.trim();
            if !name.is_empty() {
                insert_link(index, format!("dbus:{name}"), app_key, &tr.action);
            }
        }

        // Polkit action links: `os.polkit.*` or `polkit:<id>`.
        if let Some(id) = sel.strip_prefix("polkit:") {
            let id = id.trim();
            if !id.is_empty() {
                insert_link(index, format!("polkit:{id}"), app_key, &tr.action);
            }
        }

        // Exec links: full selector + binary/script path tokens.
        if !sel.is_empty() {
            register_exec_token(index, sel, app_key, &tr.action);
            if !sel.starts_with("dbus:")
                && !sel.starts_with("polkit:")
                && !sel.starts_with("desktop:")
                && !sel.starts_with("systemd.timer:")
            {
                let mut parts = sel.split_whitespace();
                if let Some(first) = parts.next()
                    && first != "systemctl"
                {
                    register_exec_token(index, first, app_key, &tr.action);
                    if EXEC_WRAPPER_BINS.contains(&Path::new(first).file_name().and_then(|n| n.to_str()).unwrap_or(""))
                        && let Some(script) = parts.next()
                        && !script.starts_with('-')
                    {
                        register_exec_token(index, script, app_key, &tr.action);
                    }
                }
            }
        }
    }
}
