//! One bounded snapshot of operator-defined sections. Only a base proven
//! independent of subscription data can enter the snapshot. A synthetic
//! provider lets the ordinary group selector decide where a name is needed.
use super::*;
use sce_config::{ExternalConfig, Settings};
use std::sync::{Arc, RwLock, Weak};

pub(crate) struct Sections {
    pub(crate) base: crate::template::BaseCache,
    settings: Weak<Settings>,
    external: Option<Weak<ExternalConfig>>,
    groups: String,
    names: Vec<usize>,
    rules: String,
    references: String,
    pub(crate) count: u64,
}

static LAST: RwLock<Option<Arc<Sections>>> = RwLock::new(None);

pub(crate) fn lookup(p: &Plan) -> Option<Arc<Sections>> {
    let current = LAST.read().unwrap_or_else(|e| e.into_inner());
    current
        .as_ref()
        .filter(|entry| {
            entry.settings.as_ptr() == Arc::as_ptr(p.settings)
                && entry.external.as_ref().map(Weak::as_ptr) == p.ext.as_ref().map(Arc::as_ptr)
        })
        .cloned()
}

pub(crate) fn store(p: &Plan, rules: &crate::rules::RulePlan) {
    // Compact groups use inline sequences. Explicit provider references
    // are literals and may differ from the subscription's provider.
    if p.settings
        .document
        .get("node_pref", "clash_proxy_groups_style")
        == Some("compact")
        || p.groups().iter().any(|line| line.contains("!!PROVIDER="))
    {
        return;
    }
    let anonymous = Provider {
        name: String::new(),
        group: 0,
        source: Default::default(),
        interval: 0,
        direct: false,
    };
    let Ok(groups) = groups::generate(p, &[], &[anonymous], Value::Null, false) else {
        return;
    };
    let mut root = Map::new();
    root.insert("proxy-groups".into(), groups);
    let mut names = Vec::new();
    let groups = emit(p, root, &[], |out, path, item| {
        if matches!(path, ["proxy-groups", "use"]) && item.is_string() {
            names.push(out.len());
            return true;
        }
        false
    });
    let mut root = Map::new();
    if crate::rule_provider::apply(&mut root, &rules.references, false).is_err() {
        return;
    }
    let references = if root.is_empty() {
        String::new()
    } else {
        emit(p, root, &[], |_, _, _| false)
    };
    let mut root = Map::new();
    root.insert("rules".into(), strings(rules.generated.clone()));
    let serialized = emit(p, root, &[], |_, _, _| false);
    if groups.len() + serialized.len() + references.len() + names.len() * size_of::<usize>()
        > 512 * 1024
    {
        return;
    }
    let entry = Sections {
        base: Default::default(),
        settings: Arc::downgrade(p.settings),
        external: p.ext.as_ref().map(Arc::downgrade),
        groups,
        names,
        rules: serialized,
        references,
        count: rules.len() as u64,
    };
    *LAST.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(entry));
}

impl Sections {
    pub(crate) fn render(&self, p: &Plan, base: &str, providers: &[Provider]) -> Option<String> {
        let mut root = if base.trim().is_empty() {
            Map::new()
        } else {
            let Value::Object(root) = base::parse(base, false).ok()? else {
                return None;
            };
            root
        };
        // Any inherited group attributes, rule tails or provider settings
        // need the full merge against the current request's template.
        if root.get("proxy-groups").is_some_and(|v| !v.is_null())
            || !p.overwrite && root.get("rules").is_some_and(|v| !v.is_null())
            || root.get("rule-providers").is_some_and(|v| !v.is_null())
        {
            return None;
        }
        let map = root.entry("proxy-providers").or_insert(Value::Null);
        merge_providers(p, map, providers, false).ok()?;
        root.entry("proxy-groups").or_insert(Value::Null);
        if let Some(mode) = root.get_mut("mode") {
            *mode = Value::from("rule");
        }
        root.insert("rules".into(), Value::Null);
        if !self.references.is_empty() {
            root.entry("rule-providers").or_insert(Value::Null);
        }
        let name = yaml::emit(&Value::String(providers[0].name.clone()), &[]);
        Some(emit(p, order_sources(root), providers, |out, path, _| {
            match path {
                ["proxy-groups"] => {
                    out.reserve(self.groups.len() + name.len() * self.names.len());
                    let mut start = 0;
                    for &offset in &self.names {
                        out.push_str(&self.groups[start..offset]);
                        out.push_str(&name);
                        start = offset;
                    }
                    out.push_str(&self.groups[start..]);
                }
                ["rules"] => out.push_str(&self.rules),
                ["rule-providers"] if !self.references.is_empty() => out.push_str(&self.references),
                _ => return false,
            }
            true
        }))
    }
}
