use super::{MAX_BYTES, invalid};
use minijinja::{Environment, Error, Value, value::Object};
use sce_config::{ExternalConfig, Settings};
use sce_core::{Query, Target};
use serde_json::{Value as Json, json};
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

// Inja accepts dot-separated JSON pointers, including array indices. Bound
// both the depth and sparse array growth before constructing any JSON.
const MAX_DEPTH: usize = 32;
const MAX_NODES: usize = 131_072;

fn pointer(name: &str) -> Result<String, Error> {
    if name.len() > MAX_BYTES || name.matches(['.', '/']).take(MAX_DEPTH).count() >= MAX_DEPTH {
        return Err(invalid());
    }
    Ok(format!(
        "/{}",
        name.strip_suffix('.').unwrap_or(name).replace('.', "/")
    ))
}

struct Tree {
    data: Json,
    nodes: usize,
    bytes: usize,
}

impl Tree {
    fn put(&mut self, name: &str, value: &str, append: bool) -> Result<(), Error> {
        self.put_value(name, Json::String(value.to_owned()), value.len(), append)
    }

    fn put_value(
        &mut self,
        name: &str,
        value: Json,
        size: usize,
        append: bool,
    ) -> Result<(), Error> {
        self.bytes = self
            .bytes
            .checked_sub(name.len())
            .and_then(|n| n.checked_sub(size))
            .ok_or_else(invalid)?;
        let pointer = pointer(name)?;
        let mut current = &mut self.data;
        for part in pointer[1..].split('/') {
            let key = part.replace("~1", "/").replace("~0", "~");
            if current.is_null() {
                *current =
                    if key == "-" || (!key.is_empty() && key.bytes().all(|b| b.is_ascii_digit())) {
                        Json::Array(Vec::new())
                    } else {
                        json!({})
                    };
            }
            current = match current {
                Json::Object(map) => {
                    if !map.contains_key(&key) {
                        self.nodes = self.nodes.checked_sub(1).ok_or_else(invalid)?;
                    }
                    map.entry(key).or_insert(Json::Null)
                }
                Json::Array(items) => {
                    let index = if key == "-" {
                        items.len()
                    } else if key.len() > 1 && key.starts_with('0') {
                        return Ok(());
                    } else {
                        key.parse::<usize>().map_err(|_| invalid())?
                    };
                    if index >= items.len() {
                        let new_len = index.checked_add(1).ok_or_else(invalid)?;
                        self.nodes = self
                            .nodes
                            .checked_sub(new_len - items.len())
                            .ok_or_else(invalid)?;
                        items.resize(new_len, Json::Null);
                    }
                    &mut items[index]
                }
                // A scalar already present at an intermediate key wins.
                _ => return Ok(()),
            };
        }
        if append && let Json::String(existing) = current {
            existing.push_str(value.as_str().ok_or_else(invalid)?);
        } else {
            *current = value;
        }
        Ok(())
    }
}

// Resolve each root lookup against this render's data, so callback writes
// are visible to subsequent expressions and included templates.
pub(super) struct Variables(Mutex<Tree>, Mutex<Tree>);

impl std::fmt::Debug for Variables {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("template variables")
    }
}

impl Object for Variables {
    fn get_value(self: &Arc<Self>, key: &Value) -> Option<Value> {
        if let Some(value) = self.1.lock().ok()?.data.get(key.as_str()?) {
            return Some(Value::from_serialize(value));
        }
        self.0
            .lock()
            .ok()?
            .data
            .get(key.as_str()?)
            .map(Value::from_serialize)
    }
}

impl Variables {
    pub(super) fn new(
        s: &Settings,
        q: &Query,
        target: Target,
        ext: Option<&ExternalConfig>,
        base: bool,
    ) -> Result<Arc<Self>, Error> {
        let mut tree = Tree {
            data: json!({}),
            nodes: MAX_NODES,
            bytes: MAX_BYTES,
        };
        for (k, v) in &s.template_vars {
            tree.put(&format!("global.{k}"), v, false)?;
        }

        let mut params: BTreeMap<&str, &str> =
            q.0.iter()
                .filter(|(k, _)| k != "token")
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
        let version = target.surge_version.to_string();
        params.insert("target", target.name);
        params.insert("ver", &version);
        let mut args = String::new();
        for (key, value) in params {
            if !args.is_empty() {
                args.push('&');
            }
            args.push_str(key);
            if !value.is_empty() {
                tree.put(&format!("request.{key}"), value, false)?;
                args.push('=');
                args.push_str(value);
            }
        }
        tree.put("request._args", &args, false)?;
        if let Some(ext) = ext {
            for (k, v) in &ext.template_vars {
                tree.put(&format!("local.{k}"), v, false)?;
            }
        }
        if base && matches!(target.name, "clash" | "clashr") {
            tree.put("local.clash.new_field_name", "true", false)?;
        }
        // Inja's statement assignments shadow the original input. exists()
        // inspects the input, not the data introduced by a set statement.
        let assignments = Tree {
            data: json!({}),
            nodes: MAX_NODES,
            bytes: MAX_BYTES,
        };
        Ok(Arc::new(Self(Mutex::new(tree), Mutex::new(assignments))))
    }

    pub(super) fn register(
        self: &Arc<Self>,
        env: &mut Environment<'_>,
        deadline: std::time::Instant,
    ) {
        let variables = self.clone();
        env.add_function("__input", move |name: &str| -> Result<Value, Error> {
            let path = pointer(name)?;
            for tree in [&variables.1, &variables.0] {
                let tree = tree.lock().map_err(|_| invalid())?;
                if let Some(value) = tree.data.pointer(&path) {
                    return Ok(Value::from_serialize(value));
                }
            }
            Ok(Value::UNDEFINED)
        });
        let variables = self.clone();
        env.add_function(
            "__assign",
            move |name: &str, value: Value| -> Result<(), Error> {
                if value.is_undefined() {
                    return Err(invalid());
                }
                let mut json = super::Output {
                    bytes: Vec::new(),
                    charge: sce_runtime::working(0).map_err(|_| invalid())?,
                    deadline,
                };
                serde_json::to_writer(&mut json, &value).map_err(|_| invalid())?;
                let value = serde_json::from_slice(&json.bytes).map_err(|_| invalid())?;
                variables.1.lock().map_err(|_| invalid())?.put_value(
                    name,
                    value,
                    json.bytes.len(),
                    false,
                )?;
                sce_runtime::keep(json.charge);
                Ok(())
            },
        );
        for (function, append) in [("set", false), ("append", true)] {
            let variables = self.clone();
            env.add_function(
                function,
                move |key: &str, value: &str| -> Result<_, Error> {
                    variables
                        .0
                        .lock()
                        .map_err(|_| invalid())?
                        .put(key, value, append)?;
                    Ok("")
                },
            );
        }
        let variables = self.clone();
        env.add_function(
            "split",
            move |text: &str, delim: &str, dest: &str| -> Result<_, Error> {
                if delim.is_empty() {
                    return Err(invalid());
                }
                let mut tree = variables.0.lock().map_err(|_| invalid())?;
                for (index, value) in text.split_terminator(delim).enumerate() {
                    tree.put(&format!("{dest}.{index}"), value, false)?;
                }
                Ok("")
            },
        );
        let variables = self.clone();
        env.add_function("exists", move |key: &str| -> Result<_, Error> {
            Ok(variables
                .0
                .lock()
                .map_err(|_| invalid())?
                .data
                .pointer(&pointer(key)?)
                .is_some())
        });
    }
}
