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

pub(super) fn pointer(name: &str) -> Result<String, Error> {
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
    scopes: Vec<Vec<Undo>>,
    nodes: usize,
    bytes: usize,
}

enum Binding {
    Input,
    Append,
    Assignment,
}

// Only changed values need to survive until an include returns. An
// assignment saves the first container change or the old leaf, never
// a snapshot of the entire render context.
enum Undo {
    Replace(String, Json),
    Remove(String, String),
    Truncate(String, usize),
}

impl Tree {
    fn include(&mut self, enter: bool) -> Result<(), Error> {
        if enter {
            if self.scopes.len() >= 16 {
                return Err(invalid());
            }
            self.scopes.push(Vec::new());
        } else {
            for undo in self.scopes.pop().ok_or_else(invalid)?.into_iter().rev() {
                match undo {
                    Undo::Replace(path, old) => {
                        *self.data.pointer_mut(&path).ok_or_else(invalid)? = old
                    }
                    Undo::Remove(path, key) => {
                        self.data
                            .pointer_mut(&path)
                            .and_then(Json::as_object_mut)
                            .and_then(|map| map.remove(&key))
                            .ok_or_else(invalid)?;
                    }
                    Undo::Truncate(path, len) => {
                        self.data
                            .pointer_mut(&path)
                            .and_then(Json::as_array_mut)
                            .ok_or_else(invalid)?
                            .truncate(len);
                    }
                }
            }
        }
        Ok(())
    }

    fn put(&mut self, name: &str, value: &str, append: bool) -> Result<(), Error> {
        let binding = if append {
            Binding::Append
        } else {
            Binding::Input
        };
        self.put_value(name, Json::String(value.to_owned()), value.len(), binding)
    }

    fn put_value(
        &mut self,
        name: &str,
        value: Json,
        size: usize,
        binding: Binding,
    ) -> Result<(), Error> {
        self.bytes = self
            .bytes
            .checked_sub(name.len())
            .and_then(|n| n.checked_sub(size))
            .ok_or_else(invalid)?;
        let pointer = pointer(name)?;
        // v1 ignores broken input pointers (including set/split callbacks).
        // Statement assignments and append report the same conflicts as errors.
        let conflict = || match binding {
            Binding::Input => Ok(()),
            _ => Err(invalid()),
        };
        if pointer
            .split('~')
            .skip(1)
            .any(|s| !s.starts_with(['0', '1']))
        {
            return conflict();
        }
        let mut current = &mut self.data;
        let mut scope = self.scopes.last_mut();
        let mut offset = 0;
        for part in pointer[1..].split('/') {
            let key = part.replace("~1", "/").replace("~0", "~");
            if current.is_null() {
                if let Some(log) = scope.take() {
                    log.push(Undo::Replace(pointer[..offset].to_owned(), Json::Null));
                }
                // nlohmann::json creates an array even for an empty segment.
                *current = if key == "-" || key.bytes().all(|b| b.is_ascii_digit()) {
                    Json::Array(Vec::new())
                } else {
                    json!({})
                };
            }
            current = match current {
                Json::Object(map) => {
                    if !map.contains_key(&key) {
                        if let Some(log) = scope.take() {
                            log.push(Undo::Remove(pointer[..offset].to_owned(), key.clone()));
                        }
                        self.nodes = self.nodes.checked_sub(1).ok_or_else(invalid)?;
                    }
                    map.entry(key).or_insert(Json::Null)
                }
                Json::Array(items) => {
                    let index = if key == "-" {
                        items.len()
                    } else if key.is_empty()
                        || key.len() > 1 && key.starts_with('0')
                        || !key.bytes().all(|b| b.is_ascii_digit())
                    {
                        return conflict();
                    } else {
                        key.parse::<usize>().map_err(|_| invalid())?
                    };
                    if index >= items.len() {
                        if let Some(log) = scope.take() {
                            log.push(Undo::Truncate(pointer[..offset].to_owned(), items.len()));
                        }
                        let new_len = index.checked_add(1).ok_or_else(invalid)?;
                        self.nodes = self
                            .nodes
                            .checked_sub(new_len - items.len())
                            .ok_or_else(invalid)?;
                        items.resize(new_len, Json::Null);
                    }
                    &mut items[index]
                }
                _ => return conflict(),
            };
            offset += part.len() + 1;
        }
        if let Some(log) = scope {
            log.push(Undo::Replace(pointer, current.take()));
        }
        if matches!(binding, Binding::Append)
            && let Json::String(existing) = current
        {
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
    pub(super) fn static_clash_inputs(&self, paths: &[String]) -> bool {
        // The legacy JSON pointer grammar gives "target." the same path
        // as "target". Check the resulting tree, not just the parsed target.
        self.0.lock().is_ok_and(|tree| {
            tree.data.pointer("/request/target").and_then(Json::as_str) == Some("clash")
                && paths.iter().all(|p| tree.data.pointer(p).is_none())
        })
    }

    pub(super) fn new(
        s: &Settings,
        q: &Query,
        target: Target,
        ext: Option<&ExternalConfig>,
        base: bool,
    ) -> Result<Arc<Self>, Error> {
        let mut tree = Tree {
            data: json!({}),
            scopes: Vec::new(),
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
            scopes: Vec::new(),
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
        // Inja scopes statement assignments to the included template. Its
        // callback data (set, append, split) remains shared with the caller.
        let variables = self.clone();
        env.add_function("__include_scope", move |enter: bool| -> Result<(), Error> {
            variables.1.lock().map_err(|_| invalid())?.include(enter)
        });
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
                    Binding::Assignment,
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
