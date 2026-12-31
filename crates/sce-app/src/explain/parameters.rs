use super::{Config, Inputs, Plan, privacy::preview, rename_count};
use crate::transform::{Sort, sorting};
use sce_core::{Query, decode_base64, group::pattern};
use serde_json::{Value, json};

struct Parameter {
    effective: String,
    source: &'static str,
    status: &'static str,
    note: &'static str,
    sensitive: bool,
}

impl Parameter {
    fn new(value: impl ToString, status: &'static str, note: &'static str) -> Self {
        Self {
            effective: value.to_string(),
            source: "request",
            status,
            note,
            sensitive: false,
        }
    }
    fn sensitive(mut self) -> Self {
        self.sensitive = true;
        self
    }
    fn from(mut self, source: &'static str) -> Self {
        self.source = source;
        self
    }
    fn switch(value: bool, defined: bool) -> Self {
        Self::new(value, if defined { "applied" } else { "defaulted" }, "")
    }
    fn render(self, name: &str, raw: &str) -> Value {
        json!({
            "name":name, "present":true, "source":self.source, "status":self.status,
            "value_preview":preview(raw,self.sensitive), "value_hash":"",
            "raw_length":raw.len(), "value_length":raw.len(),
            "effective_value":preview(&self.effective,false), "note":self.note, "sensitive":self.sensitive
        })
    }
}

fn unrecognized(q: &Query, known: &[Value]) -> Vec<Value> {
    let mut items =
        q.0.iter()
            .filter(|(k, _)| !known.iter().any(|p| p["name"] == k.as_str()))
            .collect::<Vec<_>>();
    items.sort_by_key(|(name, _)| name);
    items
        .into_iter()
        .map(|(name, raw)| {
            let safe = !name.is_empty()
                && name.len() <= 64
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b));
            let (label, note) = if safe {
                (
                    name.as_str(),
                    "This parameter is not recognized by /sub; its value was redacted.",
                )
            } else {
                (
                    "[redacted-name]",
                    "The parameter name and value were redacted.",
                )
            };
            Parameter::new("", "ignored", note)
                .sensitive()
                .render(label, raw)
        })
        .collect()
}

fn config(p: &Plan, cfg: &Config) -> Parameter {
    let (value, status, source) = match cfg.source {
        "fallback" => ("fallback loaded", "overridden", "fallback"),
        "default" => ("loaded", "defaulted", "default"),
        "request" => ("loaded", "applied", "request"),
        _ => ("not loaded", "ignored", "request"),
    };
    let mut value = value.to_owned();
    let raw = p.q.get("config");
    if !raw.is_empty() {
        value.push_str("; requested source: ");
        value.push_str(&super::privacy::source(raw));
    }
    let note = if source == "fallback" {
        "User config failed and a fallback config was loaded."
    } else {
        "External config URL or data source."
    };
    Parameter::new(value, status, note).sensitive().from(source)
}

fn profile(p: &Plan) -> Parameter {
    let s = p.settings;
    if !matches!(p.target.name, "surge" | "surfboard")
        || p.q.yes("list")
        || !s.write_managed_config
        || s.managed_config_prefix.is_empty()
    {
        return Parameter::new(
            "not used",
            "ignored",
            "This target did not emit a managed configuration URL.",
        )
        .sensitive();
    }
    if let Some(url) = decode_base64(p.q.get("profile_data"))
        .and_then(|b| String::from_utf8(b).ok())
        .filter(|v| !v.is_empty() && !v.contains(char::is_control))
    {
        Parameter::new(
            format!("provided; source: {}", super::privacy::source(&url)),
            "applied",
            "Managed configuration URL override.",
        )
        .sensitive()
    } else {
        let url = format!("{}/sub?{}", s.managed_config_prefix, p.q.encoded());
        Parameter::new(
            format!("generated; source: {}", super::privacy::source(&url)),
            "defaulted",
            "A managed configuration URL was generated.",
        )
        .sensitive()
        .from("global")
    }
}

pub(super) fn add_emoji(p: &Plan) -> bool {
    p.q.flag("emoji")
        .or_else(|| p.q.flag("add_emoji"))
        .or_else(|| p.ext.as_ref()?.add_emoji)
        .or_else(|| p.settings.document.tribool("emojis", "add_emoji"))
        .unwrap_or(false)
}

pub(super) fn describe(p: &Plan, cfg: &Config, input: &Inputs, total: usize) -> Value {
    let s = p.settings;
    let q = p.q;
    let doc = &s.document;
    let mut known = Vec::new();
    let mut add = |name: &str, param: Parameter| {
        if let Some(raw) = q.find(name) {
            known.push(param.render(name, raw));
        }
    };
    let used = |applied| if applied { "applied" } else { "ignored" };
    let switch = |key: &str, default: bool| {
        let request = q.flag(key);
        Parameter::switch(request.unwrap_or(default), request.is_some())
    };
    let transport = |key: &str| {
        let value = p.flag(key);
        Parameter::switch(value.unwrap_or(false), value.is_some())
    };
    let target = p.target.name;
    add(
        "target",
        if q.get("target") == target {
            Parameter::new(target, "applied", "")
        } else {
            Parameter::new(
                target,
                "resolved",
                "target=auto was resolved from the User-Agent",
            )
        },
    );
    add("url",Parameter::new(&input.summary,"applied",
        "Sensitive values are redacted; use lengths and structural summaries to compare inputs.").sensitive());
    add(
        "explain",
        Parameter::new(
            true,
            "applied",
            "The request returned a JSON diagnostic report.",
        ),
    );
    add(
        "ver",
        Parameter::new(
            p.target.surge_version,
            "applied",
            "Surge-compatible target version.",
        ),
    );
    add(
        "new_name",
        Parameter::new(
            true,
            if p.target.new_fields == Some(false) {
                "overridden"
            } else {
                "applied"
            },
            "Mihomo-compatible field names are forced for Clash output.",
        ),
    );
    let group = q.get("group");
    add(
        "group",
        Parameter::new(
            group,
            used(!group.is_empty()),
            "Overrides the group name on direct nodes.",
        ),
    );
    add(
        "upload_path",
        Parameter::new(
            if q.get("upload_path").is_empty() {
                "not provided"
            } else {
                "provided"
            },
            "ignored",
            "Only used when upload is effective.",
        )
        .sensitive(),
    );
    for (key, note) in [
        (
            "include",
            "Used as node/provider include filter when valid.",
        ),
        (
            "exclude",
            "Used as node/provider exclude filter when valid.",
        ),
    ] {
        let raw = q.get(key);
        add(
            key,
            Parameter::new(raw, used(!raw.is_empty() && pattern(raw).is_some()), note),
        );
    }
    for key in ["groups", "ruleset"] {
        add(
            key,
            Parameter::new(
                "not consumed",
                "ignored",
                "This compatibility parameter is not consumed by /sub.",
            )
            .sensitive(),
        );
    }
    add("config", config(p, cfg));
    let device = if !q.get("dev_id").is_empty() {
        Parameter::new("configured", "applied", "Quantumult X device ID.")
    } else if doc
        .get("managed_config", "quanx_device_id")
        .is_some_and(|id| !id.is_empty())
    {
        Parameter::new(
            "configured",
            "defaulted",
            "Empty request value; the configured device ID remained effective.",
        )
        .from("default")
    } else {
        Parameter::new(
            "not configured",
            "ignored",
            "No effective Quantumult X device ID is configured.",
        )
    };
    add("dev_id", device.sensitive());
    add(
        "filename",
        Parameter::new(
            q.get("filename"),
            "ignored",
            "Content-Disposition is not emitted for explain JSON.",
        ),
    );
    let interval = q.integer("interval", s.config_update_interval);
    let strict = q
        .find("strict")
        .filter(|v| !v.is_empty())
        .map_or(s.config_update_strict, |v| v == "true");
    add(
        "interval",
        Parameter::new(interval, "applied", "Effective update interval in seconds."),
    );
    add(
        "strict",
        Parameter::new(strict, "applied", "Managed config strict flag."),
    );
    add(
        "rename",
        Parameter::new(
            format!("{} rename rule(s)", rename_count(p)),
            used(!q.get("rename").is_empty()),
            "Request rename rules override configured rename rules.",
        )
        .sensitive(),
    );
    add(
        "filter_script",
        Parameter::new(
            "not used",
            "ignored",
            "Public requests cannot provide executable filter scripts.",
        )
        .sensitive(),
    );
    add(
        "provider_headers",
        Parameter::new(
            format!("{} explicitly selected header(s)", p.headers.len()),
            used(!p.headers.is_empty()),
            "Only named, present, non-reserved request headers are copied into generated Clash or Stash proxy-providers.",
        ),
    );
    add(
        "upload",
        if q.yes("upload") {
            Parameter::new(false, "suppressed", "Uploads are disabled in explain mode.")
        } else {
            Parameter::new(false, "applied", "")
        },
    );

    if doc.tribool("emojis", "enabled") != Some(true) {
        for key in ["emoji", "add_emoji", "remove_emoji"] {
            add(
                key,
                Parameter::new(
                    false,
                    "ignored",
                    "Emoji addition and removal are disabled by emojis.enabled in the backend configuration.",
                ),
            );
        }
    } else {
        let providers = p.target.mihomo() && input.providers > 0;
        let only = providers && total == 0;
        let emoji = q.flag("emoji");
        let note = if providers {
            "Clash providers require explicit emoji=true; server-parsed nodes keep the original emoji behavior."
        } else {
            "Sets add_emoji and remove_emoji together."
        };
        add(
            "emoji",
            Parameter::new(
                if only { q.yes("emoji") } else { add_emoji(p) },
                "applied",
                note,
            ),
        );
        if only {
            for key in ["add_emoji", "remove_emoji"] {
                add(
                    key,
                    Parameter::new(
                        q.yes("emoji"),
                        "ignored",
                        "Clash provider emoji processing is controlled by emoji, not the independent switches.",
                    ),
                );
            }
        } else {
            let add_defined = emoji
                .or(q.flag("add_emoji"))
                .or_else(|| p.ext.as_ref()?.add_emoji);
            let remove = emoji
                .map(|_| true)
                .or(q.flag("remove_emoji"))
                .or_else(|| p.ext.as_ref()?.remove_old_emoji);
            add(
                "add_emoji",
                Parameter::switch(add_emoji(p), add_defined.is_some()),
            );
            add(
                "remove_emoji",
                Parameter::switch(
                    remove
                        .or_else(|| doc.tribool("emojis", "remove_old_emoji"))
                        .unwrap_or(false),
                    remove.is_some(),
                ),
            );
        }
    }
    add(
        "append_type",
        switch(
            "append_type",
            doc.tribool("common", "append_proxy_type").unwrap_or(false),
        ),
    );
    add("tfo", transport("tfo"));
    add("udp", transport("udp"));
    let list_note = match target {
        _ if q.yes("list") => "Explicit node-list mode expands subscription sources.",
        "quanx" => {
            "Quantumult X full-config output uses client-managed server_remote resources when the request can be represented without losing advanced semantics."
        }
        "stash" => {
            "Stash full-config output uses named client-managed proxy-providers when the request can be represented without losing advanced semantics."
        }
        _ => "Clash-compatible output defaults to provider mode.",
    };
    add("list", Parameter::new(q.yes("list"), "applied", list_note));
    let sort = sorting(p);
    add(
        "sort",
        Parameter::switch(sort != Sort::Disabled, q.flag("sort").is_some()),
    );
    let script = sort == Sort::Script;
    let requested = q.flag("sort_script");
    let comparator = Parameter::new(
        if script { "enabled" } else { "disabled" },
        used(sort != Sort::Disabled && requested == Some(script)),
        "Only preferences can supply a comparator. Sorting must be enabled.",
    );
    add(
        "sort_script",
        if requested.is_some() {
            comparator
        } else {
            comparator.sensitive()
        },
    );
    add(
        "script",
        Parameter::switch(
            q.yes("script") && !q.yes("expand"),
            q.flag("script").is_some(),
        ),
    );
    let insert = q.flag("insert").or(s.enable_insert);
    add(
        "insert",
        Parameter::switch(insert.unwrap_or(false), insert.is_some()),
    );
    add("scv", transport("scv"));
    add(
        "fdn",
        switch(
            "fdn",
            doc.tribool("node_pref", "filter_deprecated_nodes")
                .unwrap_or(true),
        ),
    );
    add("expand", Parameter::switch(q.yes("expand"), true));
    add(
        "append_info",
        switch(
            "append_info",
            doc.tribool("node_pref", "append_sub_userinfo")
                .unwrap_or(true),
        ),
    );
    add("prepend", switch("prepend", s.prepend_insert_url));
    add("classic", switch("classic", false));
    add("tls13", transport("tls13"));
    add(
        "provider_proxy_direct",
        switch("provider_proxy_direct", s.proxy_provider_direct),
    );
    if q.find("profile_data").is_some() {
        add("profile_data", profile(p));
    }
    add(
        "token",
        Parameter::new("not used", "ignored", "Token authentication is disabled.").sensitive(),
    );
    let unknown = unrecognized(q, &known);
    json!({"recognized":known,"unrecognized":unknown})
}
