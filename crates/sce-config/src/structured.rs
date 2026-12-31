use crate::{ConfigError, Document, Format, Result};
use saphyr::{ScalarStyle, Yaml, YamlLoader};
use saphyr_parser::{ParseOptions, Parser};
use toml::{Table, Value};

const BAD_YAML: ConfigError = ConfigError::Invalid("YAML document");
const BAD_TYPE: ConfigError = ConfigError::Invalid("configuration field type");

pub(crate) fn toml(text: &str) -> Option<Table> {
    let root = toml::from_str::<Table>(text).ok()?;
    (root.get("version")?.as_integer()? != 0).then_some(root)
}

/// Turn off implicit scalar resolution. In particular, a short ID, a port in
/// template globals and a date-shaped regex must keep their original spelling.
pub(crate) fn yaml(text: &str) -> Result<Table> {
    let mut loader = YamlLoader::<Yaml<'_>>::default();
    loader.early_parse(false);
    loader.alias_depth_limit(64);
    let options = ParseOptions::default().max_block_depth(64);
    Parser::new_from_str_with_options(text, options)
        .load(&mut loader, false)
        .map_err(|_| BAD_YAML)?;
    if loader.error().is_some() {
        return Err(BAD_YAML);
    }
    let root = loader.into_documents().pop().ok_or(BAD_YAML)?;
    // Limit expansion of aliases of long scalars as well as the loader's node budget.
    let mut remaining = text.len().saturating_mul(8).max(1024 * 1024);
    match yaml_value(root, &mut remaining, 0)? {
        Some(Value::Table(table)) => Ok(table),
        _ => Err(BAD_YAML),
    }
}

fn yaml_value(node: Yaml<'_>, remaining: &mut usize, depth: usize) -> Result<Option<Value>> {
    if depth > 64 {
        return Err(ConfigError::LimitExceeded("YAML nesting depth"));
    }
    Ok(Some(match node {
        Yaml::Representation(text, style, tag) => {
            if style == ScalarStyle::Plain
                && tag.is_none()
                && matches!(text.as_ref(), "" | "~" | "null" | "Null" | "NULL")
            {
                return Ok(None);
            }
            *remaining = remaining
                .checked_sub(text.len())
                .ok_or(ConfigError::LimitExceeded("YAML expanded size"))?;
            Value::String(text.into_owned())
        }
        Yaml::Sequence(items) => {
            let mut values = Vec::with_capacity(items.len());
            for item in items {
                values.push(
                    yaml_value(item, remaining, depth + 1)?
                        .unwrap_or_else(|| Value::String(String::new())),
                );
            }
            Value::Array(values)
        }
        Yaml::Mapping(map) => {
            let mut table = Table::new();
            for (key, value) in map {
                let Some(Value::String(key)) = yaml_value(key, remaining, depth + 1)? else {
                    return Err(BAD_YAML);
                };
                if let Some(value) = yaml_value(value, remaining, depth + 1)? {
                    table.insert(key, value);
                } else if depth == 0 && matches!(key.as_str(), "common" | "custom") {
                    table.insert(key, Value::Table(Table::new()));
                } else if matches!(key.as_str(), "interval" | "proxy_direct") {
                    table.insert(key, Value::String(String::new()));
                }
            }
            Value::Table(table)
        }
        Yaml::Tagged(_, inner) => return yaml_value(*inner, remaining, depth + 1),
        _ => return Err(BAD_YAML),
    }))
}

pub(crate) fn normalize(root: Table, format: Format, external: bool) -> Result<Document> {
    let required = if external {
        &["custom"][..]
    } else if format == Format::Toml {
        &[
            "common",
            "advanced",
            "node_pref",
            "managed_config",
            "surge_external_proxy",
            "emojis",
            "ruleset",
            "template",
            "server",
        ][..]
    } else {
        &["common"][..]
    };
    for section in required {
        if !root.get(*section).is_some_and(Value::is_table) {
            return Err(ConfigError::Invalid("missing or invalid required section"));
        }
    }
    let mut doc = Document::new(format);
    // Shipped TOML examples use [[template_args]] at the document root,
    // whereas v1 read [[custom.template_args]]. Preserve the v1 precedence
    // when both spellings occur, regardless of table traversal order.
    if external {
        let custom = root["custom"].as_table().ok_or(BAD_TYPE)?;
        let (first, second) = if format == Format::Toml {
            (root.get("template_args"), custom.get("template_args"))
        } else {
            (custom.get("template_args"), root.get("template_args"))
        };
        for values in [first, second]
            .into_iter()
            .flatten()
            .filter_map(Value::as_array)
        {
            if format != Format::Toml || values.iter().all(Value::is_table) {
                pairs(&mut doc, values, "template", "key", "value")?;
            }
        }
    }
    for (name, value) in &root {
        if let Some(table) = value.as_table() {
            if external && name != "custom" {
                continue;
            }
            let section = match name.as_str() {
                "ruleset" if root.get("rulesets").is_some_and(Value::is_table) => continue,
                "ruleset" => "rulesets",
                "proxy_group" if root.contains_key("proxy_groups") => continue,
                "proxy_group" => "proxy_groups",
                _ => name,
            };
            doc.sections.push(section.to_owned());
            read_section(&mut doc, section, table, "")?;
        } else if !external
            && matches!(
                name.as_str(),
                "proxy_provider" | "security" | "advanced" | "server"
            )
        {
            return Err(BAD_TYPE);
        } else if let Some(items) = value.as_array() {
            match (format, external, name.as_str()) {
                (_, false, "aliases") => pairs(&mut doc, items, "aliases", "uri", "target")?,
                (_, false, "tasks") => records(&mut doc, items, "tasks", "task")?,
                (Format::Toml, _, "custom_groups" | "rulesets")
                | (Format::Toml, true, "emoji" | "rename_node") => {
                    let (section, key) = match name.as_str() {
                        "custom_groups" => ("proxy_groups", "custom_proxy_group"),
                        "rulesets" => ("rulesets", "ruleset"),
                        "rename_node" => ("node_pref", "rename"),
                        _ => ("emojis", "emoji"),
                    };
                    records(
                        &mut doc,
                        items,
                        if external { "custom" } else { section },
                        key,
                    )?;
                }
                _ => {}
            }
        }
    }
    Ok(doc)
}

fn read_section(doc: &mut Document, section: &str, table: &Table, prefix: &str) -> Result<()> {
    for (key, value) in table {
        let name = format!("{prefix}{key}");
        match (section, name.as_str(), value) {
            // Disabled cache settings are not bound in v1. This allows
            // deployments to keep dormant, even untyped, TTL overrides.
            (
                "advanced",
                "cache_subscription"
                | "cache_config"
                | "cache_ruleset"
                | "serve_cache_on_fetch_fail",
                _,
            ) if doc.format == Format::Toml
                && table.get("enable_cache").and_then(Value::as_bool) == Some(false) => {}
            ("common", "filter_script", _)
                if doc.format == Format::Toml
                    && table.get("enable_filter").and_then(Value::as_bool) != Some(true) => {}
            ("statistics", "geo", Value::Table(geo)) => {
                for (key, value) in geo {
                    let key = if key == "provider" {
                        "geo_provider"
                    } else {
                        key
                    };
                    field(doc, section, key, value)?;
                }
            }
            ("statistics", "dashboard_auth" | "dashboard_auth_client_ip", Value::Table(auth)) => {
                read_section(doc, section, auth, &format!("{name}_"))?;
            }
            ("template", "globals", Value::Array(items)) => {
                pairs(doc, items, "template.globals", "key", "value")?
            }
            ("custom", "template_args", _) => {}
            ("custom", "proxy_groups" | "custom_proxy_group", Value::Array(items))
            | ("proxy_groups", "custom_proxy_group", Value::Array(items)) => {
                if key != "custom_proxy_group" || !table.contains_key("proxy_groups") {
                    records(doc, items, section, "custom_proxy_group")?;
                }
            }
            ("custom" | "rulesets", "rulesets" | "surge_ruleset", Value::Array(items)) => {
                if key != "surge_ruleset" || !table.contains_key("rulesets") {
                    records(doc, items, section, "ruleset")?;
                }
            }
            ("emojis", "rules" | "emoji", Value::Array(items)) => {
                records(doc, items, section, "rule")?
            }
            ("custom", "emojis" | "emoji", Value::Array(items)) => {
                if key != "emoji" || !table.contains_key("emojis") {
                    records(doc, items, section, "emoji")?;
                }
            }
            ("custom", "rename_node", Value::Array(items)) => {
                records(doc, items, section, "rename")?
            }
            ("userinfo", "stream_rule" | "time_rule", Value::Array(items))
                if doc.format == Format::Toml =>
            {
                // The legacy TOML reader binds this array directly with an
                // empty-list fallback. It does not expand import directives.
                let rules = items
                    .iter()
                    .map(|item| record(item.as_table()?, key, Format::Toml).ok().flatten())
                    .collect::<Option<Vec<_>>>();
                for line in rules.unwrap_or_default() {
                    doc.push(section, key, line);
                }
            }
            ("node_pref", "rename_node", Value::Array(items))
            | ("userinfo", "stream_rule" | "time_rule", Value::Array(items)) => {
                records(doc, items, section, key)?
            }
            _ => field(doc, section, &name, value)?,
        }
    }
    Ok(())
}

fn field(doc: &mut Document, section: &str, key: &str, value: &Value) -> Result<()> {
    let list = matches!(
        (section, key),
        ("common", "default_url" | "insert_url")
            | ("common" | "custom", "include_remarks" | "exclude_remarks")
            | ("custom", "ruleappend" | "ruleprepend")
            | (
                "statistics",
                "country_headers"
                    | "china_region_headers"
                    | "dashboard_auth_client_ip_trusted_proxy_cidrs"
            )
    );
    if list {
        // The statistics reader used find_or<string_array>. A wrong type
        // resets the entire list, never partially trusting a proxy range.
        if section == "statistics"
            && doc.format == Format::Toml
            && !value
                .as_array()
                .is_some_and(|a| a.iter().all(Value::is_str))
        {
            return Ok(());
        }
        if let Some(items) = value.as_array() {
            for item in items {
                doc.push(section, key, item.as_str().ok_or(BAD_TYPE)?.to_owned());
            }
        } else if doc.format == Format::Toml || section == "custom" {
            return Err(BAD_TYPE);
        }
        return Ok(());
    }
    // Match by section as well as key. V1 permits deployment-specific
    // tables (including arrays) unrelated to SCE, e.g. [other].port.
    let kind = match (section, key) {
        ("server", "port")
        | ("proxy_provider", "interval")
        | ("managed_config", "config_update_interval")
        | (
            "advanced",
            "max_concurrent_threads"
            | "max_pending_connections"
            | "max_allowed_rules"
            | "max_allowed_rulesets"
            | "max_allowed_download_size"
            | "request_deadline_ms"
            | "response_cache_ttl"
            | "cache_config"
            | "cache_subscription"
            | "cache_ruleset",
        )
        | (
            "statistics",
            "flush_interval"
            | "dashboard_auth_window_seconds"
            | "dashboard_auth_lock_seconds"
            | "dashboard_auth_max_failures",
        ) => value.is_integer(),
        ("server", "listen" | "serve_file_root")
        | ("security", "profile")
        | (
            "common",
            "base_path"
            | "proxy_bypass"
            | "proxy_config"
            | "proxy_ruleset"
            | "proxy_subscription"
            | "default_external_config"
            | "filter_script",
        )
        | ("proxy_provider", "health_check_url")
        | ("advanced", "log_level" | "resource_control" | "force_max_curve_fingerprint")
        | ("managed_config", "managed_config_prefix" | "quanx_device_id")
        | ("node_pref", "sort_script" | "clash_proxies_style" | "clash_proxy_groups_style")
        | ("template", "template_path")
        | ("surge_external_proxy", "surge_ssr_path")
        | (
            "statistics",
            "data_dir"
            | "geo_provider"
            | "dashboard_auth_username"
            | "dashboard_auth_password"
            | "dashboard_auth_client_ip_header",
        ) => value.is_str(),
        (
            "common" | "custom",
            "clash_rule_base"
            | "surge_rule_base"
            | "surfboard_rule_base"
            | "mellow_rule_base"
            | "quan_rule_base"
            | "quanx_rule_base"
            | "loon_rule_base"
            | "sssub_rule_base"
            | "singbox_rule_base"
            | "stash_rule_base",
        ) => value.is_str(),
        ("proxy_provider", "proxy_direct")
        | ("security", "allow_public_upload")
        | (
            "advanced",
            "allow_insecure_tls"
            | "enable_cache"
            | "skip_failed_links"
            | "enable_request_coalescing"
            | "coalesce_retry_on_5xx"
            | "serve_cache_on_fetch_fail"
            | "print_debug_info"
            | "script_clean_context"
            | "async_fetch_ruleset",
        )
        | (
            "common",
            "enable_insert"
            | "prepend_insert_url"
            | "reload_conf_on_request"
            | "fallback_to_default_external_config",
        )
        | (
            "node_pref",
            "udp_flag" | "tcp_fast_open_flag" | "skip_cert_verify_flag" | "tls13_flag",
        )
        | ("custom_openclash_rules", "fallback_enabled")
        | ("rulesets", "enabled" | "overwrite_original_rules" | "update_ruleset_on_request")
        | (
            "custom",
            "add_emoji" | "remove_old_emoji" | "enable_rule_generator" | "overwrite_original_rules",
        )
        | ("statistics", "enabled" | "dashboard_auth_enabled")
        | ("managed_config", "write_managed_config" | "config_update_strict") => value.is_bool(),
        _ if crate::document::is_boolean_switch(section, key) => value.is_bool(),
        _ => {
            if !matches!(value, Value::Array(_) | Value::Table(_)) {
                doc.push(section, key, scalar(value)?);
            }
            return Ok(());
        }
    };
    if doc.format == Format::Toml && !kind {
        // These optional settings had a fallback (or were ignored) in v1.
        if matches!(
            (section, key),
            ("advanced", "log_level" | "print_debug_info")
                | ("template", "template_path")
                | ("node_pref", "clash_proxy_groups_style")
        ) {
            return Ok(());
        }
        return Err(BAD_TYPE);
    }
    doc.push(section, key, scalar(value)?);
    Ok(())
}

fn scalar(value: &Value) -> Result<String> {
    match value {
        Value::String(s) => Ok(s.clone()),
        Value::Table(_) | Value::Array(_) => Err(BAD_TYPE),
        _ => Ok(value.to_string()),
    }
}

/// Legacy strings split at their last delimiter. TOML supplies separate
/// fields, so use a length prefix when flattening would lose that boundary.
pub fn split_replacement(line: &str, delimiter: char) -> Option<(&str, &str)> {
    if let Some(encoded) = line.strip_prefix('\0') {
        let (len, pair) = encoded.split_once(':')?;
        return pair.split_at_checked(len.parse().ok()?);
    }
    line.rsplit_once(delimiter)
}

fn pairs(
    doc: &mut Document,
    entries: &[Value],
    section: &str,
    key: &str,
    value: &str,
) -> Result<()> {
    for entry in entries {
        let key = entry.get(key).and_then(Value::as_str).ok_or(BAD_TYPE)?;
        let value = entry.get(value).ok_or(BAD_TYPE)?;
        let text = if doc.format == Format::Toml && section == "template" {
            // The TOML writer may select literal or multiline quoting,
            // which is not interchangeable with JSON/YAML string syntax.
            match value.as_str() {
                Some(s) => serde_json::to_string(s).map_err(|_| BAD_TYPE)?,
                None => value.to_string(),
            }
        } else {
            scalar(value)?
        };
        doc.push(section, key, text);
    }
    Ok(())
}

fn records(doc: &mut Document, items: &[Value], section: &str, key: &str) -> Result<()> {
    for item in items {
        let table = item.as_table().ok_or(BAD_TYPE)?;
        if let Some(path) = table.get("import") {
            doc.push(
                section,
                key,
                format!("!!import:{}", path.as_str().ok_or(BAD_TYPE)?),
            );
        } else if let Some(line) = record(table, key, doc.format)? {
            if doc.format == Format::Toml && key == "custom_proxy_group" {
                group_options(table, &line, &mut doc.group_options)?;
            }
            doc.push(section, key, line);
        }
    }
    Ok(())
}

pub(crate) type GroupOptions =
    std::collections::BTreeMap<String, std::collections::BTreeMap<String, String>>;

fn health_url(value: &str) -> bool {
    value.split_once("://").is_some_and(|(scheme, _)| {
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
    })
}

fn group_options(table: &Table, line: &str, options: &mut GroupOptions) -> Result<()> {
    let kind = table.get("type").and_then(Value::as_str).ok_or(BAD_TYPE)?;
    let mut values = std::collections::BTreeMap::new();
    if kind == "relay" {
        // TOML relay groups have no trailing timing fields in the group
        // string. Stash still consumes the separately configured timeout.
        let timeout = table
            .get("timeout")
            .and_then(Value::as_integer)
            .unwrap_or(5);
        values.insert("timeout".into(), timeout.to_string());
    }
    if kind == "select"
        && let Some(url) = table.get("url").and_then(Value::as_str)
        && !url.is_empty()
        && !health_url(url)
    {
        values.insert("url".into(), url.to_owned());
    }
    if kind == "load-balance"
        && table.get("strategy").and_then(Value::as_str) == Some("round-robin")
    {
        values.insert("strategy".into(), "round-robin".into());
    }
    let keys: &[&str] = match kind {
        "url-test" | "smart" => &["lazy", "evaluate-before-use"],
        "fallback" => &["evaluate-before-use"],
        "load-balance" => &["persistent"],
        _ => &[],
    };
    for key in keys.iter().copied().chain(["disable-udp"]) {
        if let Some(value) = table.get(key) {
            values.insert(key.to_owned(), value.as_bool().unwrap_or(false).to_string());
        }
    }
    // Equal serialized groups are emitted once, using the first definition.
    options.entry(line.to_owned()).or_insert(values);
    Ok(())
}

pub(crate) fn toml_import(
    text: &str,
    key: &str,
    options: &mut GroupOptions,
) -> Result<Vec<String>> {
    let root = toml::from_str::<Table>(text).map_err(|_| ConfigError::ImportFailed)?;
    let name = match key {
        "custom_proxy_group" => "custom_groups",
        "ruleset" => "rulesets",
        "rule" => "emoji",
        "rename" => "rename_node",
        "task" => "tasks",
        _ => key,
    };
    let items = root
        .get(name)
        .and_then(Value::as_array)
        .ok_or(ConfigError::ImportFailed)?;
    let mut lines = Vec::new();
    for item in items {
        let table = item.as_table().ok_or(BAD_TYPE)?;
        if let Some(line) = record(table, key, Format::Toml)? {
            if key == "custom_proxy_group" {
                group_options(table, &line, options)?;
            }
            lines.push(line);
        }
    }
    Ok(lines)
}

fn record(table: &Table, key: &str, format: Format) -> Result<Option<String>> {
    let toml = format == Format::Toml;
    let string = |k: &str| table.get(k).and_then(Value::as_str).unwrap_or_default();
    let number = |k: &str, default: &str| -> Result<String> {
        match table.get(k) {
            Some(v) if toml && !v.is_integer() => Ok(default.to_owned()),
            Some(v) => scalar(v),
            None => Ok(default.to_owned()),
        }
    };
    let list = |k: &str| -> Result<Vec<String>> {
        let Some(values) = table.get(k) else {
            return Ok(Vec::new());
        };
        if toml {
            return Ok(values
                .as_array()
                .and_then(|items| {
                    items
                        .iter()
                        .map(|item| item.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default());
        }
        values
            .as_array()
            .ok_or(BAD_TYPE)?
            .iter()
            .map(scalar)
            .collect()
    };
    let line = match key {
        "custom_proxy_group" => {
            let name = string("name");
            let kind = string("type");
            if toml && !table.get("name").is_some_and(Value::is_str) {
                return Err(BAD_TYPE);
            }
            let mut group = vec![name.to_owned(), kind.to_owned()];
            group.extend(list("rule")?);
            if toml {
                let providers = list("use")?;
                if kind == "select"
                    && string("url").is_empty()
                    && group.len() == 3
                    && health_url(&group[2])
                    && providers.is_empty()
                {
                    return Err(BAD_TYPE);
                }
                if !providers.is_empty() {
                    group.push(format!("!!PROVIDER={}", providers.join(",")));
                }
            }
            if group.len() < 3 || (kind == "ssid" && group.len() < 4 && !toml) {
                if toml {
                    return Err(BAD_TYPE);
                }
                return Ok(None);
            }
            match kind {
                "select" if toml && health_url(string("url")) => {
                    group.push(string("url").to_owned())
                }
                "select" | "ssid" => {}
                "relay" if toml => {}
                "url-test" | "load-balance" | "fallback" | "smart" | "relay" => {
                    let url = string("url");
                    if toml
                        && (!table.get("url").is_some_and(Value::is_str)
                            || !table.get("interval").is_some_and(Value::is_integer))
                    {
                        return Err(BAD_TYPE);
                    }
                    group.push(
                        if !toml && url.is_empty() {
                            "https://www.gstatic.com/generate_204"
                        } else {
                            url
                        }
                        .to_owned(),
                    );
                    group.push(format!(
                        "{},{},{}",
                        number("interval", "300")?,
                        number("timeout", if toml { "5" } else { "" })?,
                        if !toml || matches!(kind, "url-test" | "smart") {
                            number("tolerance", "")?
                        } else {
                            String::new()
                        }
                    ));
                }
                _ if toml => return Err(BAD_TYPE),
                _ => return Ok(None),
            }
            group.join("\u{60}")
        }
        "ruleset" => {
            let group = string("group");
            let ruleset = string("ruleset");
            if toml
                && (!table.get("group").is_some_and(Value::is_str)
                    || !table.get("ruleset").is_some_and(Value::is_str))
            {
                return Err(BAD_TYPE);
            }
            if toml
                && !matches!(
                    string("type"),
                    "" | "surge-ruleset"
                        | "quantumultx"
                        | "clash-domain"
                        | "clash-ipcidr"
                        | "clash-classic"
                )
            {
                return Err(BAD_TYPE);
            }
            if ruleset.is_empty() {
                if string("rule").is_empty() {
                    return Ok(None);
                }
                return Ok(Some(format!("{group},[]{}", string("rule"))));
            }
            if ruleset.starts_with("[]") {
                return Ok(Some(format!("{group},{ruleset}")));
            }
            let prefix = match string("type") {
                _ if !toml => "",
                "" | "surge-ruleset" => "surge:",
                "quantumultx" => "quanx:",
                "clash-domain" => "clash-domain:",
                "clash-ipcidr" => "clash-ipcidr:",
                "clash-classic" => "clash-classic:",
                _ => return Err(BAD_TYPE),
            };
            let options = list("options")?;
            let interval = number(
                "interval",
                if toml || !options.is_empty() {
                    "86400"
                } else {
                    ""
                },
            )?;
            let mut line = format!("{group},{prefix}{ruleset}");
            if !interval.is_empty() {
                line.push(',');
                line.push_str(&interval);
            }
            for option in options {
                line.push('|');
                line.push_str(&option);
            }
            line
        }
        "task" => {
            if toml
                && ["name", "cronexp", "path"]
                    .iter()
                    .any(|key| !table.get(*key).is_some_and(Value::is_str))
            {
                return Err(BAD_TYPE);
            }
            [
                string("name"),
                string("cronexp"),
                string("path"),
                &number("timeout", "0")?,
            ]
            .join("\u{60}")
        }
        _ if table.contains_key("script") => {
            format!("script:{}", table["script"].as_str().ok_or(BAD_TYPE)?)
        }
        _ => {
            let delimiter = match key {
                "rule" | "emoji" => ',',
                "stream_rule" | "time_rule" => '|',
                _ => '@',
            };
            if toml {
                let expr = table.get("match").and_then(Value::as_str).ok_or(BAD_TYPE)?;
                let value = table
                    .get("emoji")
                    .or_else(|| table.get("replace"))
                    .and_then(Value::as_str)
                    .ok_or(BAD_TYPE)?;
                if value.contains(delimiter)
                    || expr.starts_with('\0')
                    || expr.starts_with("script:")
                    || expr.starts_with("!!import:")
                {
                    return Ok(Some(format!("\0{}:{expr}{value}", expr.len())));
                }
                return Ok(Some(format!("{expr}{delimiter}{value}")));
            }
            let replace = if delimiter == ',' { "emoji" } else { "replace" };
            if string("match").is_empty() || string(replace).is_empty() {
                return Ok(None);
            }
            format!("{}{}{}", string("match"), delimiter, string(replace))
        }
    };
    Ok(Some(line))
}
