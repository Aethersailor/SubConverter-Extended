mod assembly;
mod sources;

use crate::{
    clash,
    fetch::{self, Kind},
    rules,
    server::{Reply, header},
    template,
};
use hyper::HeaderMap;
use sce_config::{ConfigError, ExternalConfig, FetchContext, Settings};
use sce_core::{Node, Provider, Query, Source, Target, encode, group::pattern, unsupported_target};
use std::{
    collections::{BTreeMap, HashSet},
    sync::{Arc, Mutex, RwLock},
    time::Instant,
};

const FAILED: &str = "Invalid request: a source does not contain supported proxy nodes.\n无效请求：某个来源未能提供受支持的节点。请检查订阅链接、节点格式和过滤条件。";
const EMPTY: &str = "Invalid request: no valid proxy nodes or remote resources were found.\n无效请求：未找到有效的代理节点或远程资源。\nPlease check whether the subscription URL or node URI format is supported, and whether filters excluded all nodes.\n请检查订阅链接或节点 URI 格式是否受支持，以及过滤规则是否排除了所有节点。";
const MISSING: &str = "Invalid request: missing required target or url parameter.\n无效请求：缺少必需的 target 或 url 参数。\nPlease provide target and url; url may be omitted only when configured insert nodes are enabled.\n请提供 target 和 url；只有启用已配置的插入节点时才能省略 url。";
const VARY: &str = "User-Agent, X-Age-Public-Key";

pub struct Plan<'a> {
    pub settings: &'a Arc<Settings>,
    pub q: &'a Query,
    parts: PlanParts,
}

impl std::ops::Deref for Plan<'_> {
    type Target = PlanParts;
    fn deref(&self) -> &Self::Target {
        &self.parts
    }
}

pub struct PlanParts {
    pub target: Target,
    pub links: Vec<Source>,
    pub ext: Option<Arc<ExternalConfig>>,
    pub include: Vec<String>,
    pub exclude: Vec<String>,
    pub provider_ua: Option<String>,
    pub headers: BTreeMap<String, String>,
    pub overwrite: bool,
    pub rule_gen: bool,
    pub deadline: Instant,
}
type Result<T> = std::result::Result<T, Reply>;

fn selected_headers(q: &Query, h: &HeaderMap) -> Result<BTreeMap<String, String>> {
    let mut map = BTreeMap::new();
    let arg = q.get("provider_headers");
    if arg.is_empty() {
        return Ok(map);
    }
    let invalid = |reason: &str| {
        Reply::text(
            400,
            format!("Invalid request: {reason}.\n无效请求：proxy-provider 请求头选择失败。"),
        )
    };
    if arg.len() > 1024 {
        return Err(invalid("provider_headers is too long"));
    }
    let names = arg.split_terminator(',');
    if names.clone().count() > 16 {
        return Err(invalid(
            "provider_headers must select between 1 and 16 headers",
        ));
    }
    let mut seen = HashSet::new();
    for name in names.map(str::trim) {
        let k = name.to_ascii_lowercase();
        if k.len() > 128 || hyper::header::HeaderName::from_bytes(k.as_bytes()).is_err() {
            return Err(invalid("provider_headers contains an invalid header name"));
        }
        if matches!(
            k.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailer"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "cookie"
                | "forwarded"
                | "origin"
                | "referer"
                | "user-agent"
                | "x-age-public-key"
                | "if-match"
                | "if-none-match"
                | "if-modified-since"
                | "if-unmodified-since"
                | "if-range"
                | "range"
        ) || [
            "cf-",
            "sec-",
            "x-forwarded-",
            "x-real-ip",
            "x-client-ip",
            "x-original-",
            "x-envoy-",
            "true-client-ip",
            "fastly-",
            "fly-",
        ]
        .iter()
        .any(|p| k.starts_with(p))
        {
            return Err(invalid(&format!(
                "provider_headers contains a reserved header name: {name}"
            )));
        }
        if !seen.insert(k.clone()) {
            return Err(invalid(&format!(
                "provider_headers contains a duplicate header name: {name}"
            )));
        }
        let Some(raw) = h.get(name).filter(|_| {
            !matches!(k.as_str(), "accept" | "accept-encoding")
                && !k.starts_with("local_")
                && !k.starts_with("remote_")
        }) else {
            return Err(invalid(&format!(
                "provider_headers selected a header that is missing: {name}"
            )));
        };
        // Device names in explicitly selected provider headers can be UTF-8.
        let value = std::str::from_utf8(raw.as_bytes()).unwrap_or_default();
        if value.is_empty() || value.len() > 8192 {
            return Err(invalid(&format!(
                "provider_headers selected an invalid header value: {name}"
            )));
        }
        // Hyper normalizes names. Use conventional HTTP field case for a
        // lowercase selector while retaining explicitly provided acronyms.
        let label = if name == k {
            let mut first = true;
            name.chars()
                .map(|ch| {
                    let c = if first { ch.to_ascii_uppercase() } else { ch };
                    first = ch == '-';
                    c
                })
                .collect()
        } else {
            name.to_owned()
        };
        map.insert(label, value.to_owned());
    }
    Ok(map)
}

fn provider_ua(ua: &str) -> Option<String> {
    let value = ua.trim();
    let lower = value.to_ascii_lowercase();
    if value.is_empty()
        || value.len() > 512
        || value.chars().any(char::is_control)
        || [
            "mozilla/",
            "applewebkit/",
            "chrome/",
            "chromium/",
            "crios/",
            "safari/",
            "firefox/",
            "fxios/",
            "edg/",
            "edga/",
            "edgios/",
            "edge/",
            "opr/",
            "opera/",
            "brave/",
            "vivaldi/",
            "yabrowser/",
            "samsungbrowser/",
            "ucbrowser/",
            "maxthon/",
            "qqbrowser/",
            "mqqbrowser/",
            "sogou/",
            "360se",
            "360ee",
            "whale/",
            "micromessenger/",
            "msie ",
            "trident/",
            "curl/",
            "wget/",
            "python-requests/",
            "python-urllib/",
            "postmanruntime/",
            "insomnia/",
            "go-http-client/",
            "java/",
            "apache-httpclient/",
            "httpie/",
            "powershell/",
            "libwww-perl/",
            "axios/",
            "node-fetch/",
            "undici",
        ]
        .iter()
        .any(|x| lower.contains(x))
    {
        None
    } else {
        Some(value.to_owned())
    }
}

impl<'a> Plan<'a> {
    pub fn groups(&self) -> &[String] {
        self.ext
            .as_ref()
            .filter(|e| {
                !e.custom_proxy_groups.is_empty() && !self.q.yes("list") && !self.target.simple()
            })
            .map_or(&self.settings.custom_proxy_groups, |e| {
                &e.custom_proxy_groups
            })
    }

    pub fn flag(&self, name: &str) -> Option<bool> {
        self.q.flag(name).or_else(|| {
            self.settings.document.tribool(
                "node_pref",
                match name {
                    "scv" => "skip_cert_verify_flag",
                    "tfo" => "tcp_fast_open_flag",
                    "udp" => "udp_flag",
                    "tls13" => "tls13_flag",
                    _ => name,
                },
            )
        })
    }
    fn new(
        s: &'a Arc<Settings>,
        q: &'a Query,
        target: Target,
        h: &HeaderMap,
        deadline: Instant,
        validated: Option<Arc<ExternalConfig>>,
    ) -> Result<Self> {
        let links = sources::parse_request(q, target)?;
        if !q.get("provider_headers").is_empty() && !matches!(target.name, "clash" | "stash") {
            return Err(Reply::text(
                400,
                "Invalid request: provider_headers is supported only for target=clash or target=stash.\n无效请求：provider_headers 仅支持 target=clash 或 target=stash。",
            ));
        }
        if target.name == "stash" && q.flag("provider_proxy_direct").is_some() {
            return Err(Reply::text(
                400,
                "Invalid request: provider_proxy_direct is a Mihomo-only option and cannot be applied to Stash proxy-providers.\n无效请求：provider_proxy_direct 是 Mihomo 专用选项，不能应用于 Stash proxy-provider。",
            ));
        }
        let headers = selected_headers(q, h)?;
        let ext = if validated.is_some() {
            validated
        } else {
            external(s, q, target, deadline)?
        };
        let select = |base: &Vec<String>, get: fn(&ExternalConfig) -> &Vec<String>| {
            ext.as_deref()
                .map(get)
                .filter(|xs| !xs.is_empty())
                .unwrap_or(base)
                .clone()
        };
        let full = !q.yes("list") && !target.simple();
        let mut include = select(&s.include_remarks, |e| &e.include_remarks);
        let mut exclude = select(&s.exclude_remarks, |e| &e.exclude_remarks);
        for (key, dest) in [("include", &mut include), ("exclude", &mut exclude)] {
            let filter = q.get(key);
            if filter == "(.*)*" {
                return Err(Reply::text(
                    400,
                    "Invalid request: include or exclude filter is not allowed.\n无效请求：include 或 exclude 过滤条件不被允许。\nPlease remove blocked filter patterns and try again.\n请移除被拦截的过滤表达式后重试。",
                ));
            }
            if !filter.is_empty() && pattern(filter).is_some() {
                *dest = vec![filter.to_owned()]
            }
        }
        let rule_gen = ext
            .as_ref()
            .filter(|_| full)
            .map_or(s.enable_rule_generator, |e| e.enable_rule_generator);
        let overwrite = ext
            .as_ref()
            .filter(|_| full)
            .map_or(s.overwrite_original_rules, |e| e.overwrite_original_rules);
        let provider_ua = provider_ua(header(h, "user-agent"));
        Ok(Self {
            settings: s,
            q,
            parts: PlanParts {
                target,
                links,
                ext,
                include,
                exclude,
                provider_ua,
                headers,
                overwrite,
                rule_gen,
                deadline,
            },
        })
    }
    fn base(&self, cache: Option<&template::BaseCache>) -> Result<String> {
        let name = if self.target.name == "clashr" {
            "clash"
        } else {
            self.target.name
        };
        let path = self
            .ext
            .as_ref()
            .and_then(|ext| ext.document.get("custom", &format!("{name}_rule_base")))
            .filter(|p| !p.is_empty());
        let (addr, ctx) = if let Some(path) = path {
            (path, self.ext.as_ref().unwrap().context)
        } else {
            (self.settings.rule_base(name), FetchContext::TrustedConfig)
        };
        if addr.is_empty() {
            return Ok(String::new());
        }
        let text = fetch::read(self.settings, addr, Kind::Config, ctx, self.deadline, None)
            .and_then(|v| v.text())
            .map_err(|_| Reply::text(400, "Cannot load base template.\n"))?;
        let _timer = crate::telemetry::TEMPLATE.start();
        template::render(self, &text, ctx, cache)
        .map_err(|_| Reply::text(400, "Invalid template: rendering failed.\n无效模板：模板渲染失败。\nPlease check the template syntax and configured resources.\n请检查模板语法和已配置资源。"))
    }

    // QuanX applies configured transformations to remote subscriptions.
    // Other native clients only expand them for explicit request settings,
    // including those supplied by a user-selected external configuration.
    pub(crate) fn node_fallback(&self) -> Option<&'static str> {
        let q = self.q;
        let doc = &self.settings.document;
        let quanx = self.target.name == "quanx";
        let ext = self
            .ext
            .as_ref()
            .filter(|e| e.context == FetchContext::PublicRequest);
        let filters = if quanx {
            !self.include.is_empty() || !self.exclude.is_empty()
        } else {
            !q.get("include").is_empty()
                || !q.get("exclude").is_empty()
                || ext
                    .is_some_and(|e| !e.include_remarks.is_empty() || !e.exclude_remarks.is_empty())
        };
        if filters {
            return Some("node-filters");
        }
        if !q.get("rename").is_empty()
            || ext.is_some_and(|e| !e.rename.is_empty())
            || quanx
                && (!self.settings.rename.is_empty()
                    || self.ext.as_ref().is_some_and(|e| !e.rename.is_empty()))
        {
            return Some("provider-rename");
        }
        if !q.get("group").is_empty() {
            return Some("group-override");
        }
        let emoji = if quanx {
            let (add, remove) = crate::transform::emoji_options(self);
            add || remove
        } else {
            doc.tribool("emojis", "enabled") == Some(true)
                && (q.flag("emoji").is_some()
                    || q.yes("add_emoji")
                    || q.yes("remove_emoji")
                    || ext.is_some_and(|e| {
                        e.add_emoji == Some(true) || e.remove_old_emoji == Some(true)
                    }))
        };
        if emoji
            || quanx && sce_script::enabled(self.settings)
            || [
                ("append_type", "common", "append_proxy_type", false),
                ("sort", "node_pref", "sort_flag", false),
                ("fdn", "node_pref", "filter_deprecated_nodes", true),
            ]
            .iter()
            .any(|&(arg, section, key, default)| {
                q.flag(arg)
                    .unwrap_or_else(|| quanx && doc.tribool(section, key).unwrap_or(default))
            })
        {
            return Some("node-transform");
        }
        if ["udp", "tfo", "scv", "tls13"]
            .iter()
            .any(|key| if quanx { self.flag(key) } else { q.flag(key) }.is_some())
        {
            return Some("node-option-override");
        }
        None
    }

    fn native(&self, sources: &[Source]) -> bool {
        if self.q.yes("list") {
            return false;
        }
        if self.target.mihomo() {
            return true;
        }
        if self.node_fallback().is_some() {
            return false;
        }
        let count = sources.iter().filter(|s| s.native_remote()).count();
        if matches!(self.target.name, "surge" | "surfboard" | "loon" | "quanx")
            && !sce_formats::supports_remote(self.target, sources, self.groups())
        {
            return false;
        }
        let enabled = |key| {
            self.settings
                .document
                .tribool("remote_subscription", key)
                .unwrap_or(true)
        };
        match self.target.name {
            "surge" => self.target.surge_version >= 3 && count == 1 && enabled("surge_policy_path"),
            "surfboard" => count == 1 && enabled("surfboard_policy_path"),
            "loon" => enabled("loon_remote_proxy"),
            "quanx" => true,
            "stash" => clash::stash_supports_remote(self, sources),
            _ => false,
        }
    }
}

// A static default comes from the operator's settings. Never retain rendered
// request variables or expand an import fewer times than the source requires.
struct ParsedDefault {
    settings: std::sync::Weak<Settings>,
    source: String,
    config_stamp: Option<Box<fetch::ConfigStamp>>,
    config: Arc<ExternalConfig>,
    pending: Mutex<std::sync::Weak<DefaultCheck>>,
}

static DEFAULT: RwLock<Option<Arc<ParsedDefault>>> = RwLock::new(None);

fn snapshot(s: &Arc<Settings>) -> Option<Arc<ParsedDefault>> {
    DEFAULT
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .filter(|entry| entry.settings.as_ptr() == Arc::as_ptr(s))
        .cloned()
}

// One validation per group of overlapping conversions. The file check is
// started by the first admitted request, never by the arrival of a new one.
pub(crate) struct DefaultCheck {
    entry: Arc<ParsedDefault>,
    valid: std::sync::OnceLock<bool>,
}

impl DefaultCheck {
    pub fn join(s: &Arc<Settings>) -> Option<Arc<Self>> {
        let entry = snapshot(s)?;
        entry.config_stamp.as_ref()?;
        let mut pending = entry.pending.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(batch) = pending.upgrade() {
            return Some(batch);
        }
        let batch = Arc::new(Self {
            entry: entry.clone(),
            valid: std::sync::OnceLock::new(),
        });
        *pending = Arc::downgrade(&batch);
        Some(batch)
    }

    fn verify(&self) -> bool {
        *self.valid.get_or_init(|| {
            // Detach before reading metadata. Requests arriving after a file
            // change cannot reuse a validation started before that change.
            let mut pending = self.entry.pending.lock().unwrap_or_else(|e| e.into_inner());
            if std::ptr::eq(pending.as_ptr(), self) {
                *pending = std::sync::Weak::new();
            }
            drop(pending);
            self.entry
                .config_stamp
                .as_ref()
                .is_some_and(|stamp| stamp.fresh())
        })
    }

    fn current(&self, s: &Arc<Settings>) -> Option<Arc<ExternalConfig>> {
        let entry = &self.entry;
        (self.valid.get() == Some(&true)
            && entry.config_stamp.as_ref()?.within_ttl()
            && Arc::ptr_eq(&snapshot(s)?, entry))
        .then(|| entry.config.clone())
    }
}

fn reusable_clash(p: &Plan) -> bool {
    p.settings.resource_control == "force_max"
        && p.target.name == "clash"
        && p.rule_gen
        && !p.settings.managed_config_prefix.is_empty()
        && !p.q.yes("list")
        && !p.q.yes("script")
        && !p.q.yes("expand")
        && !p.q.explain()
        && p.q.get("config").is_empty()
        && p.ext.as_ref().is_none_or(|ext| {
            ext.rule_prepend_sources.is_empty()
                && ext.rule_append_sources.is_empty()
                && DEFAULT
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .as_ref()
                    .is_some_and(|entry| Arc::ptr_eq(&entry.config, ext))
        })
}

fn parse_external(
    s: &Arc<Settings>,
    path: &str,
    ctx: FetchContext,
    q: &Query,
    target: Target,
    deadline: Instant,
) -> std::result::Result<Arc<ExternalConfig>, &'static str> {
    if Instant::now() >= deadline || sce_runtime::cancelled() {
        return Err("deadline");
    }
    let trusted = ctx == FetchContext::TrustedConfig && path == s.default_external_config;
    if trusted
        && let Some(hit) = snapshot(s)
        && hit.config_stamp.as_ref().is_some_and(|stamp| stamp.fresh())
    {
        return Ok(hit.config.clone());
    }
    let mut fetched = fetch::read(s, path, Kind::Config, ctx, deadline, None)?;
    if Instant::now() >= deadline || sce_runtime::cancelled() {
        return Err("deadline");
    }
    // A verified disk hit may share only the remaining HTTP cache lifetime.
    // Local files, stale responses and system proxy changes require a new read.
    let config_stamp = if s.proxy_config.trim().eq_ignore_ascii_case("system") {
        None
    } else {
        fetched.config_stamp.take()
    };
    let text = fetched.text()?;
    let reusable = trusted && text.len() <= 256 * 1024 && !template::dynamic(&text);
    if reusable
        && let Some(hit) = DEFAULT
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|v| v.settings.as_ptr() == Arc::as_ptr(s))
            .filter(|v| v.source == text && v.config_stamp == config_stamp)
    {
        return Ok(hit.config.clone());
    }
    let rendered = if reusable {
        text
    } else {
        template::render_external(s, &text, q, target, ctx, deadline)?
    };
    let mut ext = s
        .parse_external_with(&rendered, ctx, |path, context| {
            fetch::read(s, path, Kind::Config, context, deadline, None)
                .and_then(|d| d.text())
                .map_err(|_| ConfigError::ImportFailed)
        })
        .map_err(|_| "invalid external config")?;
    // Invalid records never constituted an override in the INI binding.
    ext.custom_proxy_groups
        .retain(|line| sce_core::group::Group::parse(line).is_some());
    let config = Arc::new(ext);
    if reusable
        && !config
            .document
            .entries
            .iter()
            .any(|entry| entry.value.contains("!!import:"))
    {
        *DEFAULT.write().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(ParsedDefault {
            settings: Arc::downgrade(s),
            source: rendered,
            config_stamp,
            config: config.clone(),
            pending: Mutex::new(std::sync::Weak::new()),
        }));
    }
    Ok(config)
}

fn validate_external(
    s: &Settings,
    q: &Query,
    target: Target,
    ctx: FetchContext,
    ext: Arc<ExternalConfig>,
) -> std::result::Result<Arc<ExternalConfig>, &'static str> {
    let has_base = || {
        [
            "clash",
            "surge",
            "surfboard",
            "quan",
            "quanx",
            "loon",
            "mellow",
            "sssub",
            "singbox",
            "stash",
        ]
        .iter()
        .any(|t| {
            (*t != "stash" || target.name == "stash")
                && ext
                    .document
                    .get("custom", &format!("{t}_rule_base"))
                    .is_some_and(|v| !v.is_empty())
        })
    };
    if ext.template_vars.is_empty()
        && ext.add_emoji.is_none()
        && ext.remove_old_emoji.is_none()
        && ext.enable_rule_generator
        && !ext.overwrite_original_rules
        && [
            &ext.rulesets,
            &ext.custom_proxy_groups,
            &ext.rule_prepend_sources,
            &ext.rule_append_sources,
            &ext.rename,
            &ext.emoji,
            &ext.include_remarks,
            &ext.exclude_remarks,
        ]
        .iter()
        .all(|v| v.is_empty())
        && !has_base()
    {
        return Err("no effective external configuration");
    }
    let name = if target.mihomo() {
        "clash"
    } else {
        target.name
    };
    if !q.yes("list")
        && (!target.simple() || name == "sssub")
        && let Some(path) = ext
            .document
            .get("custom", &format!("{name}_rule_base"))
            .filter(|v| !v.is_empty())
        && !fetch::allowed_base(s, path, ctx)
    {
        return Err("invalid external base");
    }
    Ok(ext)
}

fn external(
    s: &Arc<Settings>,
    q: &Query,
    target: Target,
    deadline: Instant,
) -> Result<Option<Arc<ExternalConfig>>> {
    let explicit = q.get("config");
    let configured = &s.default_external_config;
    let load = |path: &str, ctx| {
        let ext = parse_external(s, path, ctx, q, target, deadline)?;
        validate_external(s, q, target, ctx, ext)
    };
    if !explicit.is_empty() {
        if let Ok(c) = load(explicit, FetchContext::PublicRequest) {
            return Ok(Some(c));
        }
        if s.fallback_to_default_external_config
            && !configured.is_empty()
            && explicit != configured
            && let Ok(c) = load(configured, FetchContext::TrustedConfig)
        {
            return Ok(Some(c));
        }
        return Err(Reply::new(400, "Invalid request: selected external configuration could not be loaded or applied.\n无效请求：无法加载或应用用户选择的外部配置。")
            .header("content-type", "text/plain; charset=utf-8")
            .header("cache-control", "private, no-store"));
    }
    if configured.is_empty() {
        return Ok(None);
    }
    load(configured, FetchContext::TrustedConfig).map(Some).map_err(|_| {
        Reply::new(500, "Server configuration error: default external configuration could not be loaded or applied.\n服务器配置错误：无法加载或应用默认外部配置。")
            .header("content-type", "text/plain; charset=utf-8")
            .header("cache-control", "private, no-store")
    })
}

#[derive(Default)]
pub struct Batch {
    pub unsupported: BTreeMap<String, usize>,
    pub direct_count: usize,
    pub insert_count: usize,
    pub nodes: Vec<Node>,
    pub providers: Vec<Provider>,
    pub userinfo: String,
}

fn generate(
    p: &Plan,
    batch: &mut Batch,
    rules: &mut rules::RulePlan,
    rendered: Option<String>,
) -> Result<String> {
    let s = p.settings;
    let q = p.q;
    let name = p.target.name;
    let base = if let Some(rendered) = rendered {
        rendered
    } else if p.target.simple() && name != "sssub"
        || q.yes("list") && !matches!(name, "mellow" | "surfboard" | "sssub" | "stash")
    {
        String::new()
    } else {
        p.base(None)?
    };
    let _timer = crate::telemetry::SERIALIZE.start();
    let output = if p.target.mihomo() || name == "stash" {
        clash::export(
            p,
            &base,
            &mut batch.nodes,
            &mut batch.providers,
            rules,
            &mut batch.unsupported,
        )
    } else if p.target.simple() {
        let nodes = batch
            .nodes
            .iter_mut()
            .map(|v| v.data.take())
            .collect::<Vec<_>>();
        sce_links::export_counted(
            name,
            &nodes,
            &sce_links::ExportOptions {
                list: q.yes("list"),
                group: q.get("group").to_owned(),
                userinfo: batch.userinfo.clone(),
                skip_cert_verify: p.flag("scv"),
                sssub_base: (!base.is_empty()).then_some(base),
                max_output_bytes: 64 << 20,
            },
            &mut batch.unsupported,
        )
    } else {
        // Only validated Surge external SSR policies call the resolver. Share
        // successful and failed lookups within this conversion.
        let addresses = std::cell::RefCell::new(BTreeMap::new());
        let resolve = |host: &str| {
            use std::net::ToSocketAddrs;
            *addresses
                .borrow_mut()
                .entry(host.to_owned())
                .or_insert_with(|| {
                    if Instant::now() >= p.deadline || sce_runtime::cancelled() {
                        return None;
                    }
                    Some((host, 0).to_socket_addrs().ok()?.next()?.ip())
                })
        };
        let options = sce_formats::Options {
            wireguard_endpoint: s
                .document
                .tribool("singbox", "wireguard_endpoint")
                .unwrap_or(false),
            snell_outbound: s
                .document
                .tribool("singbox", "snell_outbound")
                .unwrap_or(false),
            singbox_add_clash_modes: s
                .document
                .tribool("node_pref", "singbox_add_clash_modes")
                .unwrap_or(true),
            overwrite_original_rules: p.overwrite,
            enable_rule_generator: p.rule_gen,
            surge_ssr_path: s
                .document
                .string("surge_external_proxy", "surge_ssr_path", ""),
            surge_resolve: s
                .document
                .boolean("surge_external_proxy", "resolve_hostname", true)
                .unwrap_or(false)
                .then_some(&resolve),
            singbox_rules: Some(&rules.singbox),
        };
        let mut options_query = p.q.clone();
        for key in ["udp", "tfo", "tls13", "scv"] {
            if p.q.flag(key).is_none()
                && let Some(value) = p.flag(key)
            {
                if let Some((_, raw)) = options_query.0.iter_mut().find(|(k, _)| k == key) {
                    *raw = value.to_string();
                } else {
                    options_query.0.push((key.to_owned(), value.to_string()));
                }
            }
        }
        sce_formats::export_counted(
            p.target,
            &options_query,
            &base,
            &batch.nodes,
            &batch.providers,
            p.groups(),
            &rules.generated,
            &options,
            &mut batch.unsupported,
        )
    };
    let body = output.map_err(|error| {
        if error == clash::STASH_REFERENCE_ERROR {
            Reply::text(400, clash::STASH_REFERENCE_ERROR)
        } else if matches!(name, "stash" | "clash") && error.starts_with("Invalid request: ") {
            Reply::text(400, error)
        } else {
            Reply::text(400, "Cannot generate selected output.\n")
        }
    })?;
    if !batch.nodes.is_empty()
        && batch.providers.is_empty()
        && (body.is_empty()
            || matches!(name, "sssub" | "ssd")
                && batch.unsupported.values().sum::<usize>() == batch.nodes.len())
    {
        return Err(Reply::text(
            400,
            "Invalid request: none of the parsed proxy nodes can be represented by the selected output target.\n无效请求：解析到的代理节点均无法由所选输出目标表示。",
        ));
    }
    Ok(body)
}

pub(crate) struct Download {
    parts: PlanParts,
    pub pending: fetch::Pending,
}
impl Download {
    pub fn deadline(&self) -> Instant {
        self.parts.deadline
    }
    pub fn resume(&mut self, deadline: Instant) {
        self.parts.deadline = deadline;
        self.pending.resume(deadline);
    }
}

// Split a single remote list at the actual download boundary. Only use an
// already validated static default: no imports, file reads, templates, user
// scripts or rule downloads may be speculated on the socket runtime.
#[cfg(target_os = "linux")]
pub(crate) fn begin_list(
    s: &Arc<Settings>,
    q: &Query,
    h: &HeaderMap,
    deadline: Instant,
    controller: &sce_runtime::Controller,
) -> Option<Box<Download>> {
    let link = q.get("url");
    if !q.yes("list")
        || !q.get("config").is_empty()
        || !q.get("include").is_empty()
        || !q.get("exclude").is_empty()
        || !s.insert_url.is_empty() && q.flag("insert").or(s.enable_insert).unwrap_or(false)
        || link.contains(['|', '"'])
        || link.contains("!!import:")
        || !link.starts_with("http://") && !link.starts_with("https://")
    {
        return None;
    }
    let target = Target::resolve(q, header(h, "user-agent"))?;
    if !target.mihomo() {
        return None;
    }
    let entry = snapshot(s)?;
    if !entry.config_stamp.as_ref()?.fresh() {
        return None;
    }
    let ext = entry.config.clone();
    let ext = validate_external(s, q, target, FetchContext::TrustedConfig, ext).ok()?;
    let plan = Plan::new(s, q, target, h, deadline, Some(ext)).ok()?;
    let [source] = plan.links.as_slice() else {
        return None;
    };
    if source.link != link
        || !source.is_http()
        || !source.http_has_path()
        || sources::direct(source, target.mihomo())
    {
        return None;
    }
    assembly::prepare_rules(&plan).ok()?;
    sources::validate_scope(source, target, false, 1).ok()?;
    let pending = fetch::begin_subscription(
        s,
        link,
        plan.provider_ua.as_deref(),
        &plan.headers,
        deadline,
        controller,
    )?;
    Some(Box::new(Download {
        parts: plan.parts,
        pending,
    }))
}

fn process(
    s: &Arc<Settings>,
    q: &Query,
    h: &HeaderMap,
    head: bool,
    deadline: Instant,
    download: Option<Box<Download>>,
    checked: Option<Arc<DefaultCheck>>,
) -> Result<Reply> {
    let target = Target::resolve(q, header(h, "user-agent"))
        .ok_or_else(|| Reply::text(400, unsupported_target()))?;
    if q.get("url").is_empty()
        && (s.insert_url.is_empty() || !q.flag("insert").or(s.enable_insert).unwrap_or(false))
    {
        return Err(Reply::text(400, MISSING));
    }
    let (plan, pending) = if let Some(download) = download {
        (
            Plan {
                settings: s,
                q,
                parts: download.parts,
            },
            Some(download.pending),
        )
    } else {
        let valid = checked
            .filter(|hit| hit.verify())
            .and_then(|hit| hit.current(s))
            .and_then(|ext| validate_external(s, q, target, FetchContext::TrustedConfig, ext).ok());
        (Plan::new(s, q, target, h, deadline, valid)?, None)
    };
    let reusable = reusable_clash(&plan);
    let cached = reusable.then(|| clash::sections::lookup(&plan)).flatten();
    // A matching snapshot was built only from inline and native rules.
    // Everything else must still validate local paths and external rules
    // before any subscription work.
    let prepared = if cached.is_none() {
        Some(assembly::prepare_rules(&plan)?)
    } else {
        None
    };
    let mut batch = sources::sources(&plan, pending)?;
    let mut response = Reply::text(200, "");
    if !batch.userinfo.is_empty()
        && q.flag("append_info").unwrap_or_else(|| {
            s.document
                .boolean("node_pref", "append_sub_userinfo", true)
                .unwrap_or(false)
        })
    {
        response.set("subscription-userinfo", &batch.userinfo);
    }
    if head {
        return Ok(response);
    }
    if q.yes("upload") && !q.explain() && !s.is_public_upload_allowed() {
        return Err(Reply::text(
            403,
            "Upload is disabled for the current security profile.\n当前安全档位已禁用公开请求上传。\nUse security.profile=lan for private deployments, or explicitly enable security.allow_public_upload in public profile.\n内网私有部署请使用 security.profile=lan；公网档位如确需上传，请显式开启 security.allow_public_upload。",
        ));
    }
    sources::finish(&plan, &mut batch)?;
    let reusable = reusable
        && batch.nodes.is_empty()
        && matches!(batch.providers.as_slice(), [pr] if pr.group == 0 && pr.source.tag.is_empty());
    let mut rendered = None;
    let mut hit = None;
    if reusable && let Some(sections) = cached.as_ref() {
        let base = plan.base(Some(&sections.base))?;
        let _timer = crate::telemetry::SERIALIZE.start();
        hit = sections.render(&plan, &base, &batch.providers);
        rendered = Some(base);
        response.rules = sections.count;
    }
    let mut assembled = rules::RulePlan::default();
    let mut body = if let Some(body) = hit {
        body
    } else {
        let rules = match prepared {
            Some(rules) => rules,
            None => assembly::prepare_rules(&plan)?,
        };
        let publish = reusable && cached.is_none() && rules.native_clash();
        assembled = {
            let _timer = crate::telemetry::RULES.start();
            assembly::assemble_rules(&plan, rules)?
        };
        response.rules = assembled.len() as u64;
        if publish {
            clash::sections::store(&plan, &assembled);
        }
        generate(&plan, &mut batch, &mut assembled, rendered)?
    };
    if !q.yes("list")
        && matches!(target.name, "surge" | "surfboard")
        && s.write_managed_config
        && !s.managed_config_prefix.is_empty()
    {
        let url = sce_core::decode_base64(q.get("profile_data"))
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .filter(|u| !u.is_empty() && !u.contains(char::is_control))
            .unwrap_or_else(|| format!("{}/sub?{}", s.managed_config_prefix, q.encoded()));
        let seconds = q.integer("interval", s.config_update_interval);
        let interval = if seconds > 0 || (target.name == "surge" && seconds != 0) {
            format!(" interval={seconds}")
        } else {
            String::new()
        };
        let strict = q
            .find("strict")
            .filter(|v| !v.is_empty())
            .map_or(s.config_update_strict, |v| v == "true");
        body.insert_str(
            0,
            &format!("#!MANAGED-CONFIG {url}{interval} strict={strict}\n\n"),
        );
    }
    if q.yes("upload") && !q.explain() && crate::upload::publish(&plan, &body).is_err() {
        crate::log("GIST_OPTIONAL_UPLOAD_FAILED action=return-conversion-result");
    }
    if target.mihomo() {
        let interval = q.integer("interval", s.config_update_interval);
        response.set("profile-update-interval", &(interval / 3600).to_string())
    }
    if q.explain() {
        response.body = crate::explain::report(&plan, &batch, &assembled, body.len()).into();
        response.set("content-type", "application/json; charset=utf-8");
    } else {
        response.body = body.into();
        if !q.get("filename").is_empty() {
            let f = q.get("filename");
            let disposition = format!(
                "attachment; filename=\"{}\"; filename*=utf-8''{}",
                f.replace(['"', '\\'], "_"),
                encode(f)
            );
            if let Ok(value) = hyper::header::HeaderValue::from_bytes(disposition.as_bytes()) {
                response
                    .headers
                    .insert(hyper::header::CONTENT_DISPOSITION, value);
            }
        }
    }
    Ok(response)
}

pub fn age_request(q: &Query, h: &HeaderMap) -> Result<Option<sce_native::AgeRecipient>> {
    let age = if let Some(key) = h.get("x-age-public-key") {
        let key = key
            .to_str()
            .ok()
            .and_then(|v| sce_native::resolve_age_recipient(v).ok());
        if key.is_none() || q.get("target") != "clash" {
            let message = if key.is_none() {
                "Invalid X-Age-Public-Key: expected one Mihomo-supported Age public or secret key.\nX-Age-Public-Key 无效：应提供一个 Mihomo 支持的 Age 公钥或私钥。"
            } else {
                "Invalid request: Age response encryption is supported only for target=clash.\n无效请求：Age 响应加密仅支持 target=clash。"
            };
            return Err(Reply::new(400, message)
                .header("content-type", "text/plain; charset=utf-8")
                .header("vary", VARY)
                .header("x-sce-age", "rejected"));
        }
        key
    } else {
        None
    };
    Ok(age)
}

pub struct Execution {
    pub deadline: Instant,
    pub download: Option<Box<Download>>,
    pub checked: Option<Arc<DefaultCheck>>,
}

pub fn subscription(
    s: &Arc<Settings>,
    q: &Query,
    h: &HeaderMap,
    head: bool,
    execution: Execution,
    age: Option<sce_native::AgeRecipient>,
    shared: bool,
) -> Reply {
    let Execution {
        deadline,
        mut download,
        mut checked,
    } = execution;
    let mut convert = || {
        process(s, q, h, head, deadline, download.take(), checked.take())
            .unwrap_or_else(|reply| reply)
    };
    let mut r = convert();
    // Only the owner retries, once, under the original absolute deadline.
    // Never replay user code, uploads, imports or an admission failure.
    if shared
        && r.code >= 500
        && !matches!(r.code, 503 | 504)
        && s.coalesce_retry_on_5xx
        && !sce_script::enabled(s)
        && !q.get("url").contains("!!import:")
        && !s.insert_url.contains("!!import:")
        && Instant::now() < deadline
        && !sce_runtime::cancelled()
    {
        let second = convert();
        if second.code < 500 {
            r = second;
        }
    }
    if r.code == 200 && !head && !q.get("provider_headers").is_empty() {
        if let Ok(fields) = selected_headers(q, h) {
            let names = fields.keys().cloned().collect::<Vec<_>>().join(", ");
            let vary = if s.enable_request_coalescing && !q.yes("upload") {
                format!("{names}, {VARY}")
            } else {
                format!("User-Agent, {names}, X-Age-Public-Key")
            };
            r.set("vary", &vary);
        }
    } else {
        r.set("vary", VARY);
    }
    if let Some(age) = age {
        r.set("x-sce-age-recipient", &age.fingerprint);
        r.set("cache-control", "private, no-store");
        if r.code >= 300 {
            r.set("x-sce-age", "error-not-encrypted")
        } else if head || q.explain() {
            r.set("x-sce-age", "diagnostic-not-encrypted")
        } else {
            match std::str::from_utf8(&r.body)
                .ok()
                .and_then(|b| sce_native::encrypt_age_armored(b, &age.recipient).ok())
            {
                Some(body) => {
                    r.body = body.into();
                    r.set("x-sce-age", "encrypted")
                }
                None => {
                    r.code = 500;
                    r.headers.remove("subscription-userinfo");
                    r.headers.remove("content-disposition");
                    r.body="Internal error: Age response encryption failed.\n内部错误：Age 响应加密失败。".into();
                    r.set("x-sce-age", "encryption-failed");
                }
            }
        }
    }
    r
}
