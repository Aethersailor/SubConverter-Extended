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
    time::Instant,
};

const FAILED: &str = "Invalid request: a source does not contain supported proxy nodes.\n无效请求：某个来源未能提供受支持的节点。请检查订阅链接、节点格式和过滤条件。";
const EMPTY: &str = "Invalid request: no valid proxy nodes or remote resources were found.\n无效请求：未找到有效的代理节点或远程资源。\nPlease check whether the subscription URL or node URI format is supported, and whether filters excluded all nodes.\n请检查订阅链接或节点 URI 格式是否受支持，以及过滤规则是否排除了所有节点。";
const MISSING: &str = "Invalid request: missing required target or url parameter.\n无效请求：缺少必需的 target 或 url 参数。\nPlease provide target and url; url may be omitted only when configured insert nodes are enabled.\n请提供 target 和 url；只有启用已配置的插入节点时才能省略 url。";
const VARY: &str = "User-Agent, X-Age-Public-Key";

pub struct Plan<'a> {
    pub settings: &'a Settings,
    pub q: &'a Query,
    pub target: Target,
    pub ext: Option<ExternalConfig>,
    pub groups: Vec<String>,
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
    let invalid = || {
        Reply::text(
            400,
            "Invalid request: invalid provider_headers.\n无效请求：proxy-provider 请求头选择失败。",
        )
    };
    if arg.len() > 1024 {
        return Err(invalid());
    }
    let mut seen = HashSet::new();
    for name in arg.split(',').map(str::trim) {
        let k = name.to_ascii_lowercase();
        if map.len() >= 16
            || k.len() > 128
            || hyper::header::HeaderName::from_bytes(k.as_bytes()).is_err()
            || matches!(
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
            )
            || [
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
                "local_",
                "remote_",
            ]
            .iter()
            .any(|p| k.starts_with(p))
            || !seen.insert(k)
        {
            return Err(invalid());
        }
        let value = header(h, name);
        if value.is_empty() || value.len() > 8192 {
            return Err(invalid());
        }
        map.insert(name.to_owned(), value.to_owned());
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
        s: &'a Settings,
        q: &'a Query,
        target: Target,
        h: &HeaderMap,
        deadline: Instant,
    ) -> Result<Self> {
        let headers = selected_headers(q, h)?;
        if target.name == "stash" && q.flag("provider_proxy_direct").is_some() {
            return Err(Reply::text(
                400,
                "Invalid request: provider_proxy_direct is a Mihomo-only option and cannot be applied to Stash proxy-providers.\n无效请求：provider_proxy_direct 是 Mihomo 专用选项，不能应用于 Stash proxy-provider。",
            ));
        }
        if !headers.is_empty() && !matches!(target.name, "clash" | "stash") {
            return Err(Reply::text(
                400,
                "Invalid request: provider_headers is supported only for target=clash or target=stash.\n无效请求：provider_headers 仅支持 target=clash 或 target=stash。",
            ));
        }
        let ext = external(s, q, target, deadline)?;
        let select = |base: &Vec<String>, get: fn(&ExternalConfig) -> &Vec<String>| {
            ext.as_ref()
                .map(get)
                .filter(|xs| !xs.is_empty())
                .unwrap_or(base)
                .clone()
        };
        let full = !q.yes("list") && !target.simple();
        let groups = if full {
            select(&s.custom_proxy_groups, |e| &e.custom_proxy_groups)
        } else {
            s.custom_proxy_groups.clone()
        };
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
            target,
            ext,
            groups,
            include,
            exclude,
            provider_ua,
            headers,
            overwrite,
            rule_gen,
            deadline,
        })
    }
    fn base(&self) -> Result<String> {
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
        template::render(
            self.settings,
            &text,
            self.q,
            self.target,
            self.ext.as_ref(),
            ctx,
            self.deadline,
        )
        .map_err(|_| Reply::text(400, "Invalid template: rendering failed.\n无效模板：模板渲染失败。\nPlease check the template syntax and configured resources.\n请检查模板语法和已配置资源。"))
    }

    fn native(&self, sources: &[Source]) -> bool {
        if self.q.yes("list") {
            return false;
        }
        if self.target.mihomo() {
            return true;
        }
        if self.target.name == "quanx" {
            let doc = &self.settings.document;
            let configured = |arg: &str, section: &str, name: &str, default: bool| {
                self.q
                    .flag(arg)
                    .or_else(|| doc.tribool(section, name))
                    .unwrap_or(default)
            };
            if !self.include.is_empty()
                || !self.exclude.is_empty()
                || !self.settings.rename.is_empty()
                || self.ext.as_ref().is_some_and(|ext| !ext.rename.is_empty())
                || sce_script::enabled(self.settings)
                || (doc.tribool("emojis", "enabled") == Some(true)
                    && (self.q.flag("emoji").is_some()
                        || configured("add_emoji", "emojis", "add_emoji", false)
                        || configured("remove_emoji", "emojis", "remove_old_emoji", false)))
                || configured("append_type", "common", "append_proxy_type", false)
                || configured("sort", "node_pref", "sort_flag", false)
                || configured("fdn", "node_pref", "filter_deprecated_nodes", true)
                || ["udp", "tfo", "scv", "tls13"]
                    .iter()
                    .any(|key| self.flag(key).is_some())
            {
                return false;
            }
        }
        if ["include", "exclude", "rename", "group"]
            .iter()
            .any(|k| !self.q.get(k).is_empty())
            || ["sort", "append_type", "add_emoji", "remove_emoji", "fdn"]
                .iter()
                .any(|k| self.q.yes(k))
            || ["udp", "tfo", "scv", "tls13"]
                .iter()
                .any(|k| self.q.flag(k).is_some())
        {
            return false;
        }
        let count = sources.iter().filter(|s| s.remote()).count();
        if matches!(self.target.name, "surge" | "surfboard" | "loon" | "quanx")
            && !sce_formats::supports_remote(self.target, sources, &self.groups)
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
            "quanx" | "stash" => true,
            _ => false,
        }
    }
}

fn external(
    s: &Settings,
    q: &Query,
    target: Target,
    deadline: Instant,
) -> Result<Option<ExternalConfig>> {
    let explicit = q.get("config");
    let configured = &s.default_external_config;
    let load = |path: &str, ctx| {
        let text = fetch::read(s, path, Kind::Config, ctx, deadline, None)?.text()?;
        let rendered = template::render_external(s, &text, q, target, ctx, deadline)?;
        let ext = s
            .parse_external_with(&rendered, ctx, |path, context| {
                fetch::read(s, path, Kind::Config, context, deadline, None)
                    .and_then(|d| d.text())
                    .map_err(|_| ConfigError::ImportFailed)
            })
            .map_err(|_| "invalid external config")?;
        let has_base = [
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
        });
        if !has_base
            && ext.template_vars.is_empty()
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
            && !(path.starts_with("https://")
                || path.starts_with("http://")
                || path.starts_with("data:")
                || (s.is_trusted_local_path(path) && s.root.join(path).is_file()))
        {
            return Err("invalid external base");
        }
        Ok(ext)
    };
    if !explicit.is_empty() {
        match load(explicit, FetchContext::PublicRequest) {
            Ok(c) => return Ok(Some(c)),
            Err(_) if !s.fallback_to_default_external_config || explicit == configured => {
                return Err(Reply::text(
                    400,
                    "Invalid request: cannot load external configuration.\n无效请求：无法加载外部配置。",
                ));
            }
            _ => {}
        }
    }
    if configured.is_empty() {
        return Ok(None);
    }
    load(configured,FetchContext::TrustedConfig).map(Some).map_err(|_|Reply::text(500,"Server configuration error: cannot load or apply default external configuration.\n服务器配置错误：无法加载或应用默认外部配置。"))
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

fn sources(p: &Plan) -> Result<Batch> {
    let s = p.settings;
    let parse = |raw: &str| {
        raw.split('|')
            .filter(|x| !x.trim().is_empty())
            .map(|v| {
                Source::parse(v).map_err(|name| {
                    Reply::text(
                        400,
                        format!("Invalid request: invalid or duplicate {name} prefix.\n"),
                    )
                })
            })
            .collect::<Result<Vec<_>>>()
    };
    let links = parse(p.q.get("url"))?;
    let insert = if p.q.flag("insert").or(s.enable_insert).unwrap_or(false) {
        parse(&s.insert_url)?
    } else {
        Vec::new()
    };
    if links.is_empty() && insert.is_empty() {
        return Err(Reply::text(400, MISSING));
    }
    let native = p.native(&links);
    let mut batch = Batch::default();
    let mut names = HashSet::new();
    let mut inserted = Vec::new();
    for (insert_mode, items) in [(true, insert), (false, links)] {
        for (idx, source) in items.into_iter().enumerate() {
            let id = if insert_mode {
                -(idx as i32) - 1
            } else {
                idx as i32
            };
            let remote = source.remote() && native && !insert_mode;
            if source.interval.is_some()
                && (!remote
                    || !matches!(
                        p.target.name,
                        "clash" | "clashr" | "quanx" | "surge" | "stash"
                    ))
            {
                let number = idx + 1;
                return Err(Reply::text(
                    400,
                    format!(
                        "Invalid request: interval: for URL item #{number} is only valid for subscription links that generate Clash/ClashR proxy-providers, Quantumult X server_remote resources, Surge policy-path resources, or Stash proxy-providers.\n无效请求：第 {number} 个 url 项的 interval: 仅适用于会生成 Clash/ClashR proxy-provider、Quantumult X server_remote、Surge policy-path 或 Stash proxy-provider 资源的订阅链接。"
                    ),
                ));
            }
            if (source.user_agent.is_some() && (!remote || p.target.name != "clash"))
                || (source.dialer.is_some() && (!remote || !p.target.mihomo()))
                || (source.node && !p.target.mihomo())
            {
                return Err(Reply::text(
                    400,
                    "Invalid source option for the selected target or mode.\n",
                ));
            }
            if remote {
                let base = if p.target.name == "stash" && source.provider.is_empty() {
                    format!("SubConverter_Provider_{}", batch.providers.len() + 1)
                } else {
                    source.provider_name()
                };
                let mut name = base.clone();
                let mut counter = 1;
                while !names.insert(name.clone()) {
                    let suffix = format!("_{counter}");
                    name = format!(
                        "{}{}",
                        &base[..base.floor_char_boundary(64 - suffix.len())],
                        suffix
                    );
                    counter += 1;
                }
                let interval = source.interval.unwrap_or(s.proxy_provider_interval as u32);
                let direct = source
                    .direct
                    .or(p.q.flag("provider_proxy_direct"))
                    .unwrap_or(s.proxy_provider_direct);
                batch.providers.push(Provider {
                    name,
                    source,
                    group: id,
                    interval,
                    direct,
                });
                continue;
            }
            let content = if source.remote() || source.link.starts_with("data:") {
                let ctx = if insert_mode {
                    FetchContext::TrustedConfig
                } else {
                    FetchContext::PublicRequest
                };
                let result = fetch::read_with_headers(
                    s,
                    &source.link,
                    Kind::Subscription,
                    ctx,
                    p.deadline,
                    p.provider_ua.as_deref(),
                    &p.headers,
                );
                let Ok(download) = result else {
                    if s.skip_failed_links {
                        continue;
                    }
                    return Err(Reply::text(
                        400,
                        "Invalid request: unable to download subscription.\n",
                    ));
                };
                if !download.userinfo.is_empty() {
                    batch.userinfo = download.userinfo.clone()
                }
                download.text().map_err(|_| Reply::text(400, FAILED))?
            } else {
                source.link
            };
            let results = if p.target.mihomo() {
                sce_native::parse_subscription(&content).ok()
            } else {
                sce_links::parse_with_target(
                    &content,
                    p.target.name == "surge" && p.target.surge_version >= 6,
                )
                .ok()
            };
            let Some(items) = results else {
                if s.skip_failed_links {
                    continue;
                }
                return Err(Reply::text(400, FAILED));
            };
            let dest = if insert_mode {
                &mut inserted
            } else {
                &mut batch.nodes
            };
            dest.extend(items.into_iter().map(|data| Node {
                data,
                group: id,
                tag: source.tag.clone(),
            }));
        }
    }
    if !p.headers.is_empty() && batch.providers.is_empty() && !p.q.yes("list") {
        return Err(Reply::text(
            400,
            "Invalid request: provider_headers was selected, but no proxy-provider was generated.\n无效请求：已选择 provider_headers，但没有生成 proxy-provider。",
        ));
    }
    if p.q.flag("prepend").unwrap_or(s.prepend_insert_url) {
        inserted.append(&mut batch.nodes);
        batch.nodes = inserted
    } else {
        batch.nodes.append(&mut inserted)
    }
    let include: Vec<_> = p.include.iter().filter_map(|x| pattern(x)).collect();
    let exclude: Vec<_> = p.exclude.iter().filter_map(|x| pattern(x)).collect();
    batch.nodes.retain(|n| {
        let matches = |r: &pcre2::bytes::Regex| r.is_match(n.name().as_bytes()).unwrap_or(false);
        (include.is_empty() || include.iter().any(matches)) && !exclude.iter().any(matches)
    });
    if batch.providers.is_empty() && batch.nodes.is_empty() {
        return Err(Reply::text(400, EMPTY));
    }
    batch.insert_count = batch.nodes.iter().filter(|n| n.group < 0).count();
    batch.direct_count = batch.nodes.len() - batch.insert_count;
    if sce_script::enabled(s) && !batch.nodes.is_empty() {
        match sce_script::filter(
            s,
            &mut batch.nodes,
            p.deadline,
            fetch::SCRIPT_HOST,
            p.target.mihomo(),
        ) {
            Ok(()) => {}
            Err(sce_script::Error::Script) => {
                crate::log("FILTER_SCRIPT_FAILED action=retain-input")
            }
            Err(sce_script::Error::Capacity) => {
                return Err(
                    Reply::text(503, "Script capacity exhausted.\n").header("retry-after", "1")
                );
            }
            Err(_) => return Err(Reply::text(504, "Script deadline exceeded.\n")),
        }
    }
    crate::transform::preprocess(p, &mut batch.nodes);
    Ok(batch)
}

fn assemble_rules(p: &Plan) -> Result<rules::RulePlan> {
    let s = p.settings;
    let ext = p.ext.as_ref();
    let context = ext.map_or(FetchContext::TrustedConfig, |e| e.context);
    let custom = ext.filter(|e| !e.rulesets.is_empty());
    let conf = custom.map_or(&s.rulesets, |e| &e.rulesets);
    let mut out = rules::RulePlan::default();
    if let Some(c) = ext
        && !(c.rule_prepend_sources.is_empty() && c.rule_append_sources.is_empty())
    {
        if p.target.name != "clash" || p.q.yes("list") || p.q.yes("script") {
            return Err(Reply::text(
                400,
                "Invalid request: incompatible ruleprepend or ruleappend.\n",
            ));
        }
        if s.max_allowed_rulesets != 0
            && c.rule_prepend_sources.len() + c.rule_append_sources.len() > s.max_allowed_rulesets
        {
            return Err(Reply::text(400, "Too many external rulesets.\n"));
        }
        for addr in &c.rule_prepend_sources {
            out.prepend.extend(external_rules(p, addr, context)?)
        }
    }
    if p.rule_gen && !p.q.yes("list") && !p.target.simple() {
        for entry in conf {
            let Some((group, addr)) = entry.split_once(',') else {
                continue;
            };
            let addr = addr.trim();
            let ctx = if custom.is_some() {
                context
            } else {
                FetchContext::TrustedConfig
            };
            if crate::rule_provider::plan(p, &mut out, group, addr, ctx)
                .map_err(|e| Reply::text(400, e))?
            {
                continue;
            }
            let addr = if addr.starts_with("[]") {
                addr
            } else {
                addr.split(',').next().unwrap_or(addr)
            };
            let lines = match rules::load(s, addr, ctx, p.deadline, false) {
                Ok(lines) => lines,
                Err(_) if addr.contains("://") => continue,
                Err(_) => {
                    return Err(Reply::text(
                        if !p.q.get("config").is_empty() {
                            400
                        } else {
                            500
                        },
                        "Local ruleset source is missing, unreadable, or outside the allowed local directories.\n",
                    ));
                }
            };
            for line in lines {
                let terminal = matches!(line.as_str(), "FINAL" | "MATCH");
                let value = if terminal {
                    format!(
                        "{},{}",
                        if p.target.mihomo() || p.target.name == "stash" {
                            "MATCH"
                        } else {
                            "FINAL"
                        },
                        group
                    )
                } else if let Some(v) = line.strip_suffix(",no-resolve") {
                    format!("{v},{group},no-resolve")
                } else {
                    format!("{line},{group}")
                };
                out.generated.push(value);
                if s.max_allowed_rules != 0 && out.len() > s.max_allowed_rules {
                    return Err(Reply::text(400, "Too many rules.\n"));
                }
            }
        }
    }
    if let Some(c) = ext {
        for addr in &c.rule_append_sources {
            out.append.extend(external_rules(p, addr, context)?);
        }
    }
    if s.max_allowed_rules != 0 && out.len() > s.max_allowed_rules {
        return Err(Reply::text(400, "Too many rules.\n"));
    }
    Ok(out)
}

fn external_rules(p: &Plan, addr: &str, ctx: FetchContext) -> Result<Vec<String>> {
    let invalid = || Reply::text(400, "Invalid external rule source.\n");
    if !(addr.starts_with("http://") || addr.starts_with("https://")) {
        return Err(invalid());
    }
    let text = fetch::read(p.settings, addr, Kind::Rules, ctx, p.deadline, None)
        .and_then(|v| v.text())
        .map_err(|_| invalid())?;
    rules::external(&text).ok_or_else(invalid)
}

fn generate(p: &Plan, batch: &mut Batch, rules: &rules::RulePlan) -> Result<String> {
    let s = p.settings;
    let q = p.q;
    let name = p.target.name;
    let base = if p.target.simple() && name != "sssub"
        || q.yes("list") && !matches!(name, "mellow" | "surfboard" | "sssub" | "stash")
    {
        String::new()
    } else {
        p.base()?
    };
    let output = if p.target.mihomo() || name == "stash" {
        clash::export(p, &base, &mut batch.nodes, &batch.providers, rules)
    } else if p.target.simple() {
        let nodes = batch
            .nodes
            .iter()
            .map(|v| v.data.clone())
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
            &p.groups,
            &rules.generated,
            &options,
            &mut batch.unsupported,
        )
    };
    let body = output.map_err(|error| {
        if error == clash::STASH_REFERENCE_ERROR {
            Reply::text(400, clash::STASH_REFERENCE_ERROR)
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

fn process(s: &Settings, q: &Query, h: &HeaderMap, head: bool, deadline: Instant) -> Result<Reply> {
    let target = Target::resolve(q, header(h, "user-agent"))
        .ok_or_else(|| Reply::text(400, unsupported_target()))?;
    if q.get("url").is_empty()
        && (s.insert_url.is_empty() || !q.flag("insert").or(s.enable_insert).unwrap_or(false))
    {
        return Err(Reply::text(400, MISSING));
    }
    let plan = Plan::new(s, q, target, h, deadline)?;
    let mut batch = sources(&plan)?;
    let mut response = Reply::text(200, "");
    if !batch.userinfo.is_empty()
        && q.flag("append_info")
            .or_else(|| s.document.tribool("node_pref", "append_sub_userinfo"))
            .unwrap_or(true)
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
    let rules = assemble_rules(&plan)?;
    response.rules = rules.len() as u64;
    let mut body = generate(&plan, &mut batch, &rules)?;
    if !q.yes("list")
        && matches!(target.name, "surge" | "surfboard")
        && s.write_managed_config
        && !s.managed_config_prefix.is_empty()
    {
        let url = sce_core::decode_base64(q.get("profile_data"))
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .filter(|u| !u.is_empty() && !u.contains(char::is_control))
            .unwrap_or_else(|| format!("{}/sub?{}", s.managed_config_prefix, q.encoded()));
        let seconds = q
            .get("interval")
            .parse()
            .unwrap_or(s.config_update_interval);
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
        let interval = q
            .get("interval")
            .parse()
            .unwrap_or(s.config_update_interval);
        response.set("profile-update-interval", &(interval / 3600).to_string())
    }
    if q.explain() {
        response.body = crate::explain::report(&plan, &batch, &rules, body.len()).into();
        response.set("content-type", "application/json; charset=utf-8");
    } else {
        response.body = body.into();
        if !q.get("filename").is_empty() {
            let f = q.get("filename");
            response.set(
                "content-disposition",
                &format!(
                    "attachment; filename=\"{}\"; filename*=utf-8''{}",
                    f.replace('"', "_"),
                    encode(f)
                ),
            );
        }
    }
    Ok(response)
}

pub fn subscription(
    s: &Settings,
    q: &Query,
    h: &HeaderMap,
    head: bool,
    deadline: Instant,
) -> Reply {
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
            return Reply::new(400, message)
                .header("content-type", "text/plain; charset=utf-8")
                .header("vary", VARY)
                .header("x-sce-age", "rejected");
        }
        key
    } else {
        None
    };
    let mut r = process(s, q, h, head, deadline).unwrap_or_else(|reply| reply);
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
