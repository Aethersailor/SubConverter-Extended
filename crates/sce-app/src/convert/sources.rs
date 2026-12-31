mod imports;
mod userinfo;

use super::*;
use sce_core::group::Selector;
use serde_json::json;

pub(super) fn parse_request(q: &Query, target: Target) -> Result<Vec<Source>> {
    let mut sources = Vec::new();
    for (idx, raw) in q.get("url").split_terminator('|').enumerate() {
        let number = idx + 1;
        let source = Source::parse_item(raw, number).map_err(|msg| Reply::text(400, msg))?;
        if source.dialer.is_some() && !(target.mihomo() && !q.yes("list") && source.remote()) {
            return Err(Reply::text(
                400,
                format!(
                    "Invalid request: dialer-proxy: for URL item #{number} requires an HTTP(S) source that generates a Clash/ClashR proxy-provider.\n无效请求：第 {number} 个 url 项的 dialer-proxy: 仅适用于生成 Clash/ClashR proxy-provider 的 HTTP(S) 订阅链接。"
                ),
            ));
        }
        if source.user_agent.is_some()
            && (target.name != "clash"
                || !source.remote()
                || matches!(
                    q.get("list").trim().to_ascii_lowercase().as_str(),
                    "true" | "1" | "yes" | "on"
                ))
        {
            return Err(Reply::text(
                400,
                format!(
                    "Invalid request: ua: for URL item #{number} requires an HTTP(S) proxy-provider source with target=clash and list=false.\n无效请求：第 {number} 个 url 项的 ua: 仅支持 target=clash 且 list=false 的 HTTP(S) proxy-provider 来源。"
                ),
            ));
        }
        if source.node && !target.mihomo() {
            return Err(Reply::text(
                400,
                "Invalid request: node: is supported only for Clash/ClashR.\n无效请求：node: 仅支持 Clash/ClashR。",
            ));
        }
        sources.push(source);
    }
    Ok(sources)
}

pub(super) fn validate_scope(
    source: &Source,
    target: Target,
    remote: bool,
    number: usize,
) -> Result<()> {
    if source.interval.is_some()
        && (!remote
            || !matches!(
                target.name,
                "clash" | "clashr" | "quanx" | "surge" | "stash"
            ))
    {
        return Err(Reply::text(
            400,
            format!(
                "Invalid request: interval: for URL item #{number} is only valid for subscription links that generate Clash/ClashR proxy-providers, Quantumult X server_remote resources, Surge policy-path resources, or Stash proxy-providers.\n无效请求：第 {number} 个 url 项的 interval: 仅适用于会生成 Clash/ClashR proxy-provider、Quantumult X server_remote、Surge policy-path 或 Stash proxy-provider 资源的订阅链接。"
            ),
        ));
    }
    if source.direct.is_some() && !(remote && target.mihomo()) {
        return Err(Reply::text(
            400,
            format!(
                "Invalid request: proxy_direct: for URL item #{number} is only valid for subscription links that generate Clash/ClashR proxy-providers.\n无效请求：第 {number} 个 url 项的 proxy_direct: 仅适用于会生成 Clash/ClashR proxy-provider 的订阅链接。"
            ),
        ));
    }
    if source.interval == Some(0) && matches!(target.name, "surge" | "stash") {
        return Err(Reply::text(
            400,
            format!(
                "Invalid request: interval: for Surge policy-path item #{number} must be greater than zero. Omit it to use the client default.\n无效请求：第 {number} 个 Surge policy-path 项的 interval: 必须大于 0；省略该前缀可使用客户端默认值。"
            ),
        ));
    }
    if remote && !target.mihomo() && source.link.bytes().any(|c| c <= 0x20 || c == 0x7f) {
        let (label, remote_en, remote_zh) = match target.name {
            "quanx" => ("Quantumult X", " remote", "远程"),
            "surge" => ("Surge policy-path", "", ""),
            "surfboard" => ("Surfboard policy-path", "", ""),
            "loon" => ("Loon Remote Proxy", "", ""),
            _ => ("Stash proxy-provider", "", ""),
        };
        return Err(Reply::text(
            400,
            format!(
                "Invalid request: {label}{remote_en} subscription item #{number} contains an unescaped space or control character.\n无效请求：第 {number} 个 {label} {remote_zh}订阅项包含未转义空格或控制字符。"
            ),
        ));
    }
    Ok(())
}

fn provider_name(source: &Source, names: &mut HashSet<String>) -> String {
    let base = source.provider_name();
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
    name
}

struct Filters<'a> {
    include: Vec<Selector<'a>>,
    exclude: Vec<Selector<'a>>,
}

impl Filters<'_> {
    fn keep(&self, node: &Node) -> bool {
        !self.exclude.iter().any(|s| s.matches(node))
            && (self.include.is_empty() || self.include.iter().any(|s| s.matches(node)))
    }
}

pub(super) fn direct(source: &Source, mihomo: bool) -> bool {
    source.node
        || source.telegram()
        || source.link.starts_with("Netch://")
        || !mihomo && source.legacy_http()
}

fn parse_nodes(
    p: &Plan,
    source: &Source,
    context: FetchContext,
    userinfo: &mut String,
    pending: Option<fetch::Pending>,
) -> Option<(Vec<serde_json::Value>, bool)> {
    let link = &source.link;
    let mihomo = p.target.mihomo();
    let direct = direct(source, mihomo);
    let mut header = String::new();
    let install = link.starts_with("surge:///install-config");
    let local = context == FetchContext::TrustedConfig
        && !link.contains("://")
        && !link.starts_with("data:")
        && p.settings.resolve_local(link, context).is_ok();
    let subscription = !direct
        && (local
            || install
            || link.starts_with("data:")
            || source.is_http()
            || mihomo
                && link
                    .split_once("://")
                    .is_some_and(|(scheme, _)| sce_native::is_supported_scheme(scheme)));
    let download;
    let content = if subscription
        && (local
            || install
            || link.starts_with("data:")
            || source.is_http() && source.http_has_path())
    {
        let decoded;
        let addr = if install {
            decoded = Query::parse(link).1.get("url").to_owned();
            if !decoded.starts_with("data:")
                && !decoded.starts_with("http://")
                && !decoded.starts_with("https://")
            {
                return None;
            }
            &decoded
        } else {
            link
        };
        let result = if let Some(pending) = pending {
            pending.wait()
        } else {
            fetch::read_with_headers(
                p.settings,
                addr,
                Kind::Subscription,
                context,
                p.deadline,
                p.provider_ua.as_deref(),
                &p.headers,
            )
        }
        .ok()?;
        header = result.userinfo;
        download = String::from_utf8(result.bytes).ok()?;
        &download
    } else {
        link
    };
    let _timer = crate::telemetry::PARSE.start();
    let mut nodes = if mihomo {
        sce_native::parse_subscription(content).ok()?
    } else {
        if source.node || !subscription && (!link.contains("://") || link.starts_with("ssd://")) {
            return None;
        }
        sce_links::parse_with_target(
            content,
            p.target.name == "surge" && p.target.surge_version >= 6,
        )
        .ok()?
    };
    if mihomo {
        for data in &mut nodes {
            // The bridge strips user metadata and may mark generated URI
            // names. Only the explicit HTTP request can set explicit_http.
            let metadata = data.as_object_mut()?.shift_remove("_sce");
            if metadata.is_some_and(|m| m["generated_name"] == true) {
                data["_sce"] = json!({"generated_name":true});
            }
            if source.node {
                if data["type"] != "http" {
                    return None;
                }
                data["skip-cert-verify"] = json!(p.flag("scv").unwrap_or(false));
                data["_sce"] = json!({"explicit_http":true});
                data.as_object_mut()?.sort_keys();
            }
        }
    }
    if subscription && let Some(info) = userinfo::from_source(p.settings, content, header, &nodes) {
        *userinfo = info;
    }
    Some((nodes, subscription))
}

fn add_nodes(
    p: &Plan,
    batch: &mut Batch,
    filters: &Filters,
    raw: &str,
    id: i32,
    context: FetchContext,
    pending: Option<fetch::Pending>,
) -> Result<()> {
    let fail = || Reply::text(400, FAILED);
    if Instant::now() >= p.deadline {
        return Err(Reply::text(504, "Request deadline exceeded.\n"));
    }
    let raw = raw.trim().replace('"', "");
    let (tag, link) = raw
        .strip_prefix("tag:")
        .and_then(|s| s.split_once(','))
        .unwrap_or(("", &raw));
    if link == "nullnode" {
        batch.nodes.push(Node {
            data: json!({}),
            group: id,
            tag: String::new(),
        });
        return Ok(());
    }
    if link.contains('|') {
        for item in link.split('|').filter(|s| !s.is_empty()) {
            if let Err(err) = add_nodes(p, batch, filters, item, id, context, None)
                && !p.settings.skip_failed_links
            {
                return Err(err);
            }
        }
        return Ok(());
    }
    let source = if link.starts_with("node:") {
        Source::parse(link).map_err(|_| fail())?
    } else {
        Source {
            link: link.to_owned(),
            ..Default::default()
        }
    };
    let (nodes, filter) =
        parse_nodes(p, &source, context, &mut batch.userinfo, pending).ok_or_else(fail)?;
    for data in nodes {
        let mut node = Node {
            tag: data["_sce"]["group"]
                .as_str()
                .unwrap_or_default()
                .to_owned(),
            data,
            group: 0,
        };
        // The parser's own group is visible to include/exclude. The source
        // index and custom tag are applied only to the surviving nodes.
        if filter && !filters.keep(&node) {
            continue;
        }
        node.group = id;
        if !tag.is_empty() {
            node.tag = tag.to_owned();
            if !p.target.mihomo() {
                node.data["_sce"]["group"] = json!(tag);
            }
        }
        batch.nodes.push(node);
    }
    Ok(())
}

pub(super) fn sources(p: &Plan, mut pending: Option<fetch::Pending>) -> Result<Batch> {
    let s = p.settings;
    let native = p.native(&p.links);
    let remote = |source: &Source| {
        native
            && if p.target.mihomo() {
                source.remote()
            } else {
                source.native_remote()
            }
    };
    // A bad prefix on a later URL is an input error even if an earlier
    // subscription cannot be downloaded or parsed.
    for (index, source) in p.links.iter().enumerate() {
        validate_scope(source, p.target, remote(source), index + 1)?;
    }
    let stash = p.target.name == "stash";
    let mut stash_names = if stash && native {
        crate::clash::stash_provider_names(&p.links).into_iter()
    } else {
        Vec::new().into_iter()
    };
    // A request with only remote providers never filters local nodes.
    let filters = std::cell::LazyCell::new(|| Filters {
        include: p.include.iter().map(|s| Selector::new(s)).collect(),
        exclude: p.exclude.iter().map(|s| Selector::new(s)).collect(),
    });
    let mut batch = Batch::default();
    let mut names = HashSet::new();
    let mut inserted = Vec::new();
    let mut imports = imports::Imports::default();
    for context in [FetchContext::TrustedConfig, FetchContext::PublicRequest] {
        let insert = context == FetchContext::TrustedConfig;
        let links = if insert {
            if !p.q.flag("insert").or(s.enable_insert).unwrap_or(false) {
                continue;
            }
            &s.insert_url
        } else {
            p.q.get("url")
        };
        let mut next_group = if insert { -1 } else { 0 };
        for (index, raw) in links.split_terminator('|').enumerate() {
            let mut normalized;
            let mut link = raw.trim();
            if !insert {
                let source = &p.links[index];
                if remote(source) {
                    let name = if stash {
                        stash_names.next().ok_or_else(|| Reply::text(400, FAILED))?
                    } else {
                        provider_name(source, &mut names)
                    };
                    batch.providers.push(Provider {
                        name,
                        group: index as i32,
                        interval: source.interval.unwrap_or(if stash {
                            3600
                        } else {
                            s.proxy_provider_interval as u32
                        }),
                        direct: !stash
                            && source
                                .direct
                                .or(p.q.flag("provider_proxy_direct"))
                                .unwrap_or(s.proxy_provider_direct),
                        source: source.clone(),
                    });
                    continue;
                }
                if native
                    || !source.provider.is_empty()
                        && matches!(
                            p.target.name,
                            "surge" | "surfboard" | "quanx" | "loon" | "stash"
                        )
                {
                    normalized = String::new();
                    if !source.tag.is_empty() {
                        normalized.push_str("tag:");
                        normalized.push_str(&source.tag);
                        normalized.push(',');
                    }
                    if source.node {
                        normalized.push_str("node:");
                    }
                    normalized.push_str(&source.link);
                    link = &normalized;
                }
            }
            imports.visit(p, context, link, &mut |line| {
                // Client-side providers and their direct siblings keep the
                // URL item index. Server-side parsing numbers expanded lines.
                let id = if native && !insert {
                    index as i32
                } else {
                    let id = next_group;
                    next_group += if insert { -1 } else { 1 };
                    id
                };
                let result = add_nodes(p, &mut batch, &filters, line, id, context, pending.take());
                if s.skip_failed_links && result.as_ref().is_err_and(|e| e.code == 400) {
                    return Ok(());
                }
                result
            })?;
        }
        if insert {
            inserted = std::mem::take(&mut batch.nodes);
        }
    }
    if !p.headers.is_empty() && batch.providers.is_empty() && !p.q.yes("list") {
        return Err(Reply::text(
            400,
            "Invalid request: provider_headers was selected, but no proxy-provider was generated.\n无效请求：已选择 provider_headers，但没有生成 proxy-provider。",
        ));
    }
    batch.insert_count = inserted.len();
    batch.direct_count = batch.nodes.len();
    if !inserted.is_empty() && p.q.flag("prepend").unwrap_or(s.prepend_insert_url) {
        inserted.append(&mut batch.nodes);
        batch.nodes = inserted
    } else {
        batch.nodes.append(&mut inserted)
    }
    if batch.providers.is_empty() && batch.nodes.is_empty() {
        return Err(Reply::text(400, EMPTY));
    }
    Ok(batch)
}

fn script_failure(error: sce_script::Error) -> Reply {
    match error {
        sce_script::Error::Capacity => {
            Reply::text(503, "Script capacity exhausted.\n").header("retry-after", "1")
        }
        _ => Reply::text(504, "Script deadline exceeded.\n"),
    }
}

pub(super) fn finish(p: &Plan, batch: &mut Batch) -> Result<()> {
    let s = p.settings;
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
            Err(error) => return Err(script_failure(error)),
        }
    }
    let group = p.q.get("group");
    if !group.is_empty() {
        for node in &mut batch.nodes {
            node.tag = group.to_owned();
            if !p.target.mihomo() {
                node.data["_sce"]["group"] = json!(group);
            }
        }
    }
    if !p.target.mihomo() && !batch.nodes.is_empty() {
        batch.nodes.retain(|n| n.data.get("type").is_some());
        if batch.nodes.is_empty() && batch.providers.is_empty() {
            return Err(Reply::text(
                400,
                "Invalid request: none of the parsed proxy nodes can be represented by the selected output target.\n无效请求：解析到的代理节点均无法由所选输出目标表示。",
            ));
        }
    }
    crate::transform::preprocess(p, &mut batch.nodes).map_err(script_failure)
}
