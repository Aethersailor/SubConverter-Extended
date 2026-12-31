use super::*;

pub(super) struct PreparedRules<'a> {
    plan: rules::RulePlan,
    sources: Vec<(usize, &'a str, rules::Source<'a>)>,
}

impl PreparedRules<'_> {
    // Only inline rules and native client resources are independent of
    // downloads, local file contents and the preload snapshot.
    pub(super) fn native_clash(&self) -> bool {
        self.sources.iter().all(|(_, _, source)| {
            source.typed.starts_with("[]") || source.remote() && source.format.behavior().is_some()
        })
    }
}

// Validate external insertions and configured local paths before processing
// subscriptions. Ordinary providers still defer downloading until needed.
pub(super) fn prepare_rules<'a>(p: &'a Plan) -> Result<PreparedRules<'a>> {
    let s = p.settings;
    let ext = p.ext.as_ref();
    let mut out = rules::RulePlan::default();
    if let Some(c) = ext
        && !(c.rule_prepend_sources.is_empty() && c.rule_append_sources.is_empty())
    {
        let limit = s.max_allowed_rulesets;
        if limit != 0 && c.rule_prepend_sources.len() + c.rule_append_sources.len() > limit {
            return Err(Reply::text(
                400,
                format!(
                    "Invalid request: ruleprepend and ruleappend contain more sources than max_allowed_rulesets ({limit}).\n无效请求：ruleprepend 与 ruleappend 的来源总数超过 max_allowed_rulesets 限制（{limit}）。"
                ),
            ));
        }
        if p.target.name != "clash" {
            return Err(Reply::text(
                400,
                "Invalid request: ruleprepend and ruleappend are supported only for target=clash.\n无效请求：ruleprepend 与 ruleappend 第一版仅支持 target=clash。",
            ));
        }
        for key in ["list", "script"] {
            if p.q.yes(key) {
                return Err(Reply::text(
                    400,
                    format!(
                        "Invalid request: ruleprepend and ruleappend do not support {key}=true.\n无效请求：ruleprepend 与 ruleappend 不支持 {key}=true。"
                    ),
                ));
            }
        }
        for (name, entries, dest) in [
            ("ruleprepend", &c.rule_prepend_sources, &mut out.prepend),
            ("ruleappend", &c.rule_append_sources, &mut out.append),
        ] {
            for (index, addr) in entries.iter().enumerate() {
                let source = format!("{name} source #{}", index + 1);
                dest.extend(external_rules(p, addr, c.context, &source)?);
            }
        }
    }
    let mut sources = Vec::new();
    if p.rule_gen && !p.q.yes("list") && !p.target.simple() {
        let custom = ext.filter(|e| !e.rulesets.is_empty());
        let (conf, ctx) = custom.map_or((&s.rulesets, FetchContext::TrustedConfig), |e| {
            (&e.rulesets, e.context)
        });
        sources.reserve(conf.len());
        let cached = rules::preloaded(s, conf, ctx);
        for (index, entry) in conf.iter().enumerate() {
            let Some((group, item)) = entry.split_once(',') else {
                continue;
            };
            let mut source = rules::Source::new(item.trim(), ctx);
            if !source.typed.starts_with("[]") {
                if source.local()
                    && !s
                        .resolve_local(source.addr, ctx)
                        .is_ok_and(|file| file.is_file() && std::fs::File::open(file).is_ok())
                {
                    return Err(local_error(p, index + 1));
                }
                source.preloaded = cached
                    .as_ref()
                    .and_then(|entries| entries.get(index))
                    .cloned();
            }
            sources.push((index + 1, group, source));
        }
    }
    Ok(PreparedRules { plan: out, sources })
}

pub(super) fn assemble_rules(p: &Plan, prepared: PreparedRules) -> Result<rules::RulePlan> {
    let s = p.settings;
    let mut out = prepared.plan;
    let limit = s.max_allowed_rules;
    let stash = p.target.name == "stash";
    let script = p.target.mihomo() && p.q.yes("script") && !p.q.yes("expand");
    let window = rules::parallelism(s, prepared.sources.len());
    let mut scheduled = 0;
    for (index, (number, group, source)) in prepared.sources.iter().enumerate() {
        let group = *group;
        let inline = source.typed.starts_with("[]");
        // Script mode limits provider groups. Inline GEOIP and the fallback
        // policy still apply after the final provider.
        if script && !inline && limit != 0 && out.script_groups.len() >= limit {
            continue;
        }
        if !script
            && limit != 0
            && (out.generated.len() > limit
                || !stash && (out.generated.len() == limit || out.singbox.generated() >= limit))
        {
            break;
        }
        // Schedule transfers in source order, then consume each result only
        // when its original line is reached. Never prefetch client providers.
        if window > 1 {
            let used = if script {
                out.script_groups.len()
            } else {
                out.generated.len().max(out.singbox.generated())
            };
            let remaining = if limit == 0 {
                window
            } else {
                limit.saturating_sub(used).min(window)
            };
            let end = (index + remaining).min(prepared.sources.len());
            scheduled = scheduled.max(index);
            while scheduled < end {
                let (_, group, next) = &prepared.sources[scheduled];
                if crate::rule_provider::needs_download(p, group, next)
                    && !next.prefetch(s, p.deadline)
                {
                    // Retry this source first when consuming an earlier
                    // result releases its slot. Later sources must not jump it.
                    break;
                }
                scheduled += 1;
            }
        }
        if !inline
            && crate::rule_provider::plan(p, &mut out, group, source)
                .map_err(|e| Reply::text(400, e))?
        {
            continue;
        }
        let lines = match source.load(s, p.target, p.deadline) {
            Ok(lines) => lines,
            Err("fetch failed" | "failed response") if source.remote() => {
                if stash {
                    Vec::new()
                } else {
                    continue;
                }
            }
            Err("no supported Stash rules") => {
                return Err(Reply::text(
                    400,
                    "Invalid request: a Stash ruleset did not contain any supported rules.\n无效请求：Stash 规则集不包含任何受支持的规则。",
                ));
            }
            Err("cannot read source" | "local file outside scope") => {
                return Err(local_error(p, *number));
            }
            Err(e) => {
                return Err(Reply::text(
                    400,
                    format!("Cannot convert ruleset / 无法转换规则集：[{group}] {e}"),
                ));
            }
        };
        if stash && lines.is_empty() {
            return Err(Reply::text(
                400,
                "Invalid request: a Stash ruleset could not be fetched or was empty.\n无效请求：Stash 规则集获取失败或内容为空。",
            ));
        }
        if p.target.name == "singbox" {
            let entries = lines
                .iter()
                .map(String::as_str)
                .filter(|line| inline || !line.starts_with("[]"));
            out.singbox.append(group, entries, limit);
            continue;
        }
        for line in lines {
            if !script && !stash && limit != 0 && out.generated.len() >= limit {
                break;
            }
            if !inline && !stash && line.starts_with("[]") {
                continue;
            }
            let rule = if stash {
                clash::stash_rule(&line, group, source.no_resolve)
                    .map_err(|e| Reply::text(400, e))?
            } else if p.target.mihomo() {
                let kind = line.split(',').next().unwrap_or_default();
                if !inline && !rules::exportable(kind, 6) {
                    continue;
                }
                if script && inline && !matches!(kind, "MATCH" | "FINAL" | "GEOIP") {
                    continue;
                }
                clash_rule(
                    &line,
                    group,
                    source.no_resolve && source.format == rules::Format::IpCidr,
                )
            } else {
                let kind = line.split(',').next().unwrap_or_default();
                if !inline
                    && !sce_formats::ini_source_supported(
                        p.target,
                        kind,
                        source.format == rules::Format::Classical,
                    )
                {
                    continue;
                }
                ini_rule(&line, group, p.target, inline, source.format)
            };
            out.generated.push(rule);
            // Stash validates the final count against the selected base.
            if stash && limit != 0 && out.generated.len() > limit {
                return Ok(out);
            }
        }
    }
    Ok(out)
}

fn external_rules(p: &Plan, addr: &str, ctx: FetchContext, source: &str) -> Result<Vec<String>> {
    if !addr.split_once("://").is_some_and(|(scheme, _)| {
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
    }) {
        return Err(Reply::text(
            400,
            format!(
                "Invalid external rule source {source}: only remote HTTP(S) URLs are supported; local paths and data URLs are not allowed.\n外部规则来源 {source} 无效：仅支持远程 HTTP(S) URL，不允许本地路径或 data URL。"
            ),
        ));
    }
    let headers = BTreeMap::from([
        (
            "Cache-Control".into(),
            "no-cache, no-store, max-age=0".into(),
        ),
        ("Pragma".into(), "no-cache".into()),
    ]);
    let text = match fetch::read_with_headers(
        p.settings,
        addr,
        Kind::ExternalRules,
        ctx,
        p.deadline,
        None,
        &headers,
    )
    .and_then(|v| v.text())
    {
        Ok(text) if !text.is_empty() => text,
        Ok(_) | Err("fetch failed" | "failed response") => return Ok(Vec::new()),
        Err(_) => {
            return Err(Reply::text(
                400,
                format!("Invalid external rule source {source}.\n外部规则来源 {source} 无效。"),
            ));
        }
    };
    rules::external(&text, source).map_err(|e| Reply::text(400, e))
}

fn local_error(p: &Plan, index: usize) -> Reply {
    Reply::text(
        if !p.q.get("config").is_empty() {
            400
        } else {
            500
        },
        format!(
            "Local ruleset source #{index} is missing, unreadable, or outside the allowed local directories. Check the file path and base_path; no partial configuration was generated.\n本地规则集来源 #{index} 不存在、不可读或超出允许的本地目录。请检查文件路径和 base_path；本次未生成不完整的配置。"
        ),
    )
}

// Logical rules and regular expressions can contain arbitrary commas. Simple
// rules have exactly one operand, then the inserted policy and optional flag.
fn clash_rule(line: &str, group: &str, no_resolve: bool) -> String {
    let line = line.trim();
    let mut fields = line.split_terminator(',');
    let kind = fields.next().unwrap_or_default();
    let key = kind.trim().to_ascii_uppercase();
    match key.as_str() {
        "FINAL" | "MATCH" => return format!("MATCH,{group}"),
        "AND" | "OR" | "NOT" | "SUB-RULE" | "DOMAIN-REGEX" | "PROCESS-NAME-REGEX"
        | "PROCESS-PATH-REGEX" => return format!("{line},{group}"),
        _ => {}
    }
    let Some(value) = fields.next() else {
        return format!("{line},{group}");
    };
    let mut rule = format!("{kind},{value},{group}");
    if let Some(option) = fields.next() {
        rule.push(',');
        rule.push_str(option.trim());
    } else if no_resolve && matches!(key.as_str(), "IP-CIDR" | "IP-CIDR6") {
        rule.push_str(",no-resolve");
    }
    rule
}

fn ini_rule(
    line: &str,
    group: &str,
    target: Target,
    inline: bool,
    format: rules::Format,
) -> String {
    let mut fields = line.split(',');
    let kind = fields.next().unwrap_or_default();
    let quantumult = matches!(target.name, "quan" | "quanx");
    let rule = if inline && line == "MATCH" {
        format!("FINAL,{group}")
    } else if target.name == "surge"
        && target.surge_version > 2
        && format == rules::Format::Classical
        && matches!(kind, "AND" | "OR" | "NOT" | "URL-REGEX")
    {
        format!("{line},{group}")
    } else if !quantumult && matches!(kind, "AND" | "OR" | "NOT") {
        line.to_owned()
    } else {
        let mut rule = match fields.next() {
            Some(value) => format!("{kind},{value},{group}"),
            None => format!("{kind},{group}"),
        };
        if let Some(option) = fields.next().filter(|s| !quantumult || *s == "no-resolve") {
            rule.push(',');
            rule.push_str(option);
        }
        rule
    };
    // The renderer must bypass the file-type filter for user-supplied []
    // rules, in particular Quantumult's literal IP-CIDR6 spelling.
    if inline { format!("[]{rule}") } else { rule }
}
