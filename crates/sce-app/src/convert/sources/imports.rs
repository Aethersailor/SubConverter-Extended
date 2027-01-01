use super::*;
use std::{collections::HashMap, sync::Arc};

const UNRESOLVED: &str = "Invalid request: an imported subscription source could not be resolved.\n无效请求：无法解析导入的订阅来源。";
const MISSING_PATH: &str =
    "Invalid request: missing subscription import path.\n无效请求：订阅导入路径不能为空。";
const TOO_MANY: &str = "Invalid request: subscription import fan-out exceeds the configured resource limit.\n无效请求：订阅导入扇出数量超过配置的资源限制。";
const TOO_DEEP: &str = "Invalid request: nested subscription imports exceed the supported resolution depth.\n无效请求：订阅导入嵌套超过支持的解析深度。";

// Imported subscription lists use configuration fetch policy. Expanded
// subscriptions keep the original trust context even for a local list.
#[derive(Default)]
pub(super) struct Imports {
    cache: HashMap<(FetchContext, String), Arc<str>>,
    active: Vec<String>,
}

impl Imports {
    pub(super) fn visit(
        &mut self,
        plan: &Plan,
        context: FetchContext,
        raw: &str,
        add: &mut impl FnMut(&str) -> Result<()>,
    ) -> Result<()> {
        let settings = plan.settings;
        if !raw.contains("!!import:") {
            return add(raw);
        }
        // The original list reader uses the first colon, including tagged entries.
        let (_, path) = raw
            .split_once(':')
            .ok_or_else(|| Reply::text(400, FAILED))?;
        let load = || {
            fetch::read(settings, path, Kind::Config, context, plan.deadline, None)
                .and_then(fetch::Fetched::text)
                .ok()
                .filter(|s| !s.is_empty())
        };
        // The synchronous path expands one level and recognizes comments
        // only in column one. A repeated import is another configuration read.
        if settings.resource_control != "force_max" {
            let Some(text) = load() else {
                return if settings.skip_failed_links {
                    Ok(())
                } else {
                    Err(Reply::text(400, FAILED))
                };
            };
            let delimiter = if text.contains('\n') { '\n' } else { '\r' };
            for line in text
                .split(delimiter)
                .map(|s| s.trim_end_matches('\r'))
                .filter(|s| is_item(s))
            {
                add(line)?;
            }
            return Ok(());
        }
        if path.is_empty() {
            return Err(Reply::text(400, MISSING_PATH));
        }
        if self.active.iter().any(|s| s == path) {
            return if settings.skip_failed_links {
                Ok(())
            } else {
                Err(Reply::text(400, FAILED))
            };
        }
        if self.active.len() > 8 {
            return Err(Reply::text(400, TOO_DEEP));
        }
        if Instant::now() >= plan.deadline {
            return Err(Reply::text(504, "Request deadline exceeded.\n"));
        }
        let key = (context, path.to_owned());
        let text = if let Some(cached) = self.cache.get(&key) {
            Arc::clone(cached)
        } else {
            let limit = settings.max_allowed_rulesets;
            if limit != 0 && self.cache.len() >= limit {
                return Err(Reply::text(400, TOO_MANY));
            }
            let text = Arc::<str>::from(load().ok_or_else(|| Reply::text(400, UNRESOLVED))?);
            self.cache.insert(key, Arc::clone(&text));
            text
        };
        self.active.push(path.to_owned());
        for line in text
            .split(['\r', '\n'])
            .map(str::trim)
            .filter(|s| is_item(s))
        {
            self.visit(plan, context, line, add)?;
        }
        self.active.pop();
        Ok(())
    }
}

fn is_item(line: &str) -> bool {
    !line.is_empty() && !line.starts_with([';', '#']) && !line.starts_with("//")
}
