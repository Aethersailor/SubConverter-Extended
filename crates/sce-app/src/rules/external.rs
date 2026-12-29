use super::allowed;
use serde_yaml_ng::Value;

// Only top-level commas delimit policy fields. Logical rules may nest other
// matching expressions, and regexes may contain escaped commas or quotes.
fn validate(rule: &str, source: &str, location: &str) -> Result<(), String> {
    let invalid = |english: &str, chinese: &str| {
        format!(
            "Invalid external Clash rule from {source} ({location}): {english}.\n来自 {source}（{location}）的外部 Clash 规则无效：{chinese}。"
        )
    };
    let unbalanced = || invalid("unbalanced brackets or quotes", "括号或引号不匹配");
    let mut stack = Vec::new();
    let mut quote = None;
    let mut escaped = false;
    let mut fields = Vec::new();
    let mut start = 0;
    for (idx, ch) in rule.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        if ch == '\\' {
            escaped = true;
            continue;
        }
        if let Some(q) = quote {
            if q == ch {
                quote = None
            }
            continue;
        }
        match ch {
            '\'' | '"' => quote = Some(ch),
            '(' => stack.push(')'),
            '[' => stack.push(']'),
            '{' => stack.push('}'),
            ')' | ']' | '}' => {
                if stack.pop() != Some(ch) {
                    return Err(unbalanced());
                }
            }
            ',' if stack.is_empty() => {
                fields.push(rule[start..idx].trim());
                start = idx + 1;
            }
            _ => {}
        }
    }
    if !stack.is_empty() || escaped || quote.is_some() {
        return Err(unbalanced());
    }
    fields.push(rule[start..].trim());
    if fields.len() >= 4
        && fields
            .last()
            .is_some_and(|v| v.eq_ignore_ascii_case("no-resolve"))
    {
        fields.pop();
    }
    let kind = fields[0];
    if !allowed(kind, 6) {
        // Never reflect arbitrary lines from a private or malformed download.
        if kind.len() > 64 || !kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return Err(invalid("unknown rule type", "未知规则类型"));
        }
        return Err(invalid(
            &format!("unknown rule type '{kind}'"),
            &format!("未知规则类型 '{kind}'"),
        ));
    }
    if matches!(kind, "MATCH" | "FINAL") {
        return Err(invalid(
            &format!("{kind} rules are not allowed"),
            &format!("不允许导入 {kind} 规则"),
        ));
    }
    if fields.len() < 2 || fields[1].is_empty() {
        return Err(invalid("matching content is missing", "缺少匹配内容"));
    }
    if fields.len() < 3 {
        return Err(invalid("target policy is missing", "缺少目标策略"));
    }
    if fields.last() == Some(&"") {
        return Err(invalid("target policy is empty", "目标策略为空"));
    }
    if rule.contains(['\r', '\n', '\0']) {
        return Err(invalid("expected a single rule", "每行只允许一条规则"));
    }
    Ok(())
}

pub fn external(content: &str, source: &str) -> Result<Vec<String>, String> {
    let invalid = |english: &str, chinese: &str| {
        format!(
            "Invalid external rule source {source}: {english}.\n外部规则来源 {source} 无效：{chinese}。"
        )
    };
    if content.trim().is_empty() {
        return Err(format!(
            "External rule source {source} returned empty content.\n外部规则来源 {source} 返回了空内容。"
        ));
    }
    let mut rules = Vec::new();
    let mut add = |line: &str, location: String| -> Result<(), String> {
        let rule = line.trim();
        if !rule.is_empty() && !rule.starts_with([';', '#']) && !rule.starts_with("//") {
            validate(rule, source, &location)?;
            rules.push(rule.to_owned());
        }
        Ok(())
    };
    if let Ok(Value::Mapping(map)) = serde_yaml_ng::from_str(content) {
        if map.contains_key("payload") {
            return Err(invalid(
                "YAML payload: format is not supported; use a root rules: sequence",
                "不支持 YAML payload: 格式，请使用根节点 rules: 数组",
            ));
        }
        let items = map
            .get("rules")
            .and_then(Value::as_sequence)
            .ok_or_else(|| {
                invalid(
                    "YAML root must contain a rules: sequence",
                    "YAML 根节点必须包含 rules: 数组",
                )
            })?;
        for (index, item) in items.iter().enumerate() {
            let line = item.as_str().ok_or_else(|| {
                invalid(
                    &format!("rules[{index}] must be a string"),
                    &format!("rules[{index}] 必须是字符串"),
                )
            })?;
            add(line, format!("rules[{index}]"))?;
        }
    } else {
        for (index, line) in content.lines().enumerate() {
            add(line, format!("line {}", index + 1))?;
        }
    }
    if rules.is_empty() {
        return Err(invalid("no usable rules were found", "未找到可用规则"));
    }
    Ok(rules)
}
