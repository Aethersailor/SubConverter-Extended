/// Keep section order, stable-sort keys, and keep repeated anonymous lines in
/// insertion order. Some clients need entire sections preserved literally.
pub(crate) type Entries = Vec<(String, String)>;
#[derive(Default)]
pub(crate) struct Ini(Vec<(String, Entries)>);
const RAW: &str = "{NONAME}";

fn literal(target: &str, name: &str) -> bool {
    match target {
        "surge" | "surfboard" => matches!(
            name,
            "General"
                | "Replica"
                | "Rule"
                | "MITM"
                | "Script"
                | "Host"
                | "URL Rewrite"
                | "Header Rewrite"
        ),
        "quanx" => matches!(
            name,
            "general"
                | "dns"
                | "rewrite_remote"
                | "rewrite_local"
                | "task_local"
                | "mitm"
                | "server_remote"
        ),
        "loon" => name == "Plugin",
        _ => false,
    }
}
impl Ini {
    pub fn parse(target: &str, base: &str) -> Result<Self, String> {
        let mut result = Self::default();
        let mut raw = false;
        let mut section = None;
        for line in base.trim_start_matches('\u{feff}').lines().map(str::trim) {
            if !raw && (line.is_empty() || line.starts_with(['#', ';']) || line.starts_with("//")) {
                continue;
            }
            if let Some(title) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                if !result.items(title).is_empty() {
                    return Err("Duplicate INI section".into());
                }
                raw = literal(target, title);
                section = Some(result.section(title));
                continue;
            }
            let pair = line.split_once('=');
            if let Some(items) = section.as_deref_mut() {
                if !raw && let Some((key, val)) = pair {
                    items.push((key.trim().into(), val.trim_start().into()));
                } else {
                    items.push((RAW.into(), line.into()));
                }
            } else if pair.is_some() {
                return Err("INI item outside section".into());
            }
        }
        Ok(result)
    }
    fn section(&mut self, name: &str) -> &mut Entries {
        if let Some(i) = self.0.iter().position(|(s, _)| s == name) {
            return &mut self.0[i].1;
        }
        self.0.push((name.into(), Vec::new()));
        &mut self.0.last_mut().unwrap().1
    }
    pub fn items(&self, name: &str) -> &[(String, String)] {
        self.0
            .iter()
            .find(|(s, _)| s == name)
            .map(|(_, items)| items.as_slice())
            .unwrap_or_default()
    }
    pub fn has_section(&self, name: &str) -> bool {
        self.0.iter().any(|(s, _)| s.eq_ignore_ascii_case(name))
    }
    pub fn lines(&self, name: &str) -> impl Iterator<Item = &str> {
        self.items(name).iter().map(|(_, v)| v.as_str())
    }
    pub fn clear(&mut self, name: &str) -> Entries {
        self.0
            .iter_mut()
            .find(|(s, _)| s == name)
            .map(|(_, items)| std::mem::take(items))
            .unwrap_or_default()
    }
    pub fn set(&mut self, name: &str, key: &str, value: impl Into<String>) {
        self.section(name).push((key.into(), value.into()));
    }
    pub fn line(&mut self, name: &str, value: impl Into<String>) {
        self.set(name, RAW, value)
    }
    pub fn finish(self) -> String {
        let mut output = String::new();
        for (section, mut entries) in self.0 {
            output += &format!("[{section}]\n");
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let extra_line = entries.last().is_none_or(|(_, v)| !v.is_empty());
            for (key, value) in entries {
                if key != RAW {
                    output += &key;
                    output.push('=');
                }
                if value.contains(['\n', '\r', '\t']) {
                    output += &value
                        .replace('\n', "\\n")
                        .replace('\r', "\\r")
                        .replace('\t', "\\t");
                } else {
                    output += &value;
                }
                output.push('\n');
            }
            if extra_line {
                output.push('\n')
            }
        }
        output
    }
}
