use crate::{
    convert,
    fetch::{self, Kind},
    logging::{Level, write},
};
use sce_config::{Document, FetchContext, Settings};
use sce_core::Query;
use std::{
    fs,
    io::Write,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn arguments(doc: &Document, name: &str) -> Query {
    Query(
        doc.entries
            .iter()
            .filter(|item| item.section == name && item.key != "path" && item.key != "token")
            .map(|item| (item.key.clone(), item.value.clone()))
            .collect(),
    )
}

fn profiles(settings: &Settings, input: &str) -> Result<Query> {
    let mut args = Query::default();
    for (index, path) in input.split('|').enumerate() {
        let doc = settings
            .resolve_local(path, FetchContext::TrustedConfig)
            .ok()
            .and_then(|path| fs::read_to_string(path).ok())
            .and_then(|data| Document::parse_generator(&data).ok());
        let Some(doc) = doc.filter(|d| d.has_section("Profile")) else {
            if index == 0 {
                return Err("无法加载首个配置档".into());
            }
            write(
                Level::Warn,
                &format!("无法读取第 {} 个生成配置档，已跳过", index + 1),
            );
            continue;
        };
        if index == 0 {
            args = arguments(&doc, "Profile");
            if args.0.is_empty() {
                return Err("首个配置档为空".into());
            }
            continue;
        }
        if let Some(url) = doc.get("Profile", "url").filter(|s| !s.is_empty()) {
            if let Some((_, v)) = args.0.iter_mut().find(|(k, _)| k == "url") {
                if !v.is_empty() {
                    v.push('|')
                }
                v.push_str(url);
            } else {
                args.0.push(("url".into(), url.into()))
            }
        }
    }
    Ok(args)
}

// Only display recognized numeric fields. A subscription may supply unrelated
// (or secret) text in the same header.
fn userinfo(header: &str) -> String {
    let field = |key: &str| {
        header
            .rsplit(';')
            .filter_map(|v| v.split_once('='))
            .find(|(k, _)| k.trim() == key)
            .and_then(|(_, v)| v.trim().parse::<u64>().ok())
            .unwrap_or_default()
    };
    let bytes = |value: u64| {
        if value == 0 {
            return "N/A".to_owned();
        }
        let mut amount = value as f64;
        let mut unit = " B";
        for next in ["KB", "MB", "GB", "TB", "PB"] {
            if amount <= 1024.0 {
                break;
            }
            amount /= 1024.0;
            unit = next;
        }
        format!("{amount:.2} {unit}")
    };
    let used = field("upload").saturating_add(field("download"));
    let total = field("total");
    let expires = i64::try_from(field("expire"))
        .ok()
        .filter(|n| *n != 0)
        .and_then(|v| chrono::DateTime::from_timestamp(v, 0))
        .map(|v| {
            v.with_timezone(&chrono::Local)
                .format("%Y-%m-%d %H:%M")
                .to_string()
        });
    if used == 0 && total == 0 && expires.is_none() {
        return "不可用".to_owned();
    }
    format!(
        "已用流量：{} 总流量：{} 到期时间：{}",
        bytes(used),
        bytes(total),
        expires.as_deref().unwrap_or("N/A")
    )
}

fn generate(settings: &Settings, doc: &Document, name: &str) -> Result<Option<String>> {
    let mut info = None;
    let path = settings.root.join(
        doc.get(name, "path")
            .filter(|s| !s.is_empty())
            .ok_or("缺少输出路径")?,
    );
    let deadline = Instant::now() + Duration::from_millis(settings.request_deadline_ms);
    let profile = doc.get(name, "profile");
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().ok_or("invalid output location")?)?;
    if profile.is_none() && doc.boolean(name, "direct", false)? {
        let address = doc.get(name, "url").ok_or("缺少下载地址")?;
        let data = fetch::read(
            settings,
            address,
            Kind::Subscription,
            FetchContext::TrustedConfig,
            deadline,
            None,
        )?;
        if data.bytes.is_empty() {
            return Err("下载失败，保留原文件".into());
        }
        file.write_all(b"\xef\xbb\xbf")?;
        file.write_all(&data.bytes)?;
    } else {
        let mut args = if let Some(paths) = profile {
            profiles(settings, paths)?
        } else {
            arguments(doc, name)
        };
        args.0.push(("expand".to_owned(), "true".to_owned()));
        let response = convert::subscription(
            settings,
            &args,
            &Default::default(),
            false,
            deadline,
            None,
            false,
        );
        if response.code != 200 {
            return Err(format!("转换失败，HTTP {}", response.code).into());
        }
        info = response
            .headers
            .get("subscription-userinfo")
            .and_then(|h| h.to_str().ok())
            .map(userinfo);
        file.write_all(&response.body)?;
    }
    file.as_file().sync_all()?;
    file.persist(&path)?;
    #[cfg(unix)]
    if fs::File::open(path.parent().unwrap())
        .and_then(|d| d.sync_all())
        .is_err()
    {
        crate::log("ARTIFACT_WRITE_VISIBLE durability=unconfirmed");
    }
    Ok(info)
}

pub fn run(settings: &Settings, selection: Option<&str>) -> i32 {
    let path = settings.root.join("generate.ini");
    write(Level::Info, "正在读取生成器配置...");
    let Some(data) = fs::read_to_string(&path).ok().filter(|s| !s.is_empty()) else {
        write(Level::Error, "未找到生成器配置，或配置为空！");
        return -1;
    };
    let Ok(doc) = Document::parse_generator(&data) else {
        write(Level::Error, "GENERATOR_CONFIG_PARSE_FAILED");
        return -2;
    };
    let mut names = Vec::new();
    if let Some(selection) = selection.filter(|s| !s.is_empty()) {
        for name in selection.split(',').map(str::trim) {
            if !doc.has_section(name) {
                write(Level::Error, &format!("生成器设置中未找到生成项 {name:?}"));
                return -3;
            }
            names.push(name)
        }
    } else {
        names.extend(doc.section_names());
    }
    let mut status = 0;
    for name in names {
        write(Level::Info, &format!("正在生成生成项 {name:?}"));
        match generate(settings, &doc, name) {
            Ok(info) => {
                if let Some(info) = info {
                    write(Level::Info, &format!("生成项 {name:?} 的用户信息：{info}"));
                }
                if doc.get(name, "profile").is_some()
                    || !doc.boolean(name, "direct", false).unwrap_or(false)
                {
                    write(Level::Info, &format!("生成项 {name:?} 生成成功！"));
                }
            }
            Err(err) => {
                write(
                    Level::Error,
                    &format!("ARTIFACT_GENERATION_FAILED 生成项 {name:?} 失败，{err}"),
                );
                status = -1;
            }
        }
    }
    if status == 0 {
        write(Level::Info, "所有生成项已生成，正在退出...");
    } else {
        write(Level::Error, "存在失败的生成项，正在以失败状态退出...");
    }
    status
}
