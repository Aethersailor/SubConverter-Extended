//! JSON profiles preceding the Clash and sing-box importers.
use super::*;

pub(super) fn parse(root: &Value) -> Option<Vec<Value>> {
    let outbound = &root["outbounds"][0];
    let server = &outbound["settings"]["vnext"][0];
    if outbound.s("protocol") == "vmess" && server["users"][0].is_object() {
        return Some(vmess_outbound(outbound, server).into_iter().collect());
    }
    if entries(&root["Server"]).any(|item| {
        ["Type", "Hostname", "Port"]
            .iter()
            .all(|k| item.get(k).is_some())
    }) {
        return Some(entries(&root["Server"]).filter_map(netch_node).collect());
    }
    if root["outbounds"].is_array() || root["endpoints"].is_array() || root.get("version").is_some()
    {
        return None;
    }
    let has = |key: &str| root.get(key).is_some();
    let single = has("local_address") && has("local_port");
    if has("serverSubscribes")
        || single && !has("uiItem") && !has("vnext") && !has("proxy_apps") && !has("idInUse")
    {
        if single {
            return Some(ssr(root, true, false).into_iter().collect());
        }
        return Some(
            entries(&root["configs"])
                .filter_map(|item| ssr(item, false, false))
                .collect(),
        );
    }
    if has("uiItem") || has("vnext") {
        // subItem is subscription metadata. The exported groups depend only
        // on each node's protocol, including when this metadata is absent.
        return Some(entries(&root["vmess"]).filter_map(vmess_list).collect());
    }
    if has("proxy_apps") {
        return Some(Vec::new());
    }
    if has("idInUse") {
        return Some(entries(&root["configs"]).filter_map(sstap).collect());
    }
    if has("ModeFileNameType") {
        return Some(entries(&root["Server"]).filter_map(netch_node).collect());
    }
    None
}

fn case_member<'a>(object: &'a Value, name: &str) -> Option<&'a Value> {
    object
        .as_object()?
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, v)| v)
}

fn vmess_outbound(outbound: &Value, server: &Value) -> Option<Value> {
    let user = &server["users"][0];
    let mut n = endpoint("vmess", server.s("address"), &server.text("port"), "")?;
    xray_id(
        &mut n,
        user.s("id"),
        &user.text("alterId"),
        user.s("security"),
    );
    let stream = case_member(outbound, "streamSettings").unwrap_or(&Value::Null);
    let net = xray::network(stream.s("network"));
    let security = stream.s("security");
    let sni = if security == "tls" {
        stream["tlsSettings"].s("serverName")
    } else {
        ""
    };
    let ws = case_member(stream, "wsSettings").unwrap_or(&Value::Null);
    let tcp = case_member(stream, "tcpSettings").unwrap_or(&Value::Null);
    let header = tcp["header"].s("type");
    let request = &tcp["header"]["request"];
    let (path, headers) = if header == "http" && request.is_object() {
        (
            request["path"][0].as_str().unwrap_or(""),
            &request["headers"],
        )
    } else if net == "ws" {
        (ws.s("path"), &ws["headers"])
    } else {
        ("", &Value::Null)
    };
    xray::transport(&mut n, &net, header, headers.s("Host"), path, "");
    n["_sce"].put("edge", headers.s("Edge"));
    xray::apply_tls(&mut n, &Value::Null, security, sni);
    Some(n)
}

fn vmess_list(item: &Value) -> Option<Value> {
    let kind = match item.text("configType").as_str() {
        "1" => "vmess",
        "3" => "ss",
        "4" => "socks5",
        _ => return None,
    };
    let id = item["id"].as_str()?;
    let mut n = endpoint(
        kind,
        item.s("address"),
        &item.text("port"),
        item.s("remarks"),
    )?;
    n.put_flag("skip-cert-verify", &item.text("allowInsecure"));
    match kind {
        "vmess" => {
            xray_id(&mut n, id, &item.text("alterId"), item.s("security"));
            xray::transport(
                &mut n,
                &xray::network(item.s("network")),
                item.s("headerType"),
                item.s("requestHost"),
                item.s("path"),
                "",
            );
            xray::apply_tls(
                &mut n,
                &Value::Null,
                item.s("streamSecurity"),
                item.s("sni"),
            );
        }
        "ss" => {
            n["password"] = id.into();
            n["cipher"] = item.text("security").into();
        }
        _ => {}
    }
    Some(n)
}

fn sstap(item: &Value) -> Option<Value> {
    match item.text("type").as_str() {
        "5" => {
            let mut n = endpoint(
                "socks5",
                item.s("server"),
                &item.text("server_port"),
                item.s("remarks"),
            )?;
            n["_sce"].put("group", item.s("group"));
            copy_text(&mut n, item, &["username", "password"]);
            Some(n)
        }
        "6" => ssr(item, false, true),
        _ => None,
    }
}

fn ssr(item: &Value, single: bool, tap: bool) -> Option<Value> {
    let method = item.s("method");
    let protocol = item.s("protocol");
    let obfs = item.s("obfs");
    let plain = ss_cipher(method)
        && (single && matches!(protocol, "" | "origin") && matches!(obfs, "" | "plain")
            || tap && protocol == "origin" && obfs == "plain");
    let kind = if plain { "ss" } else { "ssr" };
    let remarks = if single { "" } else { item.s("remarks") };
    let mut n = endpoint(kind, item.s("server"), &item.text("server_port"), remarks)?;
    let password = item.text("password");
    if password.is_empty()
        || method.is_empty()
        || ![&password, method, protocol, obfs].into_iter().all(clean)
    {
        return None;
    }
    n["password"] = password.into();
    n["cipher"] = method.into();
    if !single {
        if !clean(item.s("group")) {
            return None;
        }
        n["_sce"].put("group", item.s("group"));
    }
    if !plain {
        if single && (obfs.is_empty() || protocol.is_empty()) {
            return None;
        }
        n.put("protocol", protocol);
        n.put("obfs", obfs);
        for field in ["protocol", "obfs"] {
            let key = if single {
                format!("{field}_param")
            } else {
                format!("{field}param")
            };
            let value = item.text(&key);
            if !clean(&value) {
                return None;
            }
            n.put(&format!("{field}-param"), &value);
        }
    } else if single {
        if !clean(item.s("plugin")) || !clean(item.s("plugin_opts")) {
            return None;
        }
        add_plugin(&mut n, item.s("plugin"), item.s("plugin_opts"));
    }
    Some(n)
}
