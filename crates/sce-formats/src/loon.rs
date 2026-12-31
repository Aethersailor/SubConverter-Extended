use crate::{fields::*, wireguard::WireGuard};

fn quoted(s: &str) -> bool {
    !s.contains(['\\', '"', '\r', '\n'])
}
fn tls_options(x: &Proxy, line: &mut String) {
    if x.tls || x.kind == "anytls" {
        option(line, ",sni=", x.sni);
        option(line, ",tls-profile=", x.fp);
    }
    boolean_option(line, ",skip-cert-verify=", x.scv);
}

fn xray(x: &Proxy) -> Option<String> {
    let n = x.n;
    let (net, server, port, id, method) = (x.net, x.server, x.port, x.id, x.cipher);
    let security = x.meta.s("security");
    if !x.plain_transport()
        || !matches!(net, "tcp" | "ws" | "http")
        || !matches!(x.meta.s("header"), "" | "none")
        || n.flag("tls13").is_some()
        || n.flag("xudp") == Some(true)
        || ![x.host, x.sni, x.fp, x.path]
            .into_iter()
            .all(|s| !s.contains([',', '"', '\r', '\n', '\0']))
        || !x.tls && (!x.sni.is_empty() || !x.fp.is_empty() || security == "tls")
        || x.tls && security == "none"
    {
        return None;
    }
    let mut line;
    if x.kind == "trojan" {
        if !x.tls
            || x.pass.is_empty()
            || !quoted(x.pass)
            || x.alpn.len() > 1
            || !x.key.is_empty()
            || !x.sid.is_empty()
            || !n.first(&["flow", "packet-encoding"]).is_empty()
            || !matches!(security, "" | "tls")
        {
            return None;
        }
        line = format!("trojan,{server},{port},\"{}\"", x.pass);
        if net != "tcp" {
            line += &format!(",transport={net},path={},host={}", x.path, x.host)
        }
        if let Some(alpn) = x.alpn.first() {
            if !alpn_scalar(alpn) {
                return None;
            }
            option(&mut line, ",alpn=", alpn);
        }
    } else {
        if id.is_empty() || !quoted(id) || !x.alpn.is_empty() {
            return None;
        }
        if x.kind == "vmess" {
            if method.is_empty()
                || !scalar(method)
                || !n.s("packet-encoding").is_empty()
                || !matches!(security, "" | "none" | "tls")
            {
                return None;
            }
            line = format!(
                "vmess,{server},{port},{method},\"{id}\",transport={net},alterId={}",
                x.aid
            );
        } else {
            if !matches!(n.s("encryption"), "" | "none")
                || !matches!(n.s("packet-encoding"), "" | "none")
            {
                return None;
            }
            line = format!("VLESS,{server},{port},\"{id}\",transport={net}");
            if security == "reality" {
                if !x.tls
                    || net != "tcp"
                    || n.s("flow") != "xtls-rprx-vision"
                    || x.key.is_empty()
                    || x.sni.is_empty()
                    || !quoted(x.key)
                    || !scalar(x.sid)
                {
                    return None;
                }
                line += &format!(",flow=xtls-rprx-vision,public-key=\"{}\"", x.key);
                option(&mut line, ",short-id=", x.sid);
            } else if !matches!(security, "" | "none" | "tls")
                || !x.key.is_empty()
                || !n.s("flow").is_empty()
                || !x.sid.is_empty()
            {
                return None;
            }
        }
        if net != "tcp" {
            line += &format!(",path={},host={}", x.path, x.host)
        }
        boolean_option(&mut line, ",over-tls=", Some(x.tls));
    }
    tls_options(x, &mut line);
    Some(line)
}

fn hysteria2(x: &Proxy) -> Option<String> {
    let n = x.n;
    let (obfs, secret) = (n.s("obfs"), n.s("obfs-password"));
    if x.pass.is_empty()
        || !x.hy2_supported()
        || !x.alpn.is_empty()
        || !x.key.is_empty()
        || !x.meta.s("ech").is_empty()
        || n.get("up").is_some()
        || !n.first(&["ports", "hop-interval", "public-key"]).is_empty()
        || !scalar(x.fp)
        || !scalar(x.sni)
        || !x.fp.is_empty() && x.scv == Some(true)
        || !matches!(obfs, "" | "salamander")
        || obfs.is_empty() != secret.is_empty()
        || !quoted(secret)
    {
        return None;
    }
    let mut line = format!("Hysteria2,{},{},\"{}\"", x.server, x.port, x.pass);
    option(&mut line, ",sni=", x.sni);
    option(&mut line, ",tls-cert-sha256=", x.fp);
    if n.get("down").is_some() {
        line += &format!(",download-bandwidth={}", x.mbps("down").filter(|v| *v > 0)?);
    }
    if obfs == "salamander" {
        line += &format!(",salamander-password=\"{secret}\"")
    }
    boolean_option(&mut line, ",skip-cert-verify=", x.scv);
    Some(line)
}

pub(crate) fn policy(x: &Proxy) -> Option<String> {
    let n = x.n;
    let (server, port, method, user, pass) = (x.server, x.port, x.cipher, x.user, x.pass);
    if x.kind != "wireguard" && (server.is_empty() || port == 0 || !scalar(server) || !quoted(pass))
    {
        return None;
    }
    let mut out = match x.kind {
        "ss" => {
            let mut line = format!("Shadowsocks,{server},{port},{method},\"{pass}\"");
            let (plugin, opts) = x.plugin();
            if !matches!(plugin, "" | "simple-obfs" | "obfs-local") {
                return None;
            }
            option(
                &mut line,
                ",",
                &opts.replace(";obfs-host=", ",").replace("obfs=", ""),
            );
            line
        }
        "ssr" => format!(
            "ShadowsocksR,{server},{port},{method},\"{pass}\",protocol={},protocol-param={},obfs={},obfs-param={}",
            n.s("protocol"),
            n.s("protocol-param"),
            n.s("obfs"),
            n.s("obfs-param")
        ),
        "vmess" | "vless" | "trojan" => xray(x)?,
        "http" | "https" | "socks5" => {
            let socks = x.kind == "socks5";
            let mut line = format!(
                "{},{server},{port}",
                if socks {
                    "socks5"
                } else if x.tls {
                    "https"
                } else {
                    "http"
                }
            );
            if !socks || !user.is_empty() && !pass.is_empty() {
                line += &format!(",{user},\"{pass}\"");
            }
            if socks {
                boolean_option(&mut line, ",over-tls=", Some(x.tls));
            }
            if x.tls {
                option(&mut line, ",tls-name=", x.host);
                boolean_option(&mut line, ",skip-cert-verify=", x.scv);
            }
            line
        }
        "anytls" => {
            if pass.is_empty()
                || !x.alpn.is_empty()
                || !x.via.is_empty()
                || !scalar(x.sni)
                || !scalar(x.fp)
                || n.number("idle-session-check-interval").unwrap_or(30) != 30
                || n.number("idle-session-timeout").unwrap_or(30) != 30
                || n.number("min-idle-session").unwrap_or_default() != 0
                || n.flag("tls13").is_some()
            {
                return None;
            }
            let mut line = format!("AnyTLS,{server},{port},\"{pass}\"");
            tls_options(x, &mut line);
            line += ",block-quic=false";
            line
        }
        "wireguard" => WireGuard::parse(n)?.loon()?,
        "hysteria2" => hysteria2(x)?,
        _ => return None,
    };
    boolean_option(&mut out, ",fast-open=", x.tfo);
    boolean_option(&mut out, ",udp=", x.udp);
    Some(format!("{} = {out}", x.name))
}
