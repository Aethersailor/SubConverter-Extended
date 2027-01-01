use crate::fields::*;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use sce_core::encode;
use std::fmt::Write;

fn url64(s: &str) -> String {
    URL_SAFE_NO_PAD.encode(s)
}
fn ss_link(x: &Proxy, details: bool) -> String {
    let user = if x.cipher.starts_with("2022-") {
        format!("{}:{}", encode(x.cipher), encode(x.pass))
    } else {
        url64(&format!("{}:{}", x.cipher, x.pass))
    };
    let mut link = format!("ss://{user}@{}", x.endpoint());
    if details {
        let (plugin, opts) = x.plugin();
        let mut params = vec![];
        if !plugin.is_empty() {
            let value = if opts.is_empty() {
                plugin.into()
            } else {
                format!("{plugin};{opts}")
            };
            params.push(format!("plugin={}", encode(&value)));
        }
        if !x.group().is_empty() {
            params.push(format!("group={}", url64(x.group())));
        }
        if !params.is_empty() {
            link += "/?";
            link += &params.join("&");
        }
        if !x.name.is_empty() {
            link.push('#');
            link += &encode(x.name);
        }
    }
    link
}

pub(crate) fn mellow(x: &Proxy) -> Option<String> {
    let (name, server, port, user, pass) = (x.name, x.server, x.port, x.user, x.pass);
    match x.kind {
        "ss" if x.plugin().0.is_empty() && !name.contains(',') => {
            Some(format!("{name}, ss, {}", ss_link(x, false)))
        }
        "socks5" | "http"
            if !x.tls && ![name, server, user, pass].iter().any(|s| s.contains(',')) =>
        {
            Some(format!(
                "{name}, builtin, {}, address={server}, port={port}, user={user}, pass={pass}",
                if x.kind == "socks5" { "socks" } else { "http" }
            ))
        }
        "vmess" => {
            let mut out = format!(
                "{name}, vmess1, vmess1://{}@{server}:{port}{}?network={}",
                x.id, x.path, x.net
            );
            match x.net {
                "ws" => out += &format!("&ws.host={}", encode(x.host)),
                "http" => option(&mut out, "&http.host=", &encode(x.host)),
                "quic" if !x.meta.s("quic-security").is_empty() => {
                    out += &format!(
                        "&quic.security={}&quic.key={}",
                        x.meta.s("quic-security"),
                        x.meta.s("quic-secret")
                    )
                }
                _ => {}
            }
            boolean_option(&mut out, "&tls=", Some(x.tls));
            if x.tls {
                option(&mut out, "&tls.servername=", &encode(x.host));
            }
            boolean_option(&mut out, "&tls.allowinsecure=", x.scv);
            boolean_option(&mut out, "&sockopt.tcpfastopen=", x.tfo);
            Some(out)
        }
        _ => None,
    }
}

fn method<'a>(x: &Proxy<'a>) -> &'a str {
    if x.kind == "vmess" && x.cipher == "auto" {
        "chacha20-ietf-poly1305"
    } else {
        x.cipher
    }
}

pub(crate) fn quan(x: &Proxy, list: bool) -> Option<String> {
    let n = x.n;
    let (name, server, port, user, pass, cipher, group) = (
        x.name,
        x.server,
        x.port,
        x.user,
        x.pass,
        method(x),
        x.group(),
    );
    let mut scheme = "vmess";
    let mut line = match x.kind {
        "ss" if list => return Some(ss_link(x, true)),
        "ssr" if list => {
            let payload = format!(
                "{}:{}:{cipher}:{}:{}/?group={}&remarks={}&obfsparam={}&protoparam={}",
                x.endpoint(),
                n.s("protocol"),
                n.s("obfs"),
                url64(pass),
                url64(group),
                url64(name),
                url64(n.s("obfs-param")),
                url64(n.s("protocol-param"))
            );
            return Some(format!("ssr://{}", url64(&payload)));
        }
        "ss" => {
            let mut line = format!(
                "{name} = shadowsocks, {server}, {port}, {cipher}, \"{pass}\", group={group}"
            );
            let (plugin, options) = x.plugin();
            if plugin == "obfs-local" {
                option(&mut line, ", ", &options.replace(';', ", "));
            }
            return Some(line);
        }
        "ssr" => {
            let mut line = format!(
                "{name} = shadowsocksr, {server}, {port}, {cipher}, \"{pass}\", group={group}, protocol={}, obfs={}",
                n.s("protocol"),
                n.s("obfs")
            );
            option(&mut line, ", protocol_param=", n.s("protocol-param"));
            option(&mut line, ", obfs_param=", n.s("obfs-param"));
            return Some(line);
        }
        "vmess" => format!(
            "{name} = vmess, {server}, {port}, {cipher}, \"{}\", group={group}",
            x.id
        ),
        "socks5" | "http" | "https" => {
            scheme = if x.kind == "socks5" { "socks" } else { "http" };
            let mut line = format!(
                "{name} = {scheme}, upstream-proxy-address={server}, upstream-proxy-port={port}, group={group}"
            );
            if !user.is_empty() && !pass.is_empty() {
                line += &format!(
                    ", upstream-proxy-auth=true, upstream-proxy-username={user}, upstream-proxy-password={pass}"
                );
            } else {
                line += ", upstream-proxy-auth=false";
            }
            line
        }
        _ => return None,
    };
    if x.tls {
        line += ", over-tls=true";
        if !x.host.is_empty() || x.kind == "vmess" {
            line += &format!(", tls-host={}", x.host);
        }
        if let Some(skip) = x.scv {
            line += if skip {
                ", certificate=0"
            } else {
                ", certificate=1"
            };
        }
    }
    if x.kind == "vmess" && x.net == "ws" {
        line += &format!(
            ", obfs=ws, obfs-path=\"{}\", obfs-header=\"Host: {}",
            x.path, x.host
        );
        option(&mut line, "[Rr][Nn]Edge: ", x.edge);
        line.push('"');
    }
    Some(if list {
        format!("{scheme}://{}", url64(&line))
    } else {
        line
    })
}

fn xray(x: &Proxy, verify: &mut bool, force_tcp: &mut bool) -> Option<String> {
    let reality = x.meta.s("security") == "reality" || !x.key.is_empty();
    let n = x.n;
    let tls = reality || x.tls || x.kind == "anytls";
    let vision = n.s("flow") == "xtls-rprx-vision";
    let header = x.meta.s("header");
    let plain = matches!(header, "" | "none");
    let trojan = x.kind == "trojan";
    if !x.plain_transport()
        || !matches!(n.s("packet-encoding"), "" | "none")
        || !matches!(x.net, "tcp" | "ws")
        || !reality && !x.sid.is_empty()
        || ![x.host, x.path, x.sni].into_iter().all(scalar)
        || !matches!(x.meta.s("security"), "" | "tls" | "reality" | "none")
        || x.meta.s("security") == "none" && tls
    {
        return None;
    }
    let mut line = format!("{} = {}", x.kind, x.endpoint());
    if x.kind == "vless" {
        if !matches!(n.s("encryption"), "" | "none")
            || !n.s("flow").is_empty() && !vision
            || vision && (!reality || x.net != "tcp" || !plain)
        {
            return None;
        }
    } else if !n.first(&["flow", "encryption"]).is_empty() {
        return None;
    }
    if trojan || x.kind == "anytls" {
        if !plain
            || !tls
            || x.pass.is_empty()
            || !scalar(x.pass)
            || x.kind == "anytls" && (x.net != "tcp" || !x.path.is_empty())
        {
            return None;
        }
        option(&mut line, ", password=", x.pass);
    } else {
        let cipher = if x.kind == "vless" { "none" } else { method(x) };
        if cipher.is_empty() || x.id.is_empty() || !scalar(cipher) || !scalar(x.id) {
            return None;
        }
        line += &format!(", method={cipher}, password={}", x.id);
        if x.kind == "vmess" && x.aid != 0 {
            line += ", aead=false";
        }
    }
    if x.net == "tcp" {
        if header == "http" && !tls {
            line += ", obfs=http";
            option(&mut line, ", obfs-host=", x.host);
            option(&mut line, ", obfs-uri=", x.path);
        } else if !plain || reality && x.sni.is_empty() {
            return None;
        } else if tls {
            if trojan || x.kind == "anytls" {
                line += ", over-tls=true";
                option(&mut line, ", tls-host=", x.sni);
            } else {
                line += ", obfs=over-tls";
                option(&mut line, ", obfs-host=", x.sni);
            }
        }
    } else {
        if !plain {
            return None;
        }
        if tls {
            let host = or(x.host, x.server);
            if !host.eq_ignore_ascii_case(or(x.sni, x.server)) {
                return None;
            }
            line += ", obfs=wss";
            option(&mut line, ", obfs-host=", host);
        } else {
            line += ", obfs=ws";
            option(&mut line, ", obfs-host=", x.host);
        }
        option(&mut line, ", obfs-uri=", x.path);
    }
    if reality {
        if !valid_reality(x.key, x.sid) {
            return None;
        }
        option(&mut line, ", reality-base64-pubkey=", x.key);
        option(&mut line, ", reality-hex-shortid=", x.sid);
        if vision {
            line += ", vless-flow=xtls-rprx-vision";
        }
        *force_tcp = true;
    } else if tls {
        let mut hex = String::new();
        for value in &x.alpn {
            if value.is_empty() || value.len() > 255 || hex.len() / 2 + 1 + value.len() > 65535 {
                return None;
            }
            let _ = write!(hex, "{:02x}", value.len());
            for byte in value.bytes() {
                let _ = write!(hex, "{byte:02x}");
            }
        }
        option(&mut line, ", tls-alpn=", &hex);
        *verify = true;
    } else if !x.alpn.is_empty() {
        return None;
    }
    Some(line)
}

pub(crate) fn quanx(x: &Proxy) -> Option<String> {
    let n = x.n;
    let (endpoint, method, user, password) = (x.endpoint(), x.cipher, x.user, x.pass);
    if x.port == 0
        || x.server.is_empty()
        || ![x.server, x.name]
            .into_iter()
            .all(|s| s.trim() == s && !s.contains(',') && !s.chars().any(char::is_control))
    {
        return None;
    }
    let mut verify = false;
    let mut disable_tfo = false;
    let mut line = match x.kind {
        "trojan" | "vmess" | "vless" | "anytls" => xray(x, &mut verify, &mut disable_tfo)?,
        "ss" | "ssr" => {
            let mut line =
                format!("shadowsocks = {endpoint}, method={method}, password={password}");
            if x.kind == "ssr" {
                line += &format!(", ssr-protocol={}", n.s("protocol"));
                option(&mut line, ", ssr-protocol-param=", n.s("protocol-param"));
                line += &format!(", obfs={}", n.s("obfs"));
                option(&mut line, ", obfs-host=", n.s("obfs-param"));
            } else {
                let (plugin, opts) = x.plugin();
                match plugin {
                    "" => {}
                    "obfs-local" | "simple-obfs" => {
                        option(&mut line, ", ", &opts.replace(';', ", "))
                    }
                    "v2ray-plugin" => {
                        let value = |name: &str| {
                            opts.split(';')
                                .filter_map(|p| p.split_once('='))
                                .find(|(k, _)| *k == name)
                                .map_or("", |(_, s)| s)
                        };
                        let ws = value("mode") == "websocket";
                        let tls = opts.contains("tls");
                        if ws && tls {
                            boolean_option(&mut line, ", tls13=", x.tls13);
                        }
                        line += if !ws {
                            ", obfs="
                        } else if tls {
                            ", obfs=wss"
                        } else {
                            ", obfs=ws"
                        };
                        option(&mut line, ", obfs-host=", value("host"));
                        option(&mut line, ", obfs-uri=", value("path"));
                    }
                    _ => return None,
                }
            }
            line
        }
        "http" | "https" | "socks5" => {
            let socks = x.kind == "socks5";
            let mut line = format!("{} = {endpoint}", if socks { "socks5" } else { "http" });
            if !socks || !user.is_empty() && !password.is_empty() {
                line += &format!(
                    ", username={}, password={}, over-tls={}",
                    or(user, "none"),
                    or(password, "none"),
                    x.tls
                );
                if x.tls {
                    verify = true;
                    if socks {
                        line += &format!(", tls-host={}", x.host);
                    }
                    boolean_option(&mut line, ", tls13=", x.tls13);
                }
            }
            line
        }
        _ => return None,
    };
    boolean_option(
        &mut line,
        ", fast-open=",
        if disable_tfo { Some(false) } else { x.tfo },
    );
    boolean_option(&mut line, ", udp-relay=", x.udp);
    if verify {
        boolean_option(&mut line, ", tls-verification=", x.scv.map(|skip| !skip));
    }
    option(&mut line, ", tag=", x.name);
    Some(line)
}
