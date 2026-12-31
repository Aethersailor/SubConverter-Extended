use crate::{Options, fields::*, ini::Ini, wireguard::WireGuard};
use sce_core::Target;

fn uuid(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
}

fn vless(x: &Proxy) -> Option<String> {
    let n = x.n;
    let raw = x.net == "tcp";
    let ws = matches!(x.net, "ws" | "httpupgrade");
    let grpc = x.net == "grpc";
    let reality = !x.key.is_empty();
    let encryption = n.s("encryption");
    let encrypted = !matches!(encryption, "" | "none");
    let flow = n.s("flow");
    let security = x.meta.s("security");
    if !(raw || ws || grpc || x.net == "xhttp")
        || x.id.is_empty()
        || x.id.len() > 30 && !uuid(x.id)
        || !matches!(x.meta.s("header"), "" | "none")
        || !matches!(n.s("packet-encoding"), "" | "xudp")
        || !matches!(security, "" | "none" | "false" | "tls" | "reality")
        || reality && (ws || matches!(x.sni, "" | "off"))
        || !reality && (security == "reality" || !x.sid.is_empty() || grpc && !x.tls)
        || encrypted && !encryption.starts_with("mlkem768x25519plus.")
        || !flow.is_empty()
            && (!matches!(flow, "xtls-rprx-vision" | "xtls-rprx-vision-udp443")
                || grpc
                || !(encrypted || raw && (x.tls || reality)))
        || ![
            x.server, x.id, x.via, x.sni, encryption, x.path, x.host, x.edge,
        ]
        .into_iter()
        .all(scalar)
    {
        return None;
    }
    let mut out = format!("vless, {}, {}, username={}", x.server, x.port, x.id);
    if reality {
        let key = x
            .key
            .strip_suffix('=')
            .unwrap_or(x.key)
            .replace('+', "-")
            .replace('/', "_");
        if !valid_reality(&key, x.sid) {
            return None;
        }
        option(&mut out, ", reality-public-key=", &key);
        option(&mut out, ", reality-short-id=", x.sid);
    } else if x.tls {
        out += ", tls=true";
        boolean_option(&mut out, ", skip-cert-verify=", x.scv);
    }
    if x.tls || reality {
        option(&mut out, ", sni=", x.sni);
    }
    if encrypted {
        option(&mut out, ", encryption=", encryption);
    }
    option(&mut out, ", flow=", flow);
    if (x.tls || reality) && !x.alpn.is_empty() {
        if x.alpn.iter().any(|s| s.is_empty() || !alpn_scalar(s)) {
            return None;
        }
        out += &format!(", alpn=\"{}\"", x.alpn.join(","));
    }
    if !x.meta.first(&["extra", "fm", "ech", "pqv"]).is_empty() {
        return None;
    }
    // The URI and Clash importers insert these options in different orders.
    for (key, value) in x.meta.as_object().into_iter().flatten() {
        let key = key.as_str();
        if !matches!(key, "authority" | "pcs" | "vcn") {
            continue;
        }
        let value = value.as_str()?;
        if value.is_empty() {
            continue;
        }
        match key {
            "authority" if grpc && scalar(value) => option(&mut out, ", grpc-authority=", value),
            "vcn" if x.tls && !reality && scalar(value) => {
                option(&mut out, ", server-cert-verify-name=", value)
            }
            "pcs" if x.tls && !reality => {
                let pin = value.replace(':', "");
                if pin.len() != 64 || !pin.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return None;
                }
                option(&mut out, ", server-cert-fingerprint-sha256=", &pin);
            }
            _ => return None,
        }
    }
    let mode = x.meta.s("mode");
    if grpc {
        if !matches!(mode, "" | "gun" | "multi") {
            return None;
        }
        out += ", grpc=true";
        option(&mut out, ", grpc-mode=", mode);
        if x.path != "/" {
            option(&mut out, ", grpc-service-name=", x.path)
        }
    } else if !raw {
        if !x.path.is_empty() && !x.path.starts_with('/') {
            return None;
        }
        let mut headers = Vec::new();
        let explicit_host = x.meta.flag("explicit-host").unwrap_or(!x.host.is_empty());
        let params = if ws { &n["ws-opts"] } else { &n["xhttp-opts"] };
        if let Some(m) = params["headers"].as_object() {
            for (k, v) in m {
                if k.eq_ignore_ascii_case("host") {
                    continue;
                }
                headers.push(format!("{k}:{}", v.as_str()?));
            }
        }
        if ws {
            out += ", ws=true";
            if x.net == "httpupgrade" || params.flag("v2ray-http-upgrade") == Some(true) {
                out += ", ws-http-upgrade=true";
            }
            option(&mut out, ", ws-path=", x.path);
            if explicit_host {
                headers.push(format!("Host:{}", x.host));
            }
            if !x.meta.s("edge").is_empty() {
                headers.push(format!("Edge:{}", x.meta.s("edge")));
            }
        } else {
            if !matches!(mode, "" | "auto" | "stream-one" | "stream-up" | "packet-up") {
                return None;
            }
            out += ", xhttp=true";
            option(&mut out, ", xhttp-mode=", mode);
            option(&mut out, ", xhttp-path=", x.path);
            if explicit_host {
                option(&mut out, ", xhttp-host=", x.host);
            }
        }
        if headers.iter().any(|h| h.contains('|') || !scalar(h)) {
            return None;
        }
        option(
            &mut out,
            if ws {
                ", ws-headers="
            } else {
                ", xhttp-headers="
            },
            &headers.join("|"),
        );
    }
    Some(out)
}

fn snell(x: &Proxy) -> Option<String> {
    let n = x.n;
    let ver = n.number("version").unwrap_or(1).max(1);
    let obfs = &n["obfs-opts"];
    let mode = or(obfs.s("mode"), n.s("obfs"));
    let host = or(obfs.s("host"), x.host);
    let path = or(obfs.s("uri"), x.path);
    let udp = n.number("udp-port").unwrap_or_default();
    let stls = n.s("shadow-tls-password");
    let sni = n.s("shadow-tls-sni");
    let version = n.number("shadow-tls-version").unwrap_or_default();
    let user_mode = n.s("mode");
    if ver > 6
        || x.pass.is_empty()
        || !n.first(&["userkey", "user-key", "network"]).is_empty()
        || ver == 6
            && (!mode.is_empty()
                || !host.is_empty()
                || !path.is_empty()
                || !matches!(user_mode, "" | "default" | "unshaped" | "unsafe-raw"))
        || ver != 6 && !user_mode.is_empty()
        || !matches!(mode, "" | "http" | "tls" | "shadow-tls")
        || ver >= 4 && mode == "tls"
        || !path.is_empty() && mode != "http"
        || udp > 0 && ver < 3
        || !matches!(version, 0 | 2 | 3)
        || version == 3 && sni.is_empty()
        || (!sni.is_empty() || version != 0) && stls.is_empty()
        || !stls.is_empty() && !matches!(mode, "" | "shadow-tls")
        || ![host, path, stls, sni, x.pass].into_iter().all(scalar)
    {
        return None;
    }
    let mut result = format!("snell, {}, {}, psk={}", x.server, x.port, x.pass);
    if matches!(mode, "http" | "tls") {
        option(&mut result, ", obfs=", mode);
        option(&mut result, ", obfs-host=", host);
    }
    option(&mut result, ", obfs-uri=", path);
    result += &format!(", version={ver}");
    boolean_option(&mut result, ", reuse=", n.flag("reuse"));
    if udp > 0 {
        result += &format!(", udp-port={udp}")
    }
    option(&mut result, ", mode=", user_mode);
    option(&mut result, ", shadow-tls-password=", stls);
    option(&mut result, ", shadow-tls-sni=", sni);
    if version > 0 {
        result += &format!(", shadow-tls-version={version}")
    }
    Some(result)
}

fn modern(x: &Proxy) -> Option<String> {
    let hy = x.kind == "hysteria2";
    let tuic = x.kind == "tuic";
    let n = x.n;
    let secret = if tuic { n.s("token") } else { x.pass };
    let alpn = x.alpn.first().copied().unwrap_or_default();
    if tuic && secret.is_empty()
        || hy && !x.hy2_supported()
        || (hy || tuic) && x.meta.s("alpn").contains(',')
        || !alpn_scalar(alpn)
        || ![secret, x.sni].into_iter().all(scalar)
    {
        return None;
    }
    let mut line = format!(
        "{}, {}, {}, {}={secret}",
        x.kind,
        x.server,
        x.port,
        if tuic { "token" } else { "password" }
    );
    if hy && let Some(mbps) = x.mbps("down") {
        line += &format!(", download-bandwidth={mbps}");
    }
    boolean_option(&mut line, ",skip-cert-verify=", x.scv);
    if hy {
        if !scalar(x.fp) || !scalar(n.s("obfs-password")) {
            return None;
        }
        option(&mut line, ",server-cert-fingerprint-sha256=", x.fp);
    }
    option(&mut line, ",sni=", x.sni);
    option(&mut line, ",alpn=", alpn);
    if hy && matches!(n.s("obfs"), "salamander" | "gecko") {
        option(
            &mut line,
            &format!(",{}-password=", n.s("obfs")),
            n.s("obfs-password"),
        );
    }
    if hy || tuic {
        option(&mut line, ",port-hopping=", &n.s("ports").replace(',', ";"));
    }
    Some(line)
}

pub(crate) fn policy(
    x: &Proxy,
    target: Target,
    options: &Options,
    ini: &mut Ini,
    local_port: &mut u32,
) -> Option<String> {
    let surf = target.name == "surfboard";
    let ver = if surf { -3 } else { target.surge_version };
    let n = x.n;
    let (server, port, user, pass, id, method) = (x.server, x.port, x.user, x.pass, x.id, x.cipher);
    if x.kind != "wireguard" && (server.is_empty() || port == 0 || !scalar(server)) {
        return None;
    }
    let mut line = match x.kind {
        "ss" => {
            if [x.name, method, pass].iter().any(|s| s.contains(',')) {
                return None;
            }
            let mut line = if ver >= 3 || surf {
                format!("ss, {server}, {port}, encrypt-method={method}, password={pass}")
            } else {
                format!(
                    "custom, {server}, {port}, {method}, {pass}, https://github.com/pobizhe/SSEncrypt/raw/master/SSEncrypt.module"
                )
            };
            let (plugin, opts) = x.plugin();
            if !matches!(plugin, "" | "simple-obfs" | "obfs-local") || opts.contains(',') {
                return None;
            }
            option(&mut line, ",", &opts.replace(';', ","));
            line
        }
        "vless" if ver >= 6 => vless(x)?,
        "vmess" if ver >= 4 || surf => {
            if !matches!(x.net, "tcp" | "ws") {
                return None;
            }
            let mut line = format!(
                "vmess, {server}, {port}, username={id}, tls={}, vmess-aead={}",
                x.tls,
                x.aid == 0
            );
            if x.tls {
                boolean_option(&mut line, ", tls13=", x.tls13);
            }
            if x.net == "ws" {
                line += &format!(", ws=true, ws-path={}, sni={}", x.path, or(x.host, server));
                let mut headers = Vec::new();
                if !x.host.is_empty() {
                    headers.push(format!("Host:{}", x.host));
                }
                if !x.edge.is_empty() {
                    headers.push(format!("Edge:{}", x.edge));
                }
                option(&mut line, ", ws-headers=", &headers.join("|"));
            }
            boolean_option(&mut line, ", skip-cert-verify=", x.scv);
            line
        }
        "ssr" if ver >= 2 && !options.surge_ssr_path.is_empty() && *local_port <= 65535 => {
            let listener = local_port.to_string();
            let number = port.to_string();
            let mut args = vec![
                "-l",
                &listener,
                "-s",
                server,
                "-p",
                &number,
                "-m",
                method,
                "-k",
                pass,
                "-o",
                n.s("obfs"),
                "-O",
                n.s("protocol"),
            ];
            for (key, flag) in [("obfs-param", "-g"), ("protocol-param", "-G")] {
                if !n.s(key).is_empty() {
                    args.extend([flag, n.s(key)]);
                }
            }
            if args.iter().any(|s| s.contains(['"', '\r', '\n'])) {
                return None;
            }
            let mut line = format!(
                "external, exec=\"{}\", args=\"{}\", local-port={listener}",
                options.surge_ssr_path,
                args.join("\", args=\"")
            );
            if server.parse::<std::net::IpAddr>().is_ok() {
                option(&mut line, ", addresses=", server);
            } else if let Some(resolve) = options.surge_resolve {
                // Surge's external policy retains the key if the lookup fails.
                line.push_str(", addresses=");
                if let Some(ip) = resolve(server) {
                    line.push_str(&ip.to_string());
                }
            }
            *local_port += 1;
            line
        }
        "socks5" | "http" | "https" => {
            let mut line = if surf && x.kind != "socks5" && x.tls {
                format!("https, {server}, {port}, {user}, {pass}")
            } else {
                let socks = x.kind == "socks5";
                let mut line = format!(
                    "{}, {server}, {port}",
                    if socks { "socks5" } else { "http" }
                );
                option(&mut line, ", username=", user);
                option(&mut line, ", password=", pass);
                if !socks {
                    boolean_option(&mut line, ", tls=", Some(x.tls));
                }
                line
            };
            boolean_option(&mut line, ", skip-cert-verify=", x.scv);
            line
        }
        "trojan" if ver >= 4 || surf => {
            let mut line = format!("trojan, {server}, {port}, password={pass}");
            if let Some(version) = n.number("version").filter(|v| *v > 0) {
                line += &format!(", version={version}")
            }
            option(
                &mut line,
                ", sni=",
                if x.net == "ws" {
                    x.sni
                } else {
                    or(x.sni, x.host)
                },
            );
            boolean_option(&mut line, ", skip-cert-verify=", x.scv);
            line
        }
        "snell" if ver >= 3 => snell(x)?,
        "hysteria2" | "tuic" | "anytls" if ver >= 4 => modern(x)?,
        "wireguard" if ver >= 4 || surf => WireGuard::parse(n)?.surge(ini),
        _ => return None,
    };
    boolean_option(&mut line, ", tfo=", x.tfo);
    if x.kind != "anytls" {
        boolean_option(&mut line, ", udp-relay=", x.udp);
    }
    option(&mut line, ", underlying-proxy=", x.via);
    Some(format!("{} = {line}", x.name))
}
