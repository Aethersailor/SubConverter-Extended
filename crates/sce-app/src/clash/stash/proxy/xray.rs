use super::{Fields, Proxy, Value, json, put, tls};

fn transport(out: &mut Value, pr: &Proxy) -> Option<()> {
    let mode = pr.meta.s("mode");
    let net = pr.net.to_ascii_lowercase();
    if net == "tcp" {
        return matches!(pr.meta.s("header"), "" | "none").then_some(());
    }
    out["network"] = net.as_str().into();
    match net.as_str() {
        "ws" => {
            if !pr.path.is_empty() {
                out["ws-opts"]["path"] = pr.path.into();
            }
            if !pr.host.is_empty() {
                out["ws-opts"]["headers"]["Host"] = pr.host.into();
            }
        }
        "http" if pr.kind != "trojan" => {
            out["http-opts"]["method"] = "GET".into();
            if !pr.path.is_empty() {
                out["http-opts"]["path"] = json!([pr.path]);
            }
            if !pr.host.is_empty() {
                out["http-opts"]["headers"]["Host"] = json!([pr.host]);
            }
        }
        "h2" if pr.kind != "trojan" => {
            if !pr.path.is_empty() {
                out["h2-opts"]["path"] = pr.path.into();
            }
            if !pr.host.is_empty() {
                out["h2-opts"]["host"] = json!([pr.host]);
            }
        }
        "grpc" if matches!(mode, "" | "gun") => {
            // The generic transport path is not a gRPC service name in
            // legacy VMess and Trojan inputs. Only certain importers set it.
            let service = if pr.kind == "vless" {
                pr.path
            } else {
                pr.meta.s("grpc-service-name")
            };
            if !service.is_empty() {
                out["grpc-opts"]["grpc-service-name"] = service.into();
            }
        }
        "xhttp"
            if pr.kind == "vless"
                && matches!(mode, "" | "auto" | "stream-one" | "stream-up" | "packet-up") =>
        {
            let opts = &mut out["xhttp-opts"];
            opts["mode"] = if mode.is_empty() { "auto" } else { mode }.into();
            put(opts, "path", pr.path);
            put(opts, "host", pr.host);
        }
        _ => return None,
    }
    Some(())
}

pub(super) fn render(out: &mut Value, pr: &Proxy, insecure: Option<bool>) -> Option<()> {
    let n = pr.n;
    let packet = n.s("packet-encoding");
    let encryption = n.s("encryption");
    if pr.kind != "vless"
        && (!pr.key.is_empty()
            || !pr.sid.is_empty()
            || !pr.fp.is_empty()
            || !n.s("flow").is_empty()
            || !encryption.is_empty())
    {
        return None;
    }
    transport(out, pr)?;
    out["type"] = pr.kind.into();
    if pr.kind == "trojan" {
        if pr.pass.is_empty() || !packet.is_empty() {
            return None;
        }
        out["password"] = pr.pass.into();
        return tls(out, pr, insecure);
    }
    if pr.id.is_empty() || !matches!(packet, "" | "none") {
        return None;
    }
    out["uuid"] = pr.id.into();
    if pr.kind == "vmess" {
        let cipher = if pr.cipher.is_empty() {
            "auto".to_owned()
        } else {
            pr.cipher.trim().to_ascii_lowercase()
        };
        if !matches!(
            cipher.as_str(),
            "auto" | "aes-128-gcm" | "chacha20-poly1305" | "none"
        ) {
            return None;
        }
        out["alterId"] = pr.aid.into();
        out["cipher"] = cipher.into();
        return tls(out, pr, insecure);
    }

    let flow = n.s("flow").trim().to_ascii_lowercase();
    if !matches!(encryption, "" | "none")
        || !flow.is_empty()
            && (pr.net != "tcp"
                || !matches!(
                    flow.as_str(),
                    "xtls-rprx-origin"
                        | "xtls-rprx-direct"
                        | "xtls-rprx-splice"
                        | "xtls-rprx-vision"
                ))
    {
        return None;
    }
    put(out, "flow", &flow);
    tls(out, pr, insecure)?;
    if out["tls"] != true && (!flow.is_empty() || !pr.fp.is_empty()) {
        return None;
    }
    if !pr.key.is_empty() {
        out["reality-opts"]["public-key"] = pr.key.into();
        put(&mut out["reality-opts"], "short-id", pr.sid);
    } else if !pr.sid.is_empty() {
        return None;
    }
    put(out, "client-fingerprint", pr.fp);
    Some(())
}
