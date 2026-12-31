//! Project WireGuard peers to the common format and expose the first peer
//! through the single-server fields used by existing consumers.
use super::*;
use std::net::IpAddr;

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Schema {
    Clash,
    Outbound,
    Endpoint,
    Surge,
}

fn network(item: &str) -> Option<String> {
    let text = item.trim();
    let (host, prefix) = text
        .split_once('/')
        .map_or((text, None), |(h, p)| (h, Some(p)));
    let max = if host.parse::<IpAddr>().ok()?.is_ipv4() {
        32
    } else {
        128
    };
    if let Some(bits) = prefix {
        if !bits.bytes().all(|c| c.is_ascii_digit()) || bits.parse::<u8>().ok()? > max {
            return None;
        }
        Some(text.into())
    } else {
        Some(format!("{text}/{max}"))
    }
}

fn reserved(value: &Value) -> Option<Vec<u8>> {
    let raw = if value.is_array() {
        entries(value).map(scalar).collect::<Vec<_>>().join(",")
    } else {
        scalar(value)
    };
    raw.trim()
        .trim_matches(['"', '\'', '[', ']'])
        .split([',', '/'])
        .map(|item| {
            let part = item.trim();
            if part.len() > 3 || !part.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            part.parse::<u8>().ok()
        })
        .collect()
}

fn peer(item: &Value, schema: Schema, single: bool) -> Option<Value> {
    let (server, number) = match schema {
        Schema::Outbound => (item.s("server"), item.text("server_port")),
        Schema::Endpoint => (item.s("address"), item.text("port")),
        _ => (item.s("server"), item.text("port")),
    };
    let key = if single && schema == Schema::Outbound {
        item.first(&["peer_public_key", "public_key"])
    } else {
        item.first(&["public-key", "public_key"])
    };
    if server.is_empty() || key.is_empty() || !clean(server) || !clean(key) {
        return None;
    }
    let mut p = json!({"server":server,"port":port(number.trim())?,"public-key":key});
    p.put(
        "pre-shared-key",
        item.first(&["pre-shared-key", "preshared-key", "pre_shared_key"]),
    );
    let ips = item.get("allowed-ips").or_else(|| item.get("allowed_ips"));
    if let Some(raw) = ips
        && !(single && schema == Schema::Outbound)
    {
        let networks = strings(raw)
            .join(",")
            .split(',')
            .map(network)
            .collect::<Option<Vec<_>>>();
        if let Some(list) = networks {
            p["allowed-ips"] = json!(list);
        } else if !single {
            return None;
        }
    }
    if let Some(bytes) = reserved(&item["reserved"])
        && !bytes.is_empty()
    {
        p["reserved"] = json!(bytes);
    }
    let keep = match schema {
        Schema::Clash | Schema::Surge => item.text("persistent-keepalive"),
        Schema::Outbound if single => String::new(),
        _ => item.text("persistent_keepalive_interval"),
    };
    if let Some(number) = port(keep.strip_suffix('s').unwrap_or(&keep).trim()) {
        p["persistent-keepalive"] = number.into();
    }
    Some(p)
}

fn local_addresses(n: &mut Value, addresses: Vec<String>) {
    for address in &addresses {
        let ip = address.trim().split('/').next().unwrap_or_default();
        if let Ok(parsed) = ip.parse::<IpAddr>() {
            let key = if parsed.is_ipv4() { "ip" } else { "ipv6" };
            if n.get(key).is_none() {
                n[key] = ip.into();
            }
        }
    }
    n["_sce"]["addresses"] = Value::from(addresses);
}

pub(crate) fn netch(n: &mut Value, item: &Value) -> Option<()> {
    let private = item.s("PrivateKey");
    let public = item.s("PeerPublicKey");
    let shared = item.s("PreSharedKey");
    if private.is_empty() || public.is_empty() || ![private, public, shared].into_iter().all(clean)
    {
        return None;
    }
    n["private-key"] = private.into();
    n["public-key"] = public.into();
    n.put("pre-shared-key", shared);
    let addresses = item
        .s("LocalAddresses")
        .split_terminator(',')
        .map(network)
        .collect::<Option<Vec<_>>>()?;
    if addresses.is_empty() {
        return None;
    }
    local_addresses(n, addresses);
    if let Some(mtu) = port(item.text("MTU").trim()) {
        n["mtu"] = mtu.into();
    }
    Some(())
}

pub(super) fn parse(item: &Value, schema: Schema) -> Option<Value> {
    let singbox = matches!(schema, Schema::Outbound | Schema::Endpoint);
    let private = item.s(if singbox {
        "private_key"
    } else {
        "private-key"
    });
    let name = item.s(if singbox { "tag" } else { "name" });
    if private.is_empty() || !clean(private) || !clean(name) {
        return None;
    }
    let mut addresses = match schema {
        Schema::Outbound => strings(&item["local_address"]),
        Schema::Endpoint => strings(&item["address"]),
        _ => Vec::new(),
    };
    if addresses.is_empty() {
        let keys = if singbox {
            ["inet4_bind_address", "inet6_bind_address"]
        } else {
            ["ip", "ipv6"]
        };
        addresses.extend(
            keys.iter()
                .map(|key| item.s(key))
                .filter(|s| !s.is_empty())
                .map(str::to_owned),
        );
    }
    if addresses.is_empty() {
        return None;
    }
    let mut peers: Vec<_> = entries(&item["peers"])
        .filter_map(|p| peer(p, schema, false))
        .collect();
    let multi = !peers.is_empty();
    if !multi
        && (schema == Schema::Clash || schema == Schema::Outbound && !item["peers"].is_array())
    {
        peers.push(peer(item, schema, true)?);
    }
    let first = peers.first()?;
    let mut n = profile_node(
        "wireguard",
        first.s("server"),
        port(&first.text("port"))?,
        name,
    )?;
    n["private-key"] = private.into();
    for (k, v) in first.as_object()? {
        n[k] = v.clone();
    }
    if multi {
        n["peers"] = Value::Array(peers);
    }
    local_addresses(&mut n, addresses);
    if let Some(mtu) = port(&item.text("mtu")) {
        n["mtu"] = mtu.into();
    }
    if singbox {
        n.put("interface-name", item.first(&["name", "interface_name"]));
        for key in ["workers", "listen_port"] {
            if let Some(number) = port(&item.text(key)) {
                n[key.replace('_', "-")] = number.into();
            }
        }
        if let Some(flag) = item[if schema == Schema::Endpoint {
            "system"
        } else {
            "system_interface"
        }]
        .as_bool()
        {
            n["system"] = flag.into();
        }
    } else {
        let dns = strings(&item["dns"]);
        if !dns.is_empty() {
            n["dns"] = Value::from(dns);
        }
        n.put_flag("udp", &item.text("udp"));
        if schema == Schema::Surge {
            copy_text(&mut n, item, &["interface-name", "test-url"]);
        }
    }
    Some(n)
}
