#include "subparser_internal.h"
#include "mieru_uri.h"
#include "utils/regexp.h"
#include "utils/yamlcpp_extra.h"

#include <algorithm>
#include <cctype>

using namespace subparser;
using YAML::Node;

namespace {

void readSurgeVlessOptions(const Node &source, Proxy &node) {
    node.AllowInsecure = safe_as<std::string>(source["skip-cert-verify"]);
    node.TCPFastOpen = safe_as<std::string>(source["tfo"]);
    source["encryption"] >> node.Encryption;
    source["dialer-proxy"] >> node.UnderlyingProxy;
    const Node ws = source["ws-opts"];
    const Node xhttp = source["xhttp-opts"];
    const Node headers = node.TransferProtocol == "xhttp"
        ? (xhttp ? xhttp["headers"] : Node())
        : (ws ? ws["headers"] : source["ws-headers"]);
    if (headers && headers.IsMap()) {
        for (const auto &header : headers) {
            if (!header.first.IsScalar() || !header.second.IsScalar()) {
                node.VlessSurgeCompatible = false;
                break;
            }
            addVlessHeader(node, header.first.Scalar(), header.second.Scalar());
        }
    }
    auto remember = [&](const char *key, const Node &value) {
        if (value && value.IsScalar() && !value.Scalar().empty())
            node.XrayLinkOptions.emplace_back(key, value.Scalar());
    };
    remember("pcs", source["fingerprint"]);
    remember("vcn", source["name-cert-verify"]);
    if (const Node reality = source["reality-opts"]) {
        remember("pqv", reality["mldsa65-verify"]);
        if (node.PublicKey.empty())
            node.VlessSurgeCompatible = false;
    }
    if (const Node grpc = source["grpc-opts"]) {
        remember("authority", grpc["grpc-authority"]);
        grpc["grpc-mode"] >> node.GRPCMode;
        if (grpc["grpc-user-agent"])
            node.VlessSurgeCompatible = false;
    }
    if (xhttp && xhttp.IsMap()) {
        for (const auto &option : xhttp) {
            const auto &key = option.first.Scalar();
            if (key != "path" && key != "host" && key != "mode" && key != "headers")
                node.VlessSurgeCompatible = false;
        }
    }
    // These options change the handshake or wire format and have no
    // equivalent in the baseline Surge 6 profile we generate.
    if (source["certificate"] || source["private-key"] ||
        source["jls-opts"] || source["restls-opts"] || source["shadow-tls-opts"] ||
        (source["ech-opts"] && source["ech-opts"]["enable"].as<bool>(false)) ||
        (source["smux"] && source["smux"]["enabled"].as<bool>(false)) ||
        (ws && (ws["max-early-data"].as<int>(0) > 0 ||
                ws["v2ray-http-upgrade-fast-open"].as<bool>(false))) ||
        source["packet-addr"].as<bool>(false))
        node.VlessSurgeCompatible = false;
}

struct ClashProxy {
    Node singleproxy;
    std::string ps, server, port, ports, alpn;
    tribool udp, tfo, scv;
    std::vector<std::string> alpnList;

    bool parse(Proxy &node, bool surge_vless);
    bool readXray(Proxy &node, bool vless, bool surge_vless);
    bool readWireGuard(Proxy &node);
    bool readHysteria(Proxy &node);
    void readShadowsocks(Proxy &node);
};

bool ClashProxy::parse(Proxy &node, bool surge_vless) {
    std::string proxytype;
    singleproxy["type"] >>= proxytype;
    singleproxy["name"] >>= ps;
    singleproxy["server"] >>= server;
    singleproxy["port"] >>= port;
    singleproxy["port-range"] >>= ports;

    if ((port.empty() || port == "0") && proxytype != "wireguard" && ports.empty())
        return false;
    udp = safe_as<std::string>(singleproxy["udp"]);
    scv = safe_as<std::string>(singleproxy["skip-cert-verify"]);
    if (const auto protocols = singleproxy["alpn"]; protocols.IsSequence()) {
        for (const auto &protocol : protocols) {
            if (protocol.IsScalar() && !protocol.Scalar().empty())
                alpnList.push_back(protocol.Scalar());
        }
        if (!alpnList.empty())
            alpn = alpnList.front();
    }
    switch (hash_(proxytype)) {
        case "vmess"_hash:
        case "vless"_hash:
            return readXray(node, proxytype == "vless", surge_vless);
        case "wireguard"_hash:
            return readWireGuard(node);
        case "hysteria"_hash:
            return readHysteria(node);
        case "ss"_hash:
            readShadowsocks(node);
            break;
        case "socks5"_hash: {
            std::string user, password;

            singleproxy["username"] >>= user;
            singleproxy["password"] >>= password;

            socksConstruct(node, SOCKS_DEFAULT_GROUP, ps, server, port, user, password);
            break;
        }
        case "ssr"_hash: {
            std::string cipher, password, protocol, obfs, protoparam, obfsparam;

            singleproxy["cipher"] >>= cipher;
            if (cipher == "dummy") cipher = "none";
            singleproxy["password"] >>= password;
            singleproxy["protocol"] >>= protocol;
            singleproxy["obfs"] >>= obfs;
            if (singleproxy["protocol-param"].IsDefined())
                singleproxy["protocol-param"] >>= protoparam;
            else
                singleproxy["protocolparam"] >>= protoparam;
            if (singleproxy["obfs-param"].IsDefined())
                singleproxy["obfs-param"] >>= obfsparam;
            else
                singleproxy["obfsparam"] >>= obfsparam;

            ssrConstruct(node, SSR_DEFAULT_GROUP, ps, server, port, protocol, cipher, obfs, password, obfsparam, protoparam,
                         udp, tfo, scv);
            break;
        }
        case "http"_hash: {
            std::string user, password, tls;

            singleproxy["username"] >>= user;
            singleproxy["password"] >>= password;
            singleproxy["tls"] >>= tls;

            httpConstruct(node, HTTP_DEFAULT_GROUP, ps, server, port, user, password, tls == "true", tfo, scv);
            break;
        }
        case "trojan"_hash: {
            std::string password, sni, fp = "chrome", net, host, path;
            singleproxy["password"] >>= password;
            singleproxy["sni"] >>= sni;
            singleproxy["client-fingerprint"] >> fp;
            singleproxy["network"] >>= net;
            switch (hash_(net)) {
                case "grpc"_hash:
                    singleproxy["grpc-opts"]["grpc-service-name"] >>= path;
                    break;
                case "ws"_hash:
                    singleproxy["ws-opts"]["path"] >>= path;
                    singleproxy["ws-opts"]["headers"]["Host"] >>= host;
                    if (host.empty())
                        singleproxy["ws-opts"]["headers"]["host"] >>= host;
                    break;
                default:
                    net = "tcp";
                    path.clear();
                    break;
            }

            if (host.empty())
                host = sni;
            trojanConstruct(node, TROJAN_DEFAULT_GROUP, ps, server, port, password, net, host, path, fp, sni, alpnList, true, udp,
                            tfo, scv);
            break;
        }
        case "snell"_hash: {
            std::string password, obfs, host, aid, reuse_text, snell_fingerprint;
            tribool reuse;
            singleproxy["psk"] >> password;
            singleproxy["obfs-opts"]["mode"] >>= obfs;
            singleproxy["obfs-opts"]["host"] >>= host;
            singleproxy["version"] >>= aid;
            singleproxy["reuse"] >> reuse_text;
            reuse = reuse_text;
            if (!reuse_text.empty() && reuse.is_undef())
                return false;
            singleproxy["client-fingerprint"] >>= snell_fingerprint;
            snellConstruct(node, SNELL_DEFAULT_GROUP, ps, server, port, password, obfs,
                           host, "", to_int(aid, 0), reuse, udp, tfo, scv);
            if (obfs == "shadow-tls") {
                singleproxy["obfs-opts"]["password"] >>=
                    node.ShadowTLSPassword;
                node.ShadowTLSSNI = host;
                std::string shadow_version;
                singleproxy["obfs-opts"]["version"] >>=
                    shadow_version;
                node.ShadowTLSVersion = parseUint16Option(
                    shadow_version, 0);
                singleproxy["obfs-opts"]["alpn"] >>=
                    node.AlpnList;
            }
            node.Fingerprint = snell_fingerprint;
            break;
        }
        case "hysteria2"_hash: {
            std::string password, up, down, obfsParam, obfsPassword, host, certificate_fingerprint;
            singleproxy["password"] >>= password;
            if (password.empty())
                singleproxy["auth"] >>= password;
            singleproxy["up"] >>= up;
            singleproxy["down"] >>= down;
            singleproxy["obfs"] >>= obfsParam;
            singleproxy["obfs-password"] >>= obfsPassword;
            singleproxy["sni"] >>= host;
            singleproxy["fingerprint"] >>= certificate_fingerprint;
            singleproxy["ports"] >> ports;
            hysteria2Construct(node, HYSTERIA2_DEFAULT_GROUP, ps, server, port, password, host, up, down, alpn, obfsParam,
                               obfsPassword, host, "", ports, udp, tfo, scv);
            node.AlpnList = std::move(alpnList);
            node.Fingerprint = certificate_fingerprint;
            break;
        }
        case "tuic"_hash: {
            std::string password, id, congestion_control, udp_relay_mode, sni, token;
            bool disableSni, reduceRtt;
            uint16_t request_timeout;
            singleproxy["password"] >>= password;
            singleproxy["uuid"] >>= id;
            singleproxy["congestion-controller"] >>= congestion_control;
            singleproxy["udp-relay-mode"] >>= udp_relay_mode;
            singleproxy["sni"] >>= sni;
            singleproxy["disable-sni"] >>= disableSni;
            singleproxy["reduce-rtt"] >>= reduceRtt;
            singleproxy["token"] >>= token;
            singleproxy["request-timeout"] >>= request_timeout;
            tuicConstruct(node, TUIC_DEFAULT_GROUP, ps, server, port, password, congestion_control, alpn, sni, id,
                          udp_relay_mode, token,
                          tribool(),
                          tribool(), scv, reduceRtt, disableSni, request_timeout);
            node.AlpnList = std::move(alpnList);
            break;
        }
        case "anytls"_hash: {
            std::string password, sni, fingerprint;
            uint16_t idle_check, idle_timeout, min_idle;
            singleproxy["password"] >>= password;
            singleproxy["sni"] >>= sni;
            singleproxy["client-fingerprint"] >>= fingerprint;
            idle_check = parseUint16Option(
                safe_as<std::string>(singleproxy["idle-session-check-interval"]), 30, true);
            idle_timeout = parseUint16Option(
                safe_as<std::string>(singleproxy["idle-session-timeout"]), 30, true);
            min_idle = parseUint16Option(
                safe_as<std::string>(singleproxy["min-idle-session"]), 0);
            anyTlSConstruct(node, ANYTLS_DEFAULT_GROUP, ps, port, password, server, alpnList, fingerprint, sni,
                            udp,
                            tribool(), scv, tribool(), "", idle_check, idle_timeout, min_idle);
            break;
        }
        case "mieru"_hash: {
            std::string user, password, multiplexing, transfer_protocol, mieru_handshake_mode, mieru_traffic_pattern;
            singleproxy["password"] >>= password;
            singleproxy["username"] >>= user;
            if (!singleproxy["multiplexing"].IsNull()) {
                singleproxy["multiplexing"] >>= multiplexing;
            }
            transfer_protocol = "TCP";
            if (!singleproxy["transport"].IsNull()) {
                singleproxy["transport"] >>= transfer_protocol;
            }
            singleproxy["handshake-mode"] >>= mieru_handshake_mode;
            singleproxy["traffic-pattern"] >>= mieru_traffic_pattern;
            {
                MieruPortBinding binding;
                if (user.empty() || password.empty() || server.empty() ||
                    (!ports.empty() && !port.empty() && port != "0") ||
                    !isValidMieruMultiplexing(multiplexing) ||
                    !isValidMieruHandshakeMode(mieru_handshake_mode) ||
                    !isValidMieruTrafficPattern(mieru_traffic_pattern) ||
                    !parseMieruPortBinding(ports.empty() ? port : ports,
                                           transfer_protocol, binding))
                    return false;
                const std::string normalized_port =
                    binding.is_range ? "0" : binding.port;
                const std::string normalized_range =
                    binding.is_range ? binding.port : std::string();
                mieruConstruct(node, MIERU_DEFAULT_GROUP, ps,
                               normalized_port, password, server,
                               normalized_range, user, multiplexing,
                               binding.protocol, udp, tribool(), scv,
                               tribool(), "");
                node.MieruHandshakeMode = mieru_handshake_mode;
                node.MieruTrafficPattern = mieru_traffic_pattern;
            }
            break;
        }
        default:
            return false;
    }
    return true;
}

bool ClashProxy::readXray(Proxy &node, bool vless, bool surge_vless) {
    std::string id, aid, net, host, edge, path, tls, sni, mode, v2ray_http_upgrade;
    singleproxy["uuid"] >>= id;
    if (!vless && id.length() < 36)
        return true; // Preserve the legacy placeholder for a short VMess UUID.
    singleproxy["alterId"] >>= aid;
    net = singleproxy["network"].IsDefined() ? safe_as<std::string>(singleproxy["network"]) : "tcp";
    sni = safe_as<std::string>(vless && singleproxy["sni"].IsDefined()
                                  ? singleproxy["sni"] : singleproxy["servername"]);
    switch (hash_(net)) {
        case "tcp"_hash:
            if (!vless)
                break;
            [[fallthrough]];
        case "http"_hash:
            singleproxy["http-opts"]["path"][0] >>= path;
            singleproxy["http-opts"]["headers"]["Host"][0] >>= host;
            break;
        case "ws"_hash:
            if (Node ws = singleproxy["ws-opts"]; ws.IsDefined()) {
                path = ws["path"].IsDefined() ? safe_as<std::string>(ws["path"]) : "/";
                ws["headers"]["Host"] >>= host;
                if (host.empty())
                    ws["headers"]["host"] >>= host;
                ws["headers"]["Edge"] >>= edge;
                if (vless)
                    ws["v2ray-http-upgrade"] >>= v2ray_http_upgrade;
            } else {
                path = singleproxy["ws-path"].IsDefined() ? safe_as<std::string>(singleproxy["ws-path"]) : "/";
                singleproxy["ws-headers"]["Host"] >>= host;
                singleproxy["ws-headers"]["Edge"] >>= edge;
            }
            break;
        case "h2"_hash:
            singleproxy["h2-opts"]["path"] >>= path;
            singleproxy["h2-opts"]["host"][0] >>= host;
            break;
        case "grpc"_hash:
            singleproxy["servername"] >>= host;
            singleproxy["grpc-opts"]["grpc-service-name"] >>= path;
            break;
        case "xhttp"_hash:
            if (!vless)
                break;
            if (!surge_vless)
                return false;
            singleproxy["xhttp-opts"]["path"] >>= path;
            singleproxy["xhttp-opts"]["host"] >>= host;
            singleproxy["xhttp-opts"]["mode"] >>= mode;
            break;
        default:
            if (vless)
                return false;
    }
    tls = safe_as<std::string>(singleproxy["tls"]) == "true" ? "tls" : "";
    if (!vless) {
        const auto cipher = safe_as<std::string>(singleproxy["cipher"]);
        vmessConstruct(node, V2RAY_DEFAULT_GROUP, ps, server, port, "", id, aid, net, cipher,
                       path, host, edge, tls, sni, alpnList, udp, tfo, scv);
        return true;
    }

    std::string pbk, sid, flow, fp, packet_encoding;
    if (singleproxy["reality-opts"].IsDefined()) {
        if (!surge_vless)
            host = sni;
        singleproxy["reality-opts"]["public-key"] >>= pbk;
        singleproxy["reality-opts"]["short-id"] >>= sid;
    }
    singleproxy["flow"] >>= flow;
    singleproxy["client-fingerprint"] >>= fp;
    singleproxy["packet-encoding"] >>= packet_encoding;
    vlessConstruct(node, XRAY_DEFAULT_GROUP, ps, server, port, "none", id, aid, net, "auto", flow, mode, path,
                   host, "", tls, pbk, sid, fp, sni, alpnList, packet_encoding, udp, tribool(), tribool(),
                   tribool(), "", v2ray_http_upgrade);
    if (surge_vless)
        readSurgeVlessOptions(singleproxy, node);
    return true;
}

void ClashProxy::readShadowsocks(Proxy &node) {
    std::string cipher, password, plugin, pluginopts, pluginopts_mode, pluginopts_host, pluginopts_mux, tls, path;
    singleproxy["cipher"] >>= cipher;
    singleproxy["password"] >>= password;
    if (singleproxy["plugin"].IsDefined()) {
        switch (hash_(safe_as<std::string>(singleproxy["plugin"]))) {
            case "obfs"_hash:
                plugin = "obfs-local";
                if (singleproxy["plugin-opts"].IsDefined()) {
                    singleproxy["plugin-opts"]["mode"] >>= pluginopts_mode;
                    singleproxy["plugin-opts"]["host"] >>= pluginopts_host;
                }
                break;
            case "v2ray-plugin"_hash:
                plugin = "v2ray-plugin";
                if (singleproxy["plugin-opts"].IsDefined()) {
                    singleproxy["plugin-opts"]["mode"] >>= pluginopts_mode;
                    singleproxy["plugin-opts"]["host"] >>= pluginopts_host;
                    tls = safe_as<bool>(singleproxy["plugin-opts"]["tls"]) ? "tls;" : "";
                    singleproxy["plugin-opts"]["path"] >>= path;
                    pluginopts_mux = safe_as<bool>(singleproxy["plugin-opts"]["mux"]) ? "4" : "";
                }
                break;
            default:
                break;
        }
    } else if (singleproxy["obfs"].IsDefined()) {
        plugin = "obfs-local";
        singleproxy["obfs"] >>= pluginopts_mode;
        singleproxy["obfs-host"] >>= pluginopts_host;
    } else
        plugin.clear();

    switch (hash_(plugin)) {
        case "simple-obfs"_hash:
        case "obfs-local"_hash:
            pluginopts = "obfs=" + pluginopts_mode;
            pluginopts += pluginopts_host.empty() ? "" : ";obfs-host=" + pluginopts_host;
            break;
        case "v2ray-plugin"_hash:
            pluginopts = "mode=" + pluginopts_mode + ";" + tls;
            if (!pluginopts_host.empty())
                pluginopts += "host=" + pluginopts_host + ";";
            if (!path.empty())
                pluginopts += "path=" + path + ";";
            if (!pluginopts_mux.empty())
                pluginopts += "mux=" + pluginopts_mux + ";";
            break;
    }

    // Support go-shadowsocks2
    if (cipher == "AEAD_CHACHA20_POLY1305")
        cipher = "chacha20-ietf-poly1305";
    else if (strFind(cipher, "AEAD")) {
        cipher = replaceAllDistinct(replaceAllDistinct(cipher, "AEAD_", ""), "_", "-");
        std::transform(cipher.begin(), cipher.end(), cipher.begin(), ::tolower);
    }

    ssConstruct(node, SS_DEFAULT_GROUP, ps, server, port, password, cipher, plugin, pluginopts, udp, tfo, scv);
}

std::string readWireGuardList(const Node &source, const std::string &separator) {
    return source.IsSequence() ? join(source.as<string_array>(), separator) : safe_as<std::string>(source);
}

bool ClashProxy::readWireGuard(Proxy &node) {
    std::string public_key, private_key, mtu, password, ip, ipv6, wg_keepalive;
    string_array dns_server;
    singleproxy["public-key"] >>= public_key;
    singleproxy["private-key"] >>= private_key;
    singleproxy["dns"] >>= dns_server;
    singleproxy["mtu"] >>= mtu;
    singleproxy["pre-shared-key"] >>= password;
    if (password.empty())
        singleproxy["preshared-key"] >>= password;
    singleproxy["ip"] >>= ip;
    singleproxy["ipv6"] >>= ipv6;
    const auto wg_allowed_ips = normalizeWireGuardAllowedIPs(readWireGuardList(singleproxy["allowed-ips"], ", "));
    const auto wg_reserved = normalizeWireGuardReserved(readWireGuardList(singleproxy["reserved"], ","));
    singleproxy["persistent-keepalive"] >>= wg_keepalive;

    wireguardConstruct(node, WG_DEFAULT_GROUP, ps, server, port, ip, ipv6, private_key, public_key, password,
                       dns_server, mtu, wg_keepalive, "", wg_reserved, udp, "");
    if (!node.WireGuardPeers.empty() && !wg_allowed_ips.empty()) {
        node.WireGuardPeers.front().AllowedIPs = wg_allowed_ips;
        syncLegacyWireGuardProjection(node);
    }
    if (singleproxy["peers"].IsSequence()) {
        node.WireGuardPeers.clear();
        for (const auto &yaml_peer_value : singleproxy["peers"]) {
            YAML::Node yaml_peer = yaml_peer_value;
            WireGuardPeer peer;
            yaml_peer["server"] >>= peer.Hostname;
            std::string peer_port;
            yaml_peer["port"] >>= peer_port;
            peer.Port = parseUint16Option(peer_port, 0);
            yaml_peer["public-key"] >>= peer.PublicKey;
            yaml_peer["pre-shared-key"] >>= peer.PreSharedKey;
            if (peer.PreSharedKey.empty())
                yaml_peer["preshared-key"] >>= peer.PreSharedKey;
            if (yaml_peer["allowed-ips"].IsDefined())
                peer.AllowedIPs = normalizeWireGuardAllowedIPs(readWireGuardList(yaml_peer["allowed-ips"], ", "));
            peer.Reserved = normalizeWireGuardReserved(readWireGuardList(yaml_peer["reserved"], ","));
            std::string peer_keepalive;
            yaml_peer["persistent-keepalive"] >>= peer_keepalive;
            peer.KeepAlive = parseUint16Option(peer_keepalive, 0);
            if (validWireGuardPeer(peer))
                node.WireGuardPeers.emplace_back(std::move(peer));
        }
        syncLegacyWireGuardProjection(node);
    }
    return !node.PrivateKey.empty() && !node.WireGuardLocalAddresses.empty() && !node.WireGuardPeers.empty();
}

bool ClashProxy::readHysteria(Proxy &node) {
    std::string auth_str, auth, up, down, obfsParam, type = "none", sni, insecure, hop_interval;
    singleproxy["auth_str"] >> auth_str;
    if (auth_str.empty())
        singleproxy["auth-str"] >> auth_str;
    if (auth_str.empty())
        singleproxy["password"] >> auth_str;
    singleproxy["auth"] >> auth;
    singleproxy["up"] >> up;
    if (up.empty())
        singleproxy["up_mbps"] >> up;
    singleproxy["down"] >> down;
    if (down.empty())
        singleproxy["down_mbps"] >> down;
    if (up.empty() || down.empty())
        return false;
    singleproxy["obfs"] >> obfsParam;
    singleproxy["protocol"] >> type;
    if (!normalizeHysteriaProtocol(type))
        return false;
    singleproxy["sni"] >> sni;
    if (sni.empty())
        singleproxy["server-name"] >> sni;
    singleproxy["skip-cert-verify"] >> insecure;
    singleproxy["ports"] >> ports;
    if (!ports.empty()) {
        uint16_t first_port = 0;
        std::string normalized_ports;
        if (!normalizeHysteriaPortSpec(ports, normalized_ports,
                                       first_port))
            return false;
        ports = std::move(normalized_ports);
        if (port.empty() || port == "0")
            port = std::to_string(first_port);
    }
    singleproxy["hop-interval"] >> hop_interval;
    if (hop_interval.empty())
        singleproxy["hop_interval"] >> hop_interval;
    if (!validHysteriaHopInterval(hop_interval))
        return false;
    hysteriaConstruct(node, HYSTERIA_DEFAULT_GROUP, ps, server, port, type, auth, auth_str, sni, up, down, alpn, obfsParam,
                      insecure, ports, sni,
                      udp, tfo, scv);
    node.AlpnList = std::move(alpnList);
    node.HysteriaHopInterval = hop_interval;
    node.TLSSecure = true;
    return true;
}

} // namespace

namespace subparser {

bool parseClash(std::string &content, std::vector<Proxy> &nodes, bool surge_vless) {
    if (!regFind(content, "\"?(Proxy|proxies)\"?:"))
        return false;
    regExtract(content, R"(^(?:Proxy|proxies):$\s(?:(?:^ +?.*$| *?-.*$|)\s?)+)",
               {&content});
    Node root = YAML::Load(content);
    if (!root.size() || (!root["Proxy"].IsDefined() && !root["proxies"].IsDefined()))
        return false;

    Node proxies = root["proxies"].IsDefined() ? root["proxies"] : root["Proxy"];
    for (size_t i = 0; i < proxies.size(); ++i) {
        ClashProxy parser;
        parser.singleproxy = proxies[i];
        Proxy node;
        if (parser.parse(node, surge_vless))
            appendIndexedNode(nodes, std::move(node));
    }
    return true;
}

} // namespace subparser
