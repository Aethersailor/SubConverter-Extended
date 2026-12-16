#include "subparser_internal.h"
#include "utils/ini_reader/ini_reader.h"
#include "utils/network.h"
#include "utils/regexp.h"

using namespace subparser;

namespace {

std::vector<std::string> splitProxyFields(const std::string &value) {
    std::vector<std::string> result;
    size_t start = 0;
    int round_depth = 0, square_depth = 0, brace_depth = 0;
    char quote = 0;
    bool escaped = false;
    for (size_t i = 0; i < value.size(); ++i) {
        const char ch = value[i];
        if (escaped) {
            escaped = false;
            continue;
        }
        if (quote != 0) {
            if (ch == '\\')
                escaped = true;
            else if (ch == quote)
                quote = 0;
            continue;
        }
        if (ch == '"' || ch == '\'') {
            quote = ch;
            continue;
        }
        switch (ch) {
            case '(': ++round_depth; break;
            case ')': --round_depth; break;
            case '[': ++square_depth; break;
            case ']': --square_depth; break;
            case '{': ++brace_depth; break;
            case '}': --brace_depth; break;
            case ',':
                if (round_depth == 0 && square_depth == 0 && brace_depth == 0) {
                    result.emplace_back(trim(value.substr(start, i - start)));
                    start = i + 1;
                }
                break;
            default: break;
        }
        if (round_depth < 0 || square_depth < 0 || brace_depth < 0)
            return {};
    }
    if (quote != 0 || round_depth != 0 || square_depth != 0 || brace_depth != 0)
        return {};
    result.emplace_back(trim(value.substr(start)));
    return result;
}

bool parseWireGuardEndpoint(std::string endpoint, std::string &host,
                            uint16_t &port) {
    endpoint = stripProxyQuotes(std::move(endpoint));
    std::string port_text;
    if (endpoint.size() > 2 && endpoint.front() == '[') {
        const size_t bracket = endpoint.find(']');
        if (bracket == std::string::npos || bracket + 2 >= endpoint.size() ||
            endpoint[bracket + 1] != ':')
            return false;
        host = endpoint.substr(1, bracket - 1);
        port_text = endpoint.substr(bracket + 2);
    } else {
        const size_t colon = endpoint.rfind(':');
        if (colon == std::string::npos || colon == 0 || colon + 1 >= endpoint.size())
            return false;
        host = endpoint.substr(0, colon);
        port_text = endpoint.substr(colon + 1);
    }
    if (!validSharePort(port_text) || host.find_first_of("\r\n") != std::string::npos)
        return false;
    port = static_cast<uint16_t>(to_int(port_text, 0));
    return !host.empty();
}

void parsePeers(Proxy &node, const std::string &data) {
    auto peers = regGetAllMatch(data, R"(\((.*?)\))", true);
    if (peers.empty())
        return;
    for (const std::string &peer_text : peers) {
        WireGuardPeer peer;
        for (const std::string &field : splitProxyFields(peer_text)) {
            const size_t equal = field.find('=');
            if (equal == std::string::npos)
                continue;
            const std::string key = toLower(trim(field.substr(0, equal)));
            const std::string value = stripProxyQuotes(field.substr(equal + 1));
            switch (hash_(key)) {
                case "public-key"_hash:
                    peer.PublicKey = value;
                    break;
                case "endpoint"_hash:
                    parseWireGuardEndpoint(value, peer.Hostname, peer.Port);
                    break;
                case "client-id"_hash:
                case "reserved"_hash:
                    peer.Reserved = normalizeWireGuardReserved(
                        trimOf(trimOf(value, '['), ']'));
                    break;
                case "allowed-ips"_hash:
                    peer.AllowedIPs = normalizeWireGuardAllowedIPs(value);
                    break;
                case "preshared-key"_hash:
                case "pre-shared-key"_hash:
                    peer.PreSharedKey = value;
                    break;
                case "keepalive"_hash:
                case "persistent-keepalive"_hash:
                    peer.KeepAlive = parseUint16Option(value, 0);
                    break;
                default:
                    break;
            }
        }
        if (validWireGuardPeer(peer))
            node.WireGuardPeers.emplace_back(std::move(peer));
    }
}

bool readSurgeWireGuard(const string_array &configs, const std::string &remarks,
                        INIReader &ini, Proxy &node) {
    std::string section, ip, ipv6, private_key, mtu, test_url, peer, keepalive, password;
    std::string itemName, itemVal;
    string_array dns_servers, vArray;
    string_multimap wireguard_config;
    tribool udp;
    for (size_t i = 1; i < configs.size(); i++) {
        const size_t equal = configs[i].find('=');
        if (equal == std::string::npos)
            continue;
        itemName = toLower(trim(configs[i].substr(0, equal)));
        itemVal = stripProxyQuotes(configs[i].substr(equal + 1));
        switch (hash_(itemName)) {
            case "section-name"_hash:
                section = itemVal;
                break;
            case "test-url"_hash:
                test_url = itemVal;
                break;
            case "interface-ip"_hash:
                ip = itemVal;
                break;
            case "interface-ipv6"_hash:
            case "interface-ip-v6"_hash:
                ipv6 = itemVal;
                break;
            case "private-key"_hash:
                private_key = itemVal;
                break;
            case "dns"_hash:
            case "dnsv6"_hash:
                if (!itemVal.empty())
                    dns_servers.emplace_back(itemVal);
                break;
            case "mtu"_hash:
                mtu = itemVal;
                break;
            case "keepalive"_hash:
                keepalive = itemVal;
                break;
            case "peers"_hash:
                peer = itemVal;
                break;
            case "udp"_hash:
            case "udp-relay"_hash:
                udp = itemVal;
                break;
        }
    }
    // A named section overrides inline scalar settings. Its DNS servers
    // and peers extend the lists already supplied on the proxy line.
    if (!section.empty()) {
        ini.get_items("WireGuard " + section, wireguard_config);
        if (wireguard_config.empty())
            return false;

        for (auto &c: wireguard_config) {
            itemName = toLower(trim(c.first));
            itemVal = trim(c.second);
            switch (hash_(itemName)) {
                case "self-ip"_hash:
                    ip = itemVal;
                    break;
                case "self-ip-v6"_hash:
                    ipv6 = itemVal;
                    break;
                case "private-key"_hash:
                    private_key = itemVal;
                    break;
                case "dns-server"_hash:
                    vArray = split(itemVal, ",");
                    for (auto &y: vArray)
                        dns_servers.emplace_back(trim(y));
                    break;
                case "mtu"_hash:
                    mtu = itemVal;
                    break;
                case "peer"_hash:
                    if (!peer.empty())
                        peer += ",";
                    peer += itemVal;
                    break;
                case "keepalive"_hash:
                    keepalive = itemVal;
                    break;
                case "preshared-key"_hash:
                case "pre-shared-key"_hash:
                    password = itemVal;
                    break;
            }
        }
    }

    wireguardConstruct(node, WG_DEFAULT_GROUP, remarks, "", "0", ip, ipv6, private_key, "", "", dns_servers,
                       mtu, keepalive, test_url, "", udp, "");
    if (!section.empty())
        node.WireGuardInterfaceName = section;
    if (!peer.empty() && peer.find('{') != std::string::npos) {
        peer = replaceAllDistinct(replaceAllDistinct(peer, "{", "("), "}", ")");
    }
    parsePeers(node, peer);
    // Apply defaults before copying the first peer into the legacy fields.
    for (auto &parsed_peer : node.WireGuardPeers) {
        if (parsed_peer.PreSharedKey.empty())
            parsed_peer.PreSharedKey = password;
        if (parsed_peer.KeepAlive == 0)
            parsed_peer.KeepAlive = node.KeepAlive;
    }
    syncLegacyWireGuardProjection(node);
    return !node.PrivateKey.empty() && !node.WireGuardLocalAddresses.empty() && !node.WireGuardPeers.empty();
}

bool readSurgeSnell(const string_array &configs, const std::string &remarks, Proxy &node) {
    const auto &server = configs[1], &port = configs[2];
    if (port == "0")
        return false;
    std::string version, obfs_uri, reuse_text, snell_mode, snell_udp_port, shadow_tls_password,
                shadow_tls_sni, shadow_tls_version, password, plugin, host, itemName, itemVal;
    tribool udp, tfo, scv, reuse;
    for (size_t i = 3; i < configs.size(); i++) {
        const size_t equal = configs[i].find('=');
        if (equal == std::string::npos)
            continue;
        itemName = toLower(trim(configs[i].substr(0, equal)));
        itemVal = stripProxyQuotes(
            configs[i].substr(equal + 1));
        switch (hash_(itemName)) {
            case "psk"_hash:
                password = itemVal;
                break;
            case "obfs"_hash:
                plugin = itemVal;
                break;
            case "obfs-host"_hash:
                host = itemVal;
                break;
            case "obfs-uri"_hash:
                obfs_uri = itemVal;
                break;
            case "reuse"_hash:
                reuse_text = itemVal;
                reuse = itemVal;
                break;
            case "mode"_hash:
                snell_mode = toLower(itemVal);
                break;
            case "udp-port"_hash:
                snell_udp_port = itemVal;
                break;
            case "udp-relay"_hash:
                udp = itemVal;
                break;
            case "tfo"_hash:
                tfo = itemVal;
                break;
            case "skip-cert-verify"_hash:
                scv = itemVal;
                break;
            case "version"_hash:
                version = itemVal;
                break;
            case "shadow-tls-password"_hash:
                shadow_tls_password = itemVal;
                break;
            case "shadow-tls-sni"_hash:
                shadow_tls_sni = itemVal;
                break;
            case "shadow-tls-version"_hash:
                shadow_tls_version = itemVal;
                break;
            default:
                continue;
        }
    }

    // An empty version defaults to v1. Explicit zero remains invalid.
    const int snell_version = version.empty()
                                  ? 1
                                  : to_int(version, 0);
    const uint16_t parsed_udp_port = parseUint16Option(
        snell_udp_port, 0);
    if (password.empty() || snell_version < 1 || snell_version > 6 ||
        (!reuse_text.empty() && reuse.is_undef()) ||
        (!snell_udp_port.empty() && (parsed_udp_port == 0 || snell_version < 3)))
        return false;

    // Snell v6 replaces the older obfs options with mode.
    if (snell_version == 6) {
        if (!plugin.empty() || !host.empty() || !obfs_uri.empty())
            return false;
        if (!snell_mode.empty() && snell_mode != "default" &&
            snell_mode != "unshaped" && snell_mode != "unsafe-raw")
            return false;
    } else {
        const bool valid_obfs = plugin.empty() || plugin == "http" ||
                                (plugin == "tls" && snell_version <= 3);
        if (!snell_mode.empty() || !valid_obfs || (!obfs_uri.empty() && plugin != "http"))
            return false;
    }

    const uint16_t parsed_shadow_version = parseUint16Option(
        shadow_tls_version, 0);
    const bool has_shadow_tls =
        !shadow_tls_password.empty() ||
        !shadow_tls_sni.empty() ||
        !shadow_tls_version.empty();
    // Shadow TLS has its own version numbering. Only v3 requires SNI.
    if (has_shadow_tls) {
        if (shadow_tls_password.empty() || !plugin.empty())
            return false;
        if (parsed_shadow_version != 0 && parsed_shadow_version != 2 && parsed_shadow_version != 3)
            return false;
        if (parsed_shadow_version == 3 && shadow_tls_sni.empty())
            return false;
    }
    snellConstruct(node, SNELL_DEFAULT_GROUP, remarks, server,
                   port, password, plugin, host, obfs_uri,
                   static_cast<uint16_t>(snell_version), reuse,
                   udp, tfo, scv);
    node.SnellMode = snell_mode;
    node.SnellUDPPort = parsed_udp_port;
    node.ShadowTLSPassword = shadow_tls_password;
    node.ShadowTLSSNI = shadow_tls_sni;
    node.ShadowTLSVersion = parsed_shadow_version;
    return true;
}

// The older Surge and Quantumult formats split on '=' and omit a final
// empty field. Only the positional and HTTP forms tolerate extra fields.
bool readOption(const std::string &field, std::string &key, std::string &value, bool strict) {
    const auto first = field.find('=');
    if (first == std::string::npos || first + 1 == field.size())
        return false;
    const auto next = field.find('=', first + 1);
    if (strict && next != std::string::npos && next + 1 < field.size())
        return false;
    key = trim(field.substr(0, first));
    value = trim(field.substr(first + 1, next - first - 1));
    return true;
}

std::string simpleObfsOptions(const std::string &mode, const std::string &host) {
    std::string options = "obfs=" + mode;
    if (!host.empty())
        options += ";obfs-host=" + host;
    return options;
}

void readWsHeaders(const std::string &value, std::string &host, std::string &edge) {
    for (const auto &entry : split(value, "|")) {
        const auto header = split(trim(entry), ":");
        if (header.size() != 2)
            continue;
        if (regMatch(header[0], "(?i)host"))
            host = trimQuote(header[1]);
        else if (regMatch(header[0], "(?i)edge"))
            edge = trimQuote(header[1]);
    }
}

bool readSurgeProxy(const string_array &configs, const std::string &remarks, Proxy &node) {
    const auto &kind = configs[0], &server = configs[1], &port = configs[2];
    const bool custom = kind == "custom", ss = kind == "ss", socks = kind == "socks5";
    const bool http = kind == "http", vmess = kind == "vmess", trojan = kind == "trojan";
    if (port == "0" || (custom && configs.size() < 5))
        return false;

    std::string username, password, method, sni, fp, host, path, edge, tls, net = "tcp", aead = "1";
    std::string obfs, obfs_host, key, value;
    tribool udp, tfo, scv, tls13;
    bool simple_obfs = false;
    if (custom) {
        // Surge 2 has positional credentials and a module URL at index 5.
        method = configs[3];
        password = configs[4];
    } else if (socks && configs.size() >= 5) {
        username = configs[3];
        password = configs[4];
    }
    const auto start = custom ? 6u : socks ? 5u : 3u;
    for (size_t i = start; i < configs.size(); ++i) {
        if (!readOption(configs[i], key, value, !(custom || ss || socks || http)))
            continue;
        switch (hash_(key)) {
            case "username"_hash:
                if (http || vmess)
                    username = value;
                break;
            case "password"_hash:
                if (!custom && !socks)
                    password = value;
                break;
            case "encrypt-method"_hash:
                if (ss)
                    method = value;
                break;
            case "obfs"_hash:
                simple_obfs = true;
                obfs = value;
                break;
            case "obfs-host"_hash:
                if (vmess)
                    host = value;
                else
                    obfs_host = value;
                break;
            case "shadow-tls-sni"_hash:
            case "shadow-tls-password"_hash:
            case "shadow-tls-version"_hash:
                // This Shadowsocks import path only handles simple-obfs.
                // Dropping a Shadow TLS handshake would change the connection.
                if (custom || ss)
                    return false;
                break;
            case "udp-relay"_hash:
                if (kind != "anytls")
                    udp = value;
                break;
            case "tfo"_hash:
                if (!http)
                    tfo = value;
                break;
            case "skip-cert-verify"_hash:
                if (!custom && !ss)
                    scv = value;
                break;
            case "sni"_hash:
                sni = value;
                break;
            case "fingerprint"_hash:
                fp = value;
                break;
            case "ws"_hash:
                net = value == "true" ? "ws" : "tcp";
                break;
            case "tls"_hash:
                tls = value == "true" ? "tls" : "";
                break;
            case "ws-path"_hash:
                path = value;
                break;
            case "ws-headers"_hash:
                if (vmess)
                    readWsHeaders(value, host, edge);
                break;
            case "tls13"_hash:
                tls13 = value;
                break;
            case "vmess-aead"_hash:
                // The VMess constructor expects an alterId, with zero enabling AEAD.
                aead = value == "true" ? "0" : "1";
                break;
        }
    }

    if (custom || ss)
        ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method,
                    simple_obfs ? "simple-obfs" : "", simple_obfs ? simpleObfsOptions(obfs, obfs_host) : "",
                    udp, tfo, scv);
    else if (socks)
        socksConstruct(node, SOCKS_DEFAULT_GROUP, remarks, server, port, username, password, udp, tfo, scv);
    else if (http)
        httpConstruct(node, HTTP_DEFAULT_GROUP, remarks, server, port, username, password, false, tfo, scv);
    else if (vmess)
        vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, server, port, "", username, aead, net, "auto",
                       path, host, edge, tls, "", {}, udp, tfo, scv, tls13);
    else if (trojan)
        trojanConstruct(node, TROJAN_DEFAULT_GROUP, remarks, server, port, password, "", sni, "", fp, sni,
                        {}, true, udp, tfo, scv);
    else
        anyTlSConstruct(node, ANYTLS_DEFAULT_GROUP, remarks, port, password, server, {}, fp, sni,
                        udp, tribool(), scv);
    return true;
}

bool readLegacyQuanX(const string_array &configs, const std::string &kind, Proxy &node) {
    const bool ss = kind == "shadowsocks", http = kind == "http", trojan = kind == "trojan";
    const bool xray = kind == "vmess" || kind == "vless";
    if (!ss && !http && !trojan && !xray)
        return false;
    const auto colon = configs.front().rfind(':');
    const auto server = trim(configs.front().substr(0, colon));
    const auto port = trim(configs.front().substr(colon + 1));
    if (port == "0")
        return false;

    std::string remarks = kind, method, username, password, protocol, protoparam;
    std::string plugin, mode, host, path, tls, fp, net = "tcp", aead = "1", key, value;
    tribool udp, tfo, scv, tls13;
    for (size_t i = 1; i < configs.size(); ++i) {
        if (!readOption(configs[i], key, value, true))
            continue;
        switch (hash_(key)) {
            case "method"_hash: method = value; break;
            case "username"_hash: username = value; break;
            case "password"_hash: password = value; break;
            case "tag"_hash: remarks = value; break;
            case "ssr-protocol"_hash: protocol = value; break;
            case "ssr-protocol-param"_hash: protoparam = value; break;
            case "udp-relay"_hash: udp = value; break;
            case "fast-open"_hash: tfo = value; break;
            case "tls13"_hash: tls13 = value; break;
            case "fp"_hash: fp = value; break;
            case "aead"_hash: aead = value == "true" ? "0" : "1"; break;
            case "tls-verification"_hash:
                if (trojan || http)
                    scv = value == "false";
                break;
            case "tls-host"_hash:
                if (trojan)
                    host = value;
                break;
            case "obfs-host"_hash:
                if (ss || xray)
                    host = value;
                break;
            case "obfs-uri"_hash:
                path = value;
                break;
            case "over-tls"_hash:
                // Xray takes a TLS mode. HTTP and Trojan compare the original boolean text.
                if (!ss)
                    tls = xray ? (value == "true" ? "tls" : "") : value;
                break;
            case "obfs"_hash:
                // Legacy QuanX uses obfs for both Shadowsocks plugins and Xray transports.
                if (ss) {
                    mode = value;
                    if (value == "http" || value == "tls")
                        plugin = "simple-obfs";
                    else if (value == "ws" || value == "wss") {
                        mode = "websocket";
                        plugin = "v2ray-plugin";
                        if (value == "wss")
                            tls = "tls";
                    }
                } else if (xray) {
                    if (value == "ws" || value == "wss")
                        net = "ws";
                    if (value == "over-tls" || value == "wss")
                        tls = "tls";
                }
                break;
        }
    }
    if (remarks.empty())
        remarks = server + ":" + port;
    if (ss) {
        std::string options;
        if (plugin == "simple-obfs") {
            options = simpleObfsOptions(mode, host);
        } else if (plugin == "v2ray-plugin") {
            if (host.empty() && !isIPv4(server) && !isIPv6(server))
                host = server;
            options = "mode=" + mode;
            if (!host.empty())
                options += ";host=" + host;
            if (!path.empty())
                options += ";path=" + path;
            options += ";" + tls;
        }
        // The ssr-protocol option distinguishes SSR from ordinary Shadowsocks.
        if (!protocol.empty())
            ssrConstruct(node, SSR_DEFAULT_GROUP, remarks, server, port, protocol, method,
                         mode, password, host, protoparam, udp, tfo, scv);
        else
            ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method,
                        plugin, options, udp, tfo, scv, tls13);
    } else if (http) {
        if (username == "none")
            username.clear();
        if (password == "none")
            password.clear();
        httpConstruct(node, HTTP_DEFAULT_GROUP, remarks, server, port, username, password,
                      tls == "true", tfo, scv, tls13);
    } else if (trojan) {
        trojanConstruct(node, TROJAN_DEFAULT_GROUP, remarks, server, port, password, "", host, "", fp,
                        host, {}, tls == "true", udp, tfo, scv, tls13);
    } else if (kind == "vmess") {
        vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, server, port, "", password, aead, net, method,
                       path, host, "", tls, "", {}, udp, tfo, scv, tls13);
    } else {
        vlessConstruct(node, XRAY_DEFAULT_GROUP, remarks, server, port, "", password, aead, net, method,
                       "chrome", "", path, host, "", tls, "", "", "", "", {}, "", udp, tfo, scv, tls13);
    }
    return true;
}

bool parseConfigLine(const std::string &line, CompiledRegex &assignment,
                     INIReader &ini, Proxy &node) {
    std::string remarks, config;
    if (!assignment.extract(line, {nullptr, &remarks, &config}))
        return false;
    const auto fields = splitProxyFields(config);
    if (fields.empty() || (fields.size() < 3 && fields.front() != "wireguard"))
        return false;

    // A recognized but invalid Loon/QuanX line must not fall through to
    // the permissive legacy syntax.
    const auto parsed = parseProxyLine(fields, remarks, node);
    if (parsed != ProxyLineResult::Unrecognized)
        return parsed == ProxyLineResult::Parsed;
    switch (hash_(fields.front())) {
        case "wireguard"_hash:
            return readSurgeWireGuard(fields, remarks, ini, node);
        case "snell"_hash:
            return readSurgeSnell(fields, remarks, node);
        case "direct"_hash:
        case "reject"_hash:
        case "reject-tinygif"_hash:
            return false;
        case "custom"_hash:
        case "ss"_hash:
        case "socks5"_hash:
        case "vmess"_hash:
        case "http"_hash:
        case "trojan"_hash:
        case "anytls"_hash:
            return readSurgeProxy(fields, remarks, node);
        default:
            return readLegacyQuanX(fields, remarks, node);
    }
}

} // namespace

namespace subparser {

bool explodeSurge(const std::string &surge, std::vector<Proxy> &nodes) {
    // Even WireGuard section references require a comma after the protocol.
    if (surge.find(',') == std::string::npos || surge.find('=') == std::string::npos)
        return false;

    INIReader ini;
    ini.store_isolated_line = true;
    ini.keep_empty_section = false;
    ini.allow_dup_section_titles = true;
    ini.set_isolated_items_section("Proxy");
    ini.add_direct_save_section("Proxy");
    ini.add_direct_save_section("server_local");
    if (surge.find("[Proxy]") != std::string::npos)
        ini.parse(regReplace(surge, R"(^[\S\s]*?\[)", "[", false));
    else
        ini.parse(surge);

    const auto before = nodes.size();
    CompiledRegex assignment(R"((.*?)\s*=\s*(.*))", CompiledRegexMode::Search);
    for (const auto *section : {"Proxy", "server_local"}) {
        const auto *entries = ini.section_items(section);
        if (!entries)
            continue;
        for (const auto &entry : *entries) {
            Proxy node;
            if (parseConfigLine(entry.second, assignment, ini, node))
                appendIndexedNode(nodes, std::move(node));
        }
    }
    return nodes.size() != before;
}

} // namespace subparser
