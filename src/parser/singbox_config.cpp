#include "json_config.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/redact.h"

#include <algorithm>

using namespace subparser;

namespace {

std::vector<std::string> jsonStringArray(const rapidjson::Value &value) {
    std::vector<std::string> result;
    if (value.IsString()) {
        result.emplace_back(value.GetString());
        return result;
    }
    if (!value.IsArray())
        return result;
    for (const auto &item : value.GetArray()) {
        std::string text;
        item >> text;
        if (!text.empty())
            result.emplace_back(std::move(text));
    }
    return result;
}

std::string jsonWireGuardReserved(const rapidjson::Value &value) {
    if (value.IsArray())
        return normalizeWireGuardReserved(join(jsonStringArray(value), ","));
    std::string result;
    value >> result;
    return normalizeWireGuardReserved(std::move(result));
}

WireGuardPeer parseSingBoxWireGuardPeer(const rapidjson::Value &value,
                                        bool endpoint_schema) {
    WireGuardPeer peer;
    if (!value.IsObject())
        return peer;
    peer.Hostname = GetMember(value, endpoint_schema ? "address" : "server");
    peer.Port = parseUint16Option(
        GetMember(value, endpoint_schema ? "port" : "server_port"), 0);
    peer.PublicKey = GetMember(value, "public_key");
    peer.PreSharedKey = GetMember(value, "pre_shared_key");
    if (value.HasMember("allowed_ips"))
        peer.AllowedIPs = normalizeWireGuardAllowedIPs(
            join(jsonStringArray(value["allowed_ips"]), ", "));
    if (value.HasMember("reserved"))
        peer.Reserved = jsonWireGuardReserved(value["reserved"]);
    std::string keepalive = GetMember(value, "persistent_keepalive_interval");
    if (!keepalive.empty() && keepalive.back() == 's')
        keepalive.pop_back();
    peer.KeepAlive = parseUint16Option(keepalive, 0);
    return peer;
}

bool explodeSingboxTransport(const rapidjson::Value &singboxNode, std::string &net, std::string &host,
                             std::string &path, std::string &edge) {
    if (singboxNode.HasMember("transport") && singboxNode["transport"].IsObject()) {
        const rapidjson::Value &transport = singboxNode["transport"];
        net = GetMember(transport, "type");
        switch (hash_(net)) {
            case "tcp"_hash:
                break;
            case "http"_hash: {
                if (transport.HasMember("host")) {
                    const rapidjson::Value &host_value = transport["host"];
                    if (host_value.IsString())
                        host = host_value.GetString();
                    else if (host_value.IsArray() && !host_value.Empty() && host_value[0].IsString())
                        host = host_value[0].GetString();
                    else
                        return false;
                }
                path = GetMember(transport, "path");
                break;
            }
            case "ws"_hash: {
                path = GetMember(transport, "path");
                if (transport.HasMember("headers") && transport["headers"].IsObject()) {
                    const rapidjson::Value &headers = transport["headers"];
                    host = GetMember(headers, "Host");
                    edge = GetMember(headers, "Edge");
                }
                break;
            }
            case "grpc"_hash: {
                path = GetMember(transport, "service_name");
                break;
            }
            case "httpupgrade"_hash: {
                host = GetMember(transport, "host");
                path = GetMember(transport, "path");
                break;
            }
            default:
                return false;
        }
    } else {
        net = "tcp";
        host.clear();
        edge.clear();
        path.clear();
    }
    return true;
}

std::string wireGuardAddressWithoutPrefix(const std::string &address) {
    const std::string cleaned = trim(address);
    const size_t slash = cleaned.find('/');
    return slash == std::string::npos ? cleaned : cleaned.substr(0, slash);
}

bool explodeSingboxWireGuardNode(const rapidjson::Value &singboxNode,
                                 bool endpoint_schema, Proxy &node) {
    if (!singboxNode.IsObject())
        return false;
    const std::string remarks = GetMember(singboxNode, "tag");
    string_array local_addresses;
    const char *address_key = endpoint_schema ? "address" : "local_address";
    if (singboxNode.HasMember(address_key))
        local_addresses = jsonStringArray(singboxNode[address_key]);
    if (local_addresses.empty()) {
        const std::string ip = GetMember(singboxNode, "inet4_bind_address");
        const std::string ipv6 = GetMember(singboxNode, "inet6_bind_address");
        if (!ip.empty())
            local_addresses.emplace_back(ip);
        if (!ipv6.empty())
            local_addresses.emplace_back(ipv6);
    }

    std::string self_ip, self_ipv6;
    for (const std::string &address : local_addresses) {
        const std::string bare = wireGuardAddressWithoutPrefix(address);
        if (self_ip.empty() && isIPv4(bare))
            self_ip = bare;
        else if (self_ipv6.empty() && isIPv6(bare))
            self_ipv6 = bare;
    }

    wireguardConstruct(node, WG_DEFAULT_GROUP, remarks, "", "0", self_ip,
                       self_ipv6, GetMember(singboxNode, "private_key"), "", "",
                       {}, GetMember(singboxNode, "mtu"), "0", "", "",
                       tribool(), "");
    node.WireGuardLocalAddresses = local_addresses;
    node.WireGuardInterfaceName = GetMember(singboxNode, "name");
    if (node.WireGuardInterfaceName.empty())
        node.WireGuardInterfaceName = GetMember(singboxNode, "interface_name");
    node.WireGuardListenPort = parseUint16Option(
        GetMember(singboxNode, "listen_port"), 0);
    node.WireGuardWorkers = parseUint16Option(
        GetMember(singboxNode, "workers"), 0);
    const char *system_key = endpoint_schema ? "system" : "system_interface";
    if (singboxNode.HasMember(system_key) && singboxNode[system_key].IsBool())
        node.WireGuardSystem = singboxNode[system_key].GetBool();

    node.WireGuardPeers.clear();
    if (singboxNode.HasMember("peers") && singboxNode["peers"].IsArray()) {
        for (const auto &peer_value : singboxNode["peers"].GetArray()) {
            WireGuardPeer peer = parseSingBoxWireGuardPeer(peer_value, endpoint_schema);
            if (validWireGuardPeer(peer))
                node.WireGuardPeers.emplace_back(std::move(peer));
        }
    } else if (!endpoint_schema) {
        WireGuardPeer peer;
        peer.Hostname = GetMember(singboxNode, "server");
        peer.Port = parseUint16Option(GetMember(singboxNode, "server_port"), 0);
        peer.PublicKey = GetMember(singboxNode, "peer_public_key");
        if (peer.PublicKey.empty())
            peer.PublicKey = GetMember(singboxNode, "public_key");
        peer.PreSharedKey = GetMember(singboxNode, "pre_shared_key");
        if (singboxNode.HasMember("reserved"))
            peer.Reserved = jsonWireGuardReserved(singboxNode["reserved"]);
        if (validWireGuardPeer(peer))
            node.WireGuardPeers.emplace_back(std::move(peer));
    }
    syncLegacyWireGuardProjection(node);
    return !node.PrivateKey.empty() && !node.WireGuardLocalAddresses.empty() &&
           !node.WireGuardPeers.empty();
}

bool singBoxSnellMembersSupported(const rapidjson::Value &value) {
    static constexpr const char *allowed[] = {
        "type",       "tag",          "server",      "server_port",
        "version",    "psk",          "userkey",     "reuse",
        "network",    "obfs_mode",    "obfs_host",   "mode",
        "tcp_fast_open",
    };
    for (auto member = value.MemberBegin(); member != value.MemberEnd(); ++member) {
        bool known = false;
        for (const char *name : allowed) {
            if (std::string_view(member->name.GetString(), member->name.GetStringLength()) == name) {
                known = true;
                break;
            }
        }
        if (!known)
            return false;
    }
    return true;
}

bool parseSingBoxSnellNetwork(const rapidjson::Value &value,
                              std::string &network) {
    bool has_tcp = false, has_udp = false;
    auto add_network = [&](const rapidjson::Value &item) {
        if (!item.IsString())
            return false;
        const std::string candidate = item.GetString();
        if (candidate == "tcp") {
            if (has_tcp)
                return false;
            has_tcp = true;
            return true;
        }
        if (candidate == "udp") {
            if (has_udp)
                return false;
            has_udp = true;
            return true;
        }
        return false;
    };

    if (value.IsString()) {
        if (!add_network(value))
            return false;
    } else if (value.IsArray()) {
        if (value.Empty())
            return false;
        for (const auto &item : value.GetArray()) {
            if (!add_network(item))
                return false;
        }
    } else {
        return false;
    }

    network = has_tcp && has_udp ? std::string() : has_tcp ? "tcp" : "udp";
    return has_tcp || has_udp;
}

bool explodeSingboxSnellNode(const rapidjson::Value &singboxNode,
                             Proxy &node) {
    auto reject = [](const char *reason) {
        writeLog(LOG_LEVEL_DEBUG,
                 "SINGBOX_SNELL_IMPORT_REJECTED reason=" +
                     std::string(reason));
        return false;
    };
    if (!singboxNode.IsObject() ||
        !singBoxSnellMembersSupported(singboxNode) ||
        !singboxNode.HasMember("server") ||
        !singboxNode["server"].IsString() ||
        !singboxNode.HasMember("server_port") ||
        !singboxNode["server_port"].IsUint() ||
        !singboxNode.HasMember("version") ||
        !singboxNode["version"].IsUint() ||
        !singboxNode.HasMember("psk") || !singboxNode["psk"].IsString())
        return reject("schema");

    const std::string server = singboxNode["server"].GetString();
    const unsigned int port = singboxNode["server_port"].GetUint();
    const unsigned int version = singboxNode["version"].GetUint();
    const std::string password = singboxNode["psk"].GetString();
    if (server.empty() || port == 0 || port > 65535 || password.empty() ||
        (version != 4 && version != 6))
        return reject("required-field");

    std::string remarks;
    if (singboxNode.HasMember("tag")) {
        if (!singboxNode["tag"].IsString())
            return reject("tag-type");
        remarks = singboxNode["tag"].GetString();
    }

    std::string userkey;
    if (singboxNode.HasMember("userkey")) {
        if (!singboxNode["userkey"].IsString())
            return reject("userkey-type");
        userkey = singboxNode["userkey"].GetString();
        if (userkey.size() > 255)
            return reject("userkey-length");
    }

    tribool reuse, tfo;
    if (singboxNode.HasMember("reuse")) {
        if (!singboxNode["reuse"].IsBool())
            return reject("reuse-type");
        reuse = singboxNode["reuse"].GetBool();
    }
    if (singboxNode.HasMember("tcp_fast_open")) {
        if (!singboxNode["tcp_fast_open"].IsBool())
            return reject("tcp-fast-open-type");
        tfo = singboxNode["tcp_fast_open"].GetBool();
    }

    std::string network;
    if (singboxNode.HasMember("network") &&
        !parseSingBoxSnellNetwork(singboxNode["network"], network))
        return reject("network");

    std::string obfs, obfs_host, mode;
    if (singboxNode.HasMember("obfs_mode")) {
        if (!singboxNode["obfs_mode"].IsString())
            return reject("obfs-mode-type");
        obfs = singboxNode["obfs_mode"].GetString();
    }
    if (singboxNode.HasMember("obfs_host")) {
        if (!singboxNode["obfs_host"].IsString())
            return reject("obfs-host-type");
        obfs_host = singboxNode["obfs_host"].GetString();
    }
    if (singboxNode.HasMember("mode")) {
        if (!singboxNode["mode"].IsString())
            return reject("mode-type");
        mode = singboxNode["mode"].GetString();
    }

    // Version 4 uses HTTP obfuscation and accepts "none" for a bare connection.
    // Version 6 uses mode instead and imposes its own PSK length limits.
    if (version == 4) {
        if (!mode.empty() || (obfs != "" && obfs != "none" && obfs != "http") ||
            (!obfs_host.empty() && obfs != "http"))
            return reject("version-4-fields");
        if (obfs == "none")
            obfs.clear();
    } else {
        if (password.size() < 12 || password.size() > 255 || !obfs.empty() ||
            !obfs_host.empty() ||
            (mode != "" && mode != "default" && mode != "unshaped" &&
             mode != "unsafe-raw"))
            return reject("version-6-fields");
    }

    // An empty network means both transports. Preserve UDP-only separately
    // because the shared UDP flag cannot distinguish it from that default.
    snellConstruct(node, SNELL_DEFAULT_GROUP, remarks, server,
                   std::to_string(port), password, obfs, obfs_host, "",
                   static_cast<uint16_t>(version), reuse,
                   network == "tcp" ? tribool(false) : tribool(true), tfo,
                   tribool());
    node.SnellUserKey = userkey;
    node.SnellNetwork = network;
    node.SnellMode = mode;
    return true;
}

void readSingboxSurgeVlessOptions(const rapidjson::Value &singboxNode, Proxy &node) {
    node.UnderlyingProxy = GetMember(singboxNode, "detour");
    if (singboxNode.HasMember("tls") && singboxNode["tls"].IsObject()) {
        const auto &tls = singboxNode["tls"];
        if (tls.HasMember("reality") && tls["reality"].IsObject()) {
            const auto &reality = tls["reality"];
            if (reality.HasMember("enabled") && reality["enabled"].IsFalse()) {
                node.PublicKey.clear();
                node.ShortId.clear();
                node.TLSSecure = tls.HasMember("enabled") && tls["enabled"].IsTrue();
                node.TLSStr = node.TLSSecure ? "tls" : "";
            }
        }
        for (const auto &field : tls.GetObject()) {
            const std::string_view key = field.name.GetString();
            if (key != "enabled" && key != "server_name" && key != "insecure" &&
                key != "alpn" && key != "reality" && key != "utls" && key != "disable_sni")
                node.VlessSurgeCompatible = false;
        }
    }
    if (singboxNode.HasMember("transport") && singboxNode["transport"].IsObject()) {
        const auto &transport = singboxNode["transport"];
        if (transport.HasMember("headers") && transport["headers"].IsObject()) {
            for (const auto &header : transport["headers"].GetObject()) {
                if (header.value.IsString())
                    addVlessHeader(node, header.name.GetString(), header.value.GetString());
                else
                    node.VlessSurgeCompatible = false;
            }
        }
        if (transport.HasMember("max_early_data") && GetMember(transport, "max_early_data") != "0")
            node.VlessSurgeCompatible = false;
    }
}

bool normalizeHysteriaNetwork(std::string &network) {
    network = toLower(trim(network));
    return network.empty() || network == "tcp" || network == "udp";
}

struct SingboxProxy {
    explicit SingboxProxy(const rapidjson::Value &source) : singboxNode(source) {}

    const rapidjson::Value &singboxNode;
    std::string ps, server, port, tls, sni, host, fingerprint, public_key, pbk, sid, alpn;
    std::vector<std::string> alpnList;
    tribool udp, tfo, scv, disableSni;

    bool parse(Proxy &node, bool surge_vless);
    bool readTls();
    bool readXray(Proxy &node, const std::string &type, bool surge_vless);
    bool readHysteria(Proxy &node, bool version2);
    bool readNaive(Proxy &node);
};

bool SingboxProxy::readTls() {
    if (!singboxNode.HasMember("tls") || !singboxNode["tls"].IsObject()) {
        tls = "false";
        return true;
    }
    const auto &tlsObj = singboxNode["tls"];
    if (tlsObj.HasMember("enabled") && tlsObj["enabled"].IsTrue())
        tls = "tls";
    sni = GetMember(tlsObj, "server_name");
    if (tlsObj.HasMember("alpn")) {
        if (!tlsObj["alpn"].IsArray())
            return false;
        for (const auto &item : tlsObj["alpn"].GetArray()) {
            if (!item.IsString())
                return false;
            alpnList.emplace_back(item.GetString());
        }
        if (!alpnList.empty())
            alpn = alpnList.front();
    }
    if (tlsObj.HasMember("insecure") && tlsObj["insecure"].IsBool()) {
        scv = tlsObj["insecure"].GetBool();
    }
    if (tlsObj.HasMember("disable_sni") && tlsObj["disable_sni"].IsBool()) {
        disableSni = tlsObj["disable_sni"].GetBool();
    }
    if (tlsObj.HasMember("certificate") && tlsObj["certificate"].IsString()) {
        public_key = tlsObj["certificate"].GetString();
    }
    if (tlsObj.HasMember("reality") && tlsObj["reality"].IsObject()) {
        tls = "reality";
        const auto &reality = tlsObj["reality"];
        if (reality.HasMember("server_name") && reality["server_name"].IsString()) {
            host = reality["server_name"].GetString();
        }
        if (reality.HasMember("public_key") && reality["public_key"].IsString()) {
            pbk = reality["public_key"].GetString();
        }
        if (reality.HasMember("short_id") && reality["short_id"].IsString()) {
            sid = reality["short_id"].GetString();
        }
    }
    if (tlsObj.HasMember("utls") && tlsObj["utls"].IsObject()) {
        if (const auto &utls = tlsObj["utls"];
            utls.HasMember("fingerprint") && utls["fingerprint"].IsString()) {
            fingerprint = utls["fingerprint"].GetString();
        }
    }
    return true;
}

bool SingboxProxy::parse(Proxy &node, bool surge_vless) {
    if (!singboxNode.IsObject() || !singboxNode.HasMember("type") || !singboxNode["type"].IsString())
        return false;
    const std::string proxytype = singboxNode["type"].GetString();
    ps = GetMember(singboxNode, "tag");
    server = GetMember(singboxNode, "server");
    port = GetMember(singboxNode, "server_port");
    tfo = GetMember(singboxNode, "tcp_fast_open");
    if (!readTls())
        return false;
    switch (hash_(proxytype)) {
        case "vmess"_hash:
        case "vless"_hash:
        case "trojan"_hash:
            return readXray(node, proxytype, surge_vless);
        case "shadowsocks"_hash:
            ssConstruct(node, SS_DEFAULT_GROUP, ps, server, port, GetMember(singboxNode, "password"),
                        GetMember(singboxNode, "method"), GetMember(singboxNode, "plugin"),
                        GetMember(singboxNode, "plugin_opts"), udp, tfo, scv);
            break;
        case "snell"_hash:
            return explodeSingboxSnellNode(singboxNode, node);
        case "wireguard"_hash:
            // The endpoints array uses a separate WireGuard schema.
            return explodeSingboxWireGuardNode(singboxNode, false, node);
        case "http"_hash:
            httpConstruct(node, "", ps, server, port, GetMember(singboxNode, "username"),
                          GetMember(singboxNode, "password"), tls == "tls", tfo, scv);
            break;
        case "socks"_hash:
            socksConstruct(node, SOCKS_DEFAULT_GROUP, ps, server, port, GetMember(singboxNode, "username"),
                           GetMember(singboxNode, "password"));
            break;
        case "hysteria"_hash:
        case "hysteria2"_hash:
            return readHysteria(node, proxytype == "hysteria2");
        case "anytls"_hash: {
            std::string password;
            uint16_t idle_check, idle_timeout, min_idle;
            if (tls != "tls" && tls != "reality")
                return false;
            password = GetMember(singboxNode, "password");
            idle_check = parseUint16Option(
                GetMember(singboxNode, "idle_session_check_interval"), 30, true);
            idle_timeout = parseUint16Option(
                GetMember(singboxNode, "idle_session_timeout"), 30, true);
            min_idle = parseUint16Option(
                GetMember(singboxNode, "min_idle_session"), 0);
            anyTlSConstruct(node, ANYTLS_DEFAULT_GROUP, ps, port, password, server, alpnList, fingerprint,
                            sni,
                            udp,
                            tribool(), scv, tribool(), "", idle_check, idle_timeout, min_idle);
            node.TLSStr = tls;
            node.TLSSecure = true;
            node.PublicKey = pbk;
            node.ShortId = sid;
            break;
        }
        case "naive"_hash:
            return readNaive(node);
        case "tuic"_hash: {
            std::string password, id, congestion_control, udp_relay_mode;
            tribool rrt;
            password = GetMember(singboxNode, "password");
            id = GetMember(singboxNode, "uuid");
            congestion_control = GetMember(singboxNode, "congestion_control");
            if (singboxNode.HasMember("zero_rtt_handshake") && singboxNode["zero_rtt_handshake"].IsBool()) {
                rrt = singboxNode["zero_rtt_handshake"].GetBool();
            }
            udp_relay_mode = GetMember(singboxNode, "udp_relay_mode");
            tuicConstruct(node, TUIC_DEFAULT_GROUP, ps, server, port, password, congestion_control, alpn,
                          sni, id, udp_relay_mode, "",
                          tribool(),
                          tribool(), scv, rrt, disableSni);
            node.AlpnList = std::move(alpnList);
            node.TLSStr = tls.empty() ? "tls" : tls;
            node.PublicKey = pbk;
            node.ShortId = sid;
            node.Fingerprint = fingerprint;
            break;
        }
        default:
            return false;
    }
    return true;
}

bool SingboxProxy::readNaive(Proxy &node) {
    if (tls != "tls" && tls != "reality")
        return false;
    const auto user = GetMember(singboxNode, "username");
    const auto password = GetMember(singboxNode, "password");
    if (password.empty())
        return false;

    bool naive_quic = false;
    uint32_t insecure_concurrency = 0;
    if (singboxNode.HasMember("quic")) {
        if (!singboxNode["quic"].IsBool())
            return false;
        naive_quic = singboxNode["quic"].GetBool();
    }
    if (singboxNode.HasMember("insecure_concurrency")) {
        if (!singboxNode["insecure_concurrency"].IsUint())
            return false;
        insecure_concurrency = singboxNode["insecure_concurrency"].GetUint();
    }
    naiveConstruct(node, NAIVE_DEFAULT_GROUP, ps, port, user, password, server, alpnList,
                   fingerprint, sni, scv, naive_quic, insecure_concurrency);
    node.TLSStr = tls;
    node.PublicKey = pbk;
    node.ShortId = sid;
    node.CongestionControl = GetMember(singboxNode, "quic_congestion_control");
    if (singboxNode.HasMember("udp_over_tcp")) {
        if (!singboxNode["udp_over_tcp"].IsBool())
            return false;
        node.NaiveUot = singboxNode["udp_over_tcp"].GetBool();
    }
    return true;
}

bool SingboxProxy::readXray(Proxy &node, const std::string &type, bool surge_vless) {
    std::string net, path, edge;
    if (!explodeSingboxTransport(singboxNode, net, host, path, edge))
        return false;
    if (type == "vmess") {
        const auto id = GetMember(singboxNode, "uuid");
        if (id.length() < 36)
            return false;
        vmessConstruct(node, V2RAY_DEFAULT_GROUP, ps, server, port, "", id,
                       GetMember(singboxNode, "alter_id"), net, GetMember(singboxNode, "security"),
                       path, host, edge, tls, sni, alpnList, udp, tfo, scv);
        node.Fingerprint = fingerprint;
    } else if (type == "trojan") {
        if (tls != "tls" && tls != "reality")
            return false;
        trojanConstruct(node, TROJAN_DEFAULT_GROUP, ps, server, port, GetMember(singboxNode, "password"),
                        net, host, path, fingerprint, sni, alpnList, true, udp, tfo, scv);
        node.TLSStr = tls;
    } else {
        vlessConstruct(node, XRAY_DEFAULT_GROUP, ps, server, port, "none", GetMember(singboxNode, "uuid"),
                       "0", net, "auto", GetMember(singboxNode, "flow"), "", path, host, "", tls, pbk, sid,
                       fingerprint, sni, alpnList, GetMember(singboxNode, "packet_encoding"), udp);
        node.SingBoxVlessTCPFastOpen = tfo;
        if (surge_vless) {
            node.AllowInsecure = scv;
            node.TCPFastOpen = tfo;
            if (disableSni)
                node.ServerName = "off";
            readSingboxSurgeVlessOptions(singboxNode, node);
        }
    }
    if (type != "vless") {
        node.PublicKey = pbk;
        node.ShortId = sid;
    }
    if (net == "grpc") {
        node.GRPCServiceName = path;
        node.GRPCMode = "gun";
    }
    return true;
}

bool readHysteriaNetwork(const rapidjson::Value &value, std::string &network) {
    if (value.IsString()) {
        network = value.GetString();
        return normalizeHysteriaNetwork(network);
    }
    if (!value.IsArray() || value.Empty())
        return false;
    bool tcp = false, udp = false;
    for (const auto &item : value.GetArray()) {
        if (!item.IsString())
            return false;
        std::string candidate = item.GetString();
        if (!normalizeHysteriaNetwork(candidate) || candidate.empty())
            return false;
        tcp = tcp || candidate == "tcp";
        udp = udp || candidate == "udp";
    }
    network = tcp && udp ? "" : tcp ? "tcp" : "udp";
    return true;
}

bool readHysteriaPorts(const rapidjson::Value &value, bool version2, std::string &ports,
                       std::string &port) {
    if (version2 && !value.IsArray())
        return true;
    uint16_t first = 0;
    if (!version2 && value.IsString()) {
        if (!normalizeHysteriaPortSpec(value.GetString(), ports, first))
            return false;
    } else {
        if (!value.IsArray() || value.Empty())
            return false;
        string_array ranges;
        for (const auto &item : value.GetArray()) {
            if (!item.IsString())
                return false;
            std::string range = item.GetString();
            if (version2) {
                std::replace(range.begin(), range.end(), ':', '-');
                uint16_t start;
                if (!validHysteria2PortToken(range, start))
                    return false;
                if (ranges.empty())
                    first = start;
            }
            ranges.emplace_back(std::move(range));
        }
        if (version2)
            ports = join(ranges, ",");
        else if (!normalizeHysteriaPortSpec(join(ranges, ","), ports, first))
            return false;
    }
    port = std::to_string(first);
    return true;
}

bool SingboxProxy::readHysteria(Proxy &node, bool version2) {
    std::string ports, up, down;
    up = GetMember(singboxNode, "up");
    if (up.empty())
        up = GetMember(singboxNode, "up_mbps");
    down = GetMember(singboxNode, "down");
    if (down.empty())
        down = GetMember(singboxNode, "down_mbps");
    if (singboxNode.HasMember("server_ports") &&
        !readHysteriaPorts(singboxNode["server_ports"], version2, ports, port))
        return false;
    if (version2) {
        std::string obfs, password;
        if (singboxNode.HasMember("obfs") && singboxNode["obfs"].IsObject()) {
            const auto &settings = singboxNode["obfs"];
            obfs = GetMember(settings, "type");
            password = GetMember(settings, "password");
        }
        hysteria2Construct(node, HYSTERIA2_DEFAULT_GROUP, ps, server, port, GetMember(singboxNode, "password"),
                           host, up, down, alpn, obfs, password, sni, public_key, ports, udp, tfo, scv);
    } else {
        if (tls != "tls" || up.empty() || down.empty() || !validSharePort(port))
            return false;
        std::string network;
        if (singboxNode.HasMember("network") && !readHysteriaNetwork(singboxNode["network"], network))
            return false;
        auto interval = GetMember(singboxNode, "hop_interval");
        if (!validHysteriaHopInterval(interval))
            return false;
        hysteriaConstruct(node, HYSTERIA_DEFAULT_GROUP, ps, server, port, "udp",
                          GetMember(singboxNode, "auth"), GetMember(singboxNode, "auth_str"), sni, up, down,
                          alpn, GetMember(singboxNode, "obfs"), "", ports, sni, udp, tfo, scv);
        node.TransferProtocol = std::move(network);
        node.HysteriaHopInterval = std::move(interval);
        node.TLSSecure = true;
    }
    node.AlpnList = std::move(alpnList);
    return true;
}

} // namespace

namespace subparser {

bool parseSingbox(const rapidjson::Value &json, std::vector<Proxy> &nodes, bool surge_vless) {
    const auto before = nodes.size();
    try {
        if (json.HasMember("outbounds") && json["outbounds"].IsArray()) {
            for (const auto &item : json["outbounds"].GetArray()) {
                SingboxProxy proxy{item};
                Proxy node;
                if (proxy.parse(node, surge_vless))
                    appendIndexedNode(nodes, std::move(node));
            }
        }
        if (json.HasMember("endpoints") && json["endpoints"].IsArray()) {
            for (const auto &endpoint : json["endpoints"].GetArray()) {
                if (GetMember(endpoint, "type") != "wireguard")
                    continue;
                Proxy node;
                if (explodeSingboxWireGuardNode(endpoint, true, node))
                    appendIndexedNode(nodes, std::move(node));
            }
        }
    } catch (const std::exception &e) {
        writeLog(LOG_LEVEL_ERROR, "SINGBOX_PARSE_FAILED detail=" + summarizeSensitiveTextForLog(e.what()));
        throw;
    }
    return nodes.size() > before;
}

} // namespace subparser
