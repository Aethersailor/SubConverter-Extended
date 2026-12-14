#include "json_config.h"
#include "share_uri.h"
#include "utils/base64/base64.h"
#include "utils/network.h"
#include "utils/regexp.h"

#include <algorithm>
#include <string_view>
#include <unordered_set>

using namespace subparser;

namespace {

const rapidjson::Value *objectMember(const rapidjson::Value &object, const char *name) {
    const auto member = object.FindMember(name);
    return member != object.MemberEnd() && member->value.IsObject() ? &member->value : nullptr;
}

const rapidjson::Value *arrayMember(const rapidjson::Value &object, const char *name) {
    const auto member = object.FindMember(name);
    return member != object.MemberEnd() && member->value.IsArray() ? &member->value : nullptr;
}

// V2Ray and sing-box both use outbounds. Only the first VMess server is
// supported by the legacy V2Ray importer.
const rapidjson::Value *vmessServer(const rapidjson::Value &outbounds) {
    if (outbounds.Empty() || GetMember(outbounds[0], "protocol") != "vmess")
        return nullptr;
    const auto *settings = objectMember(outbounds[0], "settings");
    const auto *servers = settings ? arrayMember(*settings, "vnext") : nullptr;
    if (!servers || servers->Empty() || !(*servers)[0].IsObject())
        return nullptr;
    const auto *users = arrayMember((*servers)[0], "users");
    return users && !users->Empty() && (*users)[0].IsObject() ? &(*servers)[0] : nullptr;
}

void parseVmessOutbound(const rapidjson::Value &outbound, const rapidjson::Value &server,
                        const std::string &content, std::vector<Proxy> &nodes) {
    const auto add = GetMember(server, "address");
    const auto port = GetMember(server, "port");
    if (port == "0")
        return;
    const auto &user = server["users"][0];
    std::string net, tls, sni, type, path, host, edge;
    std::string streamset = "streamSettings", tcpset = "tcpSettings", wsset = "wsSettings";
    regExtract(content, "((?i)streamsettings)", {nullptr, &streamset});
    regExtract(content, "((?i)tcpsettings)", {nullptr, &tcpset});
    regExtract(content, "((?i)wssettings)", {nullptr, &wsset});

    const auto readHeaders = [&](const rapidjson::Value &settings) {
        if (settings.HasMember("headers")) {
            host = GetMember(settings["headers"], "Host");
            edge = GetMember(settings["headers"], "Edge");
        }
    };
    if (const auto *stream = objectMember(outbound, streamset.c_str())) {
        net = GetMember(*stream, "network");
        tls = GetMember(*stream, "security");
        if (tls == "tls" && stream->HasMember("tlsSettings"))
            sni = GetMember((*stream)["tlsSettings"], "serverName");
        if (net == "ws") {
            if (const auto *ws = objectMember(*stream, wsset.c_str())) {
                path = GetMember(*ws, "path");
                readHeaders(*ws);
            }
        }
        const auto *tcp = objectMember(*stream, tcpset.c_str());
        if (const auto *header = tcp ? objectMember(*tcp, "header") : nullptr) {
            type = GetMember(*header, "type");
            if (const auto *request = type == "http" ? objectMember(*header, "request") : nullptr) {
                if (const auto *paths = arrayMember(*request, "path"); paths && !paths->Empty())
                    (*paths)[0] >> path;
                readHeaders(*request);
            }
        }
    }

    Proxy node;
    vmessConstruct(node, V2RAY_DEFAULT_GROUP, add + ":" + port, add, port, type, GetMember(user, "id"),
                   GetMember(user, "alterId"), net, GetMember(user, "security"), path, host, edge, tls, sni, {});
    nodes.emplace_back(std::move(node));
}

void parseVmessList(const rapidjson::Value &json, std::vector<Proxy> &nodes) {
    if (json.HasMember("outbounds"))
        return;

    // Legacy exports assign protocol-specific groups. Validate the metadata
    // without looking up optional subids that never affect the output.
    for (const auto &subscription : json["subItem"].GetArray()) {
        (void)subscription["id"].GetString();
        (void)subscription["remarks"].GetString();
    }
    for (const auto &item : json["vmess"].GetArray()) {
        if (item["address"].IsNull() || item["port"].IsNull() || item["id"].IsNull())
            continue;
        std::string add, ps;
        item["remarks"] >> ps;
        item["address"] >> add;
        const auto port = GetMember(item, "port");
        if (port == "0")
            continue;
        if (ps.empty())
            ps = add + ":" + port;
        const tribool scv(GetMember(item, "allowInsecure"));
        Proxy node;
        int configType;
        item["configType"] >> configType;
        switch (configType) {
            case 1: {
                std::string type, id, aid, net, path, host, tls, cipher, sni;
                item["headerType"] >> type;
                item["id"] >> id;
                item["alterId"] >> aid;
                item["network"] >> net;
                item["path"] >> path;
                item["requestHost"] >> host;
                item["streamSecurity"] >> tls;
                item["security"] >> cipher;
                item["sni"] >> sni;
                vmessConstruct(node, V2RAY_DEFAULT_GROUP, ps, add, port, type, id, aid, net, cipher, path,
                               host, "", tls, sni, {}, {}, {}, scv);
                break;
            }
            case 3: {
                std::string password, cipher;
                item["id"] >> password;
                item["security"] >> cipher;
                ssConstruct(node, SS_DEFAULT_GROUP, ps, add, port, password, cipher, "", "", {}, {}, scv);
                break;
            }
            case 4:
                socksConstruct(node, SOCKS_DEFAULT_GROUP, ps, add, port, "", "", {}, {}, scv);
                break;
            default:
                continue;
        }
        appendIndexedNode(nodes, std::move(node));
    }
}

bool containsSsServer(const rapidjson::Value &servers) {
    return std::any_of(servers.Begin(), servers.End(), [](const rapidjson::Value &item) {
        return item.IsObject() && item.HasMember("server") && item.HasMember("server_port") &&
               item.HasMember("method") && item.HasMember("password");
    });
}

void parseSsList(const rapidjson::Value &servers, const std::string &group, std::vector<Proxy> &nodes) {
    if (hasLineBreak({group}))
        return;
    for (const auto &item : servers.GetArray()) {
        if (!item.IsObject())
            continue;
        const auto server = GetMember(item, "server");
        const auto port = GetMember(item, "server_port");
        if (server.empty() || !validSharePort(port))
            continue;
        const auto password = GetMember(item, "password");
        const auto method = GetMember(item, "method");
        auto remarks = GetMember(item, "remarks");
        const auto plugin = GetMember(item, "plugin");
        const auto options = GetMember(item, "plugin_opts");
        if (password.empty() || method.empty() ||
            hasLineBreak({server, remarks, password, method, plugin, options}))
            continue;
        if (remarks.empty())
            remarks = server + ":" + port;
        Proxy node;
        ssConstruct(node, group, remarks, server, port, password, method, plugin, options);
        appendIndexedNode(nodes, std::move(node));
    }
}

void parseSsConfig(const rapidjson::Value &json, std::vector<Proxy> &nodes) {
    const auto *servers = arrayMember(json, "servers");
    if (!servers)
        servers = arrayMember(json, "configs");
    if (!servers)
        return;
    std::string group = SS_DEFAULT_GROUP;
    GetMember(json, "remarks", group);
    parseSsList(*servers, group, nodes);
}

void parseSsrConfig(const rapidjson::Value &json, std::vector<Proxy> &nodes) {
    std::string remarks, group, server, port, method, password, protocol, protoparam, obfs, obfsparam, plugin,
            pluginopts;

    if (json.HasMember("local_port") && json.HasMember("local_address")) //single libev config
    {
        Proxy node;
        server = GetMember(json, "server");
        port = GetMember(json, "server_port");
        password = GetMember(json, "password");
        if (server.empty() || !validSharePort(port) || password.empty())
            return;
        remarks = server + ":" + port;
        method = GetMember(json, "method");
        obfs = GetMember(json, "obfs");
        protocol = GetMember(json, "protocol");
        if (method.empty() || hasLineBreak({server, method, password, obfs, protocol}))
            return;
        if (isPlainShadowsocks(method, protocol, obfs)) {
            plugin = GetMember(json, "plugin");
            pluginopts = GetMember(json, "plugin_opts");
            if (hasLineBreak({plugin, pluginopts}))
                return;
            ssConstruct(node, SS_DEFAULT_GROUP, remarks, server, port, password, method, plugin, pluginopts);
        } else {
            if (protocol.empty() || obfs.empty())
                return;
            protoparam = GetMember(json, "protocol_param");
            obfsparam = GetMember(json, "obfs_param");
            if (hasLineBreak({protoparam, obfsparam}))
                return;
            ssrConstruct(node, SSR_DEFAULT_GROUP, remarks, server, port, protocol, method, obfs, password, obfsparam,
                         protoparam);
        }
        nodes.emplace_back(std::move(node));
        return;
    }

    if (!json.HasMember("configs") || !json["configs"].IsArray())
        return;
    for (const auto &item : json["configs"].GetArray()) {
        if (!item.IsObject())
            continue;
        Proxy node;
        group = GetMember(item, "group");
        if (group.empty())
            group = SSR_DEFAULT_GROUP;
        remarks = GetMember(item, "remarks");
        server = GetMember(item, "server");
        port = GetMember(item, "server_port");
        if (server.empty() || !validSharePort(port))
            continue;
        if (remarks.empty())
            remarks = server + ":" + port;

        password = GetMember(item, "password");
        method = GetMember(item, "method");

        protocol = GetMember(item, "protocol");
        protoparam = GetMember(item, "protocolparam");
        obfs = GetMember(item, "obfs");
        obfsparam = GetMember(item, "obfsparam");

        if (password.empty() || method.empty() ||
            hasLineBreak({server, group, remarks, password, method, protocol, protoparam, obfs, obfsparam}))
            continue;

        ssrConstruct(node, group, remarks, server, port, protocol, method, obfs, password, obfsparam, protoparam);
        appendIndexedNode(nodes, std::move(node));
    }
}

void parseSSTap(const rapidjson::Value &json, std::vector<Proxy> &nodes) {
    std::string configType, group, remarks, server, port;
    std::string cipher;
    std::string user, pass;
    std::string protocol, protoparam, obfs, obfsparam;
    for (const auto &item : json["configs"].GetArray()) {
        Proxy node;
        item["group"] >> group;
        item["remarks"] >> remarks;
        item["server"] >> server;
        port = GetMember(item, "server_port");
        if (port == "0")
            continue;

        if (remarks.empty())
            remarks = server + ":" + port;

        item["password"] >> pass;
        item["type"] >> configType;
        switch (to_int(configType, 0)) {
            case 5: //socks 5
                item["username"] >> user;
                socksConstruct(node, group, remarks, server, port, user, pass);
                break;
            case 6: //ss/ssr
                item["protocol"] >> protocol;
                item["obfs"] >> obfs;
                item["method"] >> cipher;
                if (supportsSsCipher(cipher) && protocol == "origin" &&
                    obfs == "plain") //is ss
                {
                    ssConstruct(node, group, remarks, server, port, pass, cipher, "", "");
                } else //is ssr cipher
                {
                    item["obfsparam"] >> obfsparam;
                    item["protocolparam"] >> protoparam;
                    ssrConstruct(node, group, remarks, server, port, protocol, cipher, obfs, pass, obfsparam,
                                 protoparam);
                }
                break;
            default:
                continue;
        }

        appendIndexedNode(nodes, std::move(node));
    }
}

std::string firstNetchMember(const rapidjson::Value &value,
                             std::initializer_list<const char *> keys) {
    for (const char *key : keys) {
        const std::string result = GetMember(value, key);
        if (!result.empty())
            return result;
    }
    return {};
}

std::string normalizeNetchTLS(const rapidjson::Value &value,
                              const std::string &fallback = {}) {
    std::string tls = toLower(trim(firstNetchMember(
        value, {"TLSSecureType", "TLSSecure", "Security"})));
    if (tls.empty())
        return fallback;
    if (tls == "true" || tls == "1")
        return "tls";
    if (tls == "false" || tls == "0")
        return "none";
    return tls;
}

bool parseNetchNode(const rapidjson::Value &json, Proxy &node) {
    if (!json.IsObject())
        return false;

    const std::string type = toLower(trim(GetMember(json, "Type")));
    std::string group = GetMember(json, "Group");
    std::string remark = GetMember(json, "Remark");
    const std::string address = trim(GetMember(json, "Hostname"));
    const std::string port = GetMember(json, "Port");
    if (type.empty() || address.empty() ||
        address.find_first_of("\r\n") != std::string::npos ||
        !validSharePort(port))
        return false;

    const tribool udp(GetMember(json, "EnableUDP"));
    const tribool tfo(GetMember(json, "EnableTFO"));
    const tribool scv(GetMember(json, "AllowInsecure"));
    const std::string password = GetMember(json, "Password");
    const std::string method = GetMember(json, "EncryptMethod");
    const std::string fingerprint = firstNetchMember(
        json, {"FingerPrint", "Fingerprint"});
    if (remark.empty())
        remark = address + ":" + port;

    if (type == "ss" || type == "ssr") {
        if (method.empty() || password.empty())
            return false;
        const auto protocol = GetMember(json, "Protocol");
        const auto obfs = GetMember(json, "OBFS");
        // Netch can label a plain SS profile as SSR. Check the cipher
        // before treating origin/plain as ordinary Shadowsocks.
        if (type == "ss" || isPlainShadowsocks(method, protocol, obfs)) {
            if (group.empty())
                group = SS_DEFAULT_GROUP;
            ssConstruct(node, group, remark, address, port, password, method,
                        GetMember(json, "Plugin"), GetMember(json, "PluginOption"),
                        udp, tfo, scv);
        } else {
            if (protocol.empty() || obfs.empty())
                return false;
            if (group.empty())
                group = SSR_DEFAULT_GROUP;
            ssrConstruct(node, group, remark, address, port, protocol, method,
                         obfs, password, GetMember(json, "OBFSParam"),
                         GetMember(json, "ProtocolParam"), udp, tfo, scv);
        }
    } else if (type == "vmess" || type == "vless") {
        std::string transport = normalizeXrayTransport(
            GetMember(json, "TransferProtocol"));
        const std::string fake_type = GetMember(json, "FakeType");
        // The shared Xray constructors pass QUIC security and secret
        // through the host and path arguments.
        const std::string transport_host = GetMember(json, transport == "quic" ? "QUICSecure" : "Host");
        const std::string transport_path = GetMember(json, transport == "quic" ? "QUICSecret" : "Path");
        const std::string tls = normalizeNetchTLS(json, "none");
        const std::string user_id = GetMember(json, "UserID");
        const std::string alter_id = GetMember(json, "AlterID");
        const std::string server_name = GetMember(json, "ServerName");
        const std::string packet_encoding = firstNetchMember(
            json, {"PacketEncoding", "packetEncoding"});
        std::string cipher = method;
        if (cipher.empty())
            cipher = type == "vless" ? "none" : "auto";
        if (!isXrayUuid(user_id))
            return false;

        if (type == "vmess") {
            if (group.empty())
                group = V2RAY_DEFAULT_GROUP;
            vmessConstruct(node, group, remark, address, port, fake_type,
                           user_id, alter_id, transport, cipher, transport_path,
                           transport_host, GetMember(json, "Edge"), tls,
                           server_name, {}, udp, tfo, scv);
        } else {
            if (group.empty())
                group = XRAY_DEFAULT_GROUP;
            vlessConstruct(node, group, remark, address, port, fake_type,
                           user_id, alter_id, transport, cipher,
                           GetMember(json, "Flow"), fake_type, transport_path,
                           transport_host, GetMember(json, "Edge"), tls, "", "",
                           fingerprint, server_name, {}, packet_encoding, udp,
                           tfo, scv);
        }
        node.PacketEncoding = packet_encoding;
        node.Fingerprint = fingerprint;
        if (transport == "grpc") {
            node.GRPCMode = fake_type.empty() ? "gun" : fake_type;
            node.GRPCServiceName = transport_path;
        }
    } else if (type == "socks" || type == "socks5") {
        const std::string version = GetMember(json, "Version");
        if (!version.empty() && version != "5")
            return false;
        if (group.empty())
            group = SOCKS_DEFAULT_GROUP;
        socksConstruct(node, group, remark, address, port,
                       GetMember(json, "Username"), password, udp, tfo, scv);
    } else if (type == "http" || type == "https") {
        if (group.empty())
            group = HTTP_DEFAULT_GROUP;
        httpConstruct(node, group, remark, address, port,
                      GetMember(json, "Username"), password, type == "https",
                      tfo, scv);
    } else if (type == "trojan") {
        if (password.empty())
            return false;
        const std::string tls = normalizeNetchTLS(json, "tls");
        const std::string host = GetMember(json, "Host");
        std::string server_name = GetMember(json, "ServerName");
        if (server_name.empty())
            server_name = host;
        if (group.empty())
            group = TROJAN_DEFAULT_GROUP;
        trojanConstruct(node, group, remark, address, port, password,
                        GetMember(json, "TransferProtocol"), host,
                        GetMember(json, "Path"), fingerprint, server_name, {},
                        tls != "none", udp, tfo, scv);
        node.TLSStr = tls;
    } else if (type == "snell") {
        if (password.empty())
            return false;
        if (group.empty())
            group = SNELL_DEFAULT_GROUP;
        snellConstruct(node, group, remark, address, port, password,
                       GetMember(json, "OBFS"), GetMember(json, "Host"), "",
                       parseUint16Option(GetMember(json, "SnellVersion"), 0),
                       tribool(), udp, tfo, scv);
    } else if (type == "wireguard") {
        const std::string private_key = GetMember(json, "PrivateKey");
        const std::string public_key = GetMember(json, "PeerPublicKey");
        const std::string local_addresses = normalizeWireGuardAllowedIPs(
            GetMember(json, "LocalAddresses"));
        if (private_key.empty() || public_key.empty() || local_addresses.empty() ||
            private_key.find_first_of("\r\n") != std::string::npos ||
            public_key.find_first_of("\r\n") != std::string::npos)
            return false;

        string_array addresses = split(local_addresses, ",");
        std::string self_ip, self_ipv6;
        for (std::string &local_address : addresses) {
            local_address = trim(local_address);
            const std::string bare = local_address.substr(0, local_address.find('/'));
            if (self_ip.empty() && isIPv4(bare))
                self_ip = bare;
            else if (self_ipv6.empty() && isIPv6(bare))
                self_ipv6 = bare;
        }
        if (group.empty())
            group = WG_DEFAULT_GROUP;
        wireguardConstruct(node, group, remark, address, port, self_ip,
                           self_ipv6, private_key, public_key,
                           GetMember(json, "PreSharedKey"), {},
                           GetMember(json, "MTU"), "0", "", "", udp, "");
        node.WireGuardLocalAddresses = std::move(addresses);
        if (node.WireGuardPeers.empty())
            return false;
    } else {
        // Netch also serializes SSH nodes, but the shared Proxy model has no
        // SSH representation. Reject instead of silently converting it to a
        // different protocol.
        return false;
    }

    return node.Type != ProxyType::Unknown;
}

void parseNetchList(const rapidjson::Value &servers, std::vector<Proxy> &nodes) {
    for (const auto &server : servers.GetArray()) {
        Proxy node;
        if (parseNetchNode(server, node))
            appendIndexedNode(nodes, std::move(node));
    }
}

} // namespace

namespace subparser {

bool parseJsonConfig(const rapidjson::Value &json, const std::string &content,
                     std::vector<Proxy> &nodes) {
    if (json.IsArray() && containsSsServer(json)) {
        parseSsList(json, SS_DEFAULT_GROUP, nodes);
        return true;
    }
    if (!json.IsObject())
        return false;

    const auto *outbounds = arrayMember(json, "outbounds");
    if (outbounds) {
        if (const auto *server = vmessServer(*outbounds)) {
            parseVmessOutbound((*outbounds)[0], *server, content, nodes);
            return true;
        }
    }
    const auto *netch = arrayMember(json, "Server");
    if (netch && std::any_of(netch->Begin(), netch->End(), [](const rapidjson::Value &item) {
            return item.IsObject() && item.HasMember("Type") &&
                   item.HasMember("Hostname") && item.HasMember("Port");
        })) {
        parseNetchList(*netch, nodes);
        return true;
    }
    if (outbounds || arrayMember(json, "endpoints"))
        return false;

    // Root markers take precedence over equally named fields in node objects.
    if (!json.HasMember("version")) {
        if (json.HasMember("serverSubscribes"))
            parseSsrConfig(json, nodes);
        else if (json.HasMember("uiItem") || json.HasMember("vnext"))
            parseVmessList(json, nodes);
        else if (json.HasMember("proxy_apps"))
            return true; // An Android settings object is not a list of servers.
        else if (json.HasMember("idInUse"))
            parseSSTap(json, nodes);
        else if (json.HasMember("local_address") && json.HasMember("local_port"))
            parseSsrConfig(json, nodes);
        else if (json.HasMember("ModeFileNameType")) {
            if (netch)
                parseNetchList(*netch, nodes);
        } else {
            const auto *servers = arrayMember(json, "servers");
            const auto *configs = arrayMember(json, "configs");
            if ((!servers || !containsSsServer(*servers)) && (!configs || !containsSsServer(*configs)))
                return false;
            parseSsConfig(json, nodes);
        }
    } else {
        parseSsConfig(json, nodes);
    }
    return true;
}

void explodeNetch(const std::string &netch, Proxy &node) {
    if (!startsWith(netch, "Netch://"))
        return;
    std::string decoded;
    if (!decodeStrictBase64(netch.substr(8), decoded))
        return;
    rapidjson::Document json;
    json.Parse(decoded.data());
    if (json.HasParseError())
        return;
    parseNetchNode(json, node);
}

} // namespace subparser

void explodeSSD(std::string link, std::vector<Proxy> &nodes) {
    rapidjson::Document json;
    json.Parse(urlSafeBase64Decode(link.substr(6)).c_str());
    if (json.HasParseError() || !json.IsObject() || !json.HasMember("servers"))
        return;
    const auto group = GetMember(json, "airport");
    const auto default_port = GetMember(json, "port");
    const auto default_method = GetMember(json, "encryption");
    const auto default_password = GetMember(json, "password");
    const auto default_plugin = GetMember(json, "plugin");
    const auto default_options = GetMember(json, "plugin_options");
    auto append = [&](const rapidjson::Value &item) {
        if (!item.IsObject())
            return;
        const auto server = item.FindMember("server");
        if (server == item.MemberEnd() || !server->value.IsString() || !server->value.GetString()[0])
            return;
        auto port = default_port;
        GetMember(item, "port", port);
        if (port == "0")
            return;
        auto method = default_method, password = default_password;
        auto plugin = default_plugin, options = default_options;
        GetMember(item, "encryption", method);
        GetMember(item, "password", password);
        GetMember(item, "plugin", plugin);
        GetMember(item, "plugin_options", options);
        Proxy node;
        ssConstruct(node, group, GetMember(item, "remarks"), server->value.GetString(),
                    port, password, method, plugin, options);
        appendIndexedNode(nodes, std::move(node));
    };
    const auto &servers = json["servers"];
    if (servers.IsArray()) {
        for (const auto &item : servers.GetArray())
            append(item);
    } else if (servers.IsObject()) {
        // Legacy SSD looked up each key by name and consumed only its first value.
        std::unordered_set<std::string_view> seen;
        seen.reserve(servers.MemberCount());
        for (const auto &item : servers.GetObject()) {
            if (seen.emplace(item.name.GetString(), item.name.GetStringLength()).second)
                append(item.value);
        }
    }
}
