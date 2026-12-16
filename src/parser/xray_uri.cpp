#include "share_uri.h"
#include "utils/base64/base64.h"
#include "utils/network.h"
#include "utils/rapidjson_extra.h"
#include "utils/regexp.h"
#include "utils/urlencode.h"

using namespace subparser;

namespace {

std::string resolveVlessRealitySni(const ParsedShareUri &parsed) {
    const string_array parameters = split(parsed.query, "&");
    for (auto it = parameters.rbegin(); it != parameters.rend(); ++it) {
        const size_t separator = it->find('=');
        if (urlDecode(it->substr(0, separator)) != "sni")
            continue;
        if (separator == std::string::npos)
            return {};
        return urlDecode(it->substr(separator + 1));
    }

    // Only an omitted SNI inherits the remote host.
    if (isIPv4(parsed.host) || isIPv6(parsed.host))
        return {};
    return parsed.host;
}

tribool getXrayAllowInsecure(const std::string &query) {
    std::string value = getUrlArg(query, "insecure");
    if (value.empty())
        value = getUrlArg(query, "allowInsecure");
    return tribool(value);
}

const string_array xrayLinkOptionKeys = {
    "authority", "extra", "fm", "ech", "pcs", "vcn", "pqv", "spx"
};

struct XrayTransport {
    std::string network, header_type, path, host, mode;
    bool parse(const std::string &query, Proxy &node);
};

bool XrayTransport::parse(const std::string &query, Proxy &node) {
    network = normalizeXrayTransport(decodedUrlArg(query, "type"));
    header_type = decodedUrlArg(query, "headerType");
    switch (hash_(network)) {
        case "tcp"_hash:
            if (header_type == "http") {
                host = decodedUrlArg(query, "host");
                path = getUrlArg(query, "path");
            }
            break;
        case "kcp"_hash:
            path = getUrlArg(query, "seed");
            break;
        case "ws"_hash:
        case "http"_hash:
        case "httpupgrade"_hash:
            host = decodedUrlArg(query, "host");
            path = getUrlArg(query, "path");
            break;
        case "grpc"_hash:
            path = getUrlArg(query, "serviceName");
            mode = decodedUrlArg(query, "mode");
            break;
        case "xhttp"_hash:
            host = decodedUrlArg(query, "host");
            path = getUrlArg(query, "path");
            mode = decodedUrlArg(query, "mode");
            break;
        case "quic"_hash:
            host = decodedUrlArg(query, "quicSecurity");
            path = getUrlArg(query, "key");
            break;
        default:
            return false;
    }
    for (const auto &key : xrayLinkOptionKeys) {
        std::string value = decodedUrlArg(query, key);
        if (!value.empty())
            node.XrayLinkOptions.emplace_back(key, std::move(value));
    }
    return true;
}

std::vector<std::string> legacyAlpn(const std::string &query) {
    std::string value = getUrlArg(query, "alpn");
    if (value.empty())
        return {};
    return {std::move(value)};
}

} // namespace

void explodeVmess(std::string vmess, Proxy &node) {
    std::string version, ps, add, port, type, id, aid, net, path, host, tls, sni, cipher, fp, alpn;
    rapidjson::Document jsondata;

    if (regMatch(vmess, "vmess://([A-Za-z0-9-_]+)\\?(.*)")) //shadowrocket style link
    {
        explodeShadowrocket(std::move(vmess), node);
        return;
    } else if (regMatch(vmess, "vmess://(.*?)@(.*)")) {
        explodeStdVMess(std::move(vmess), node);
        return;
    } else if (regMatch(vmess, "vmess1://(.*?)\\?(.*)")) //kitsunebi style link
    {
        explodeKitsunebi(std::move(vmess), node);
        return;
    }
    vmess = urlSafeBase64Decode(regReplace(vmess, "(vmess|vmess1)://", ""));
    if (regMatch(vmess, "(.*?) = (.*)")) {
        explodeQuan(vmess, node);
        return;
    }
    jsondata.Parse(vmess.data());
    if (jsondata.HasParseError() || !jsondata.IsObject())
        return;

    version = "1"; //link without version will treat as version 1
    GetMember(jsondata, "v", version); //try to get version

    GetMember(jsondata, "ps", ps);
    GetMember(jsondata, "add", add);
    port = GetMember(jsondata, "port");
    if (port == "0")
        return;
    GetMember(jsondata, "type", type);
    GetMember(jsondata, "id", id);
    GetMember(jsondata, "aid", aid);
    GetMember(jsondata, "net", net);
    GetMember(jsondata, "tls", tls);
    GetMember(jsondata, "scy", cipher);
    if (cipher.empty())
        GetMember(jsondata, "encryption", cipher);
    if (cipher.empty())
        cipher = "auto";

    GetMember(jsondata, "host", host);
    GetMember(jsondata, "sni", sni);
    GetMember(jsondata, "fp", fp);
    GetMember(jsondata, "alpn", alpn);
    switch (to_int(version)) {
        case 1:
            if (!host.empty()) {
                auto vArray = split(host, ";");
                if (vArray.size() == 2) {
                    host = vArray[0];
                    path = vArray[1];
                }
            }
            break;
        case 2:
            path = GetMember(jsondata, "path");
            break;
    }

    add = trim(add);
    vmessConstruct(node, V2RAY_DEFAULT_GROUP, ps, add, port, type, id, aid, net, cipher, path, host, "", tls, sni,
                   splitAlpn(alpn));
    node.Fingerprint = fp;
    node.PublicKey = GetMember(jsondata, "pbk");
    node.ShortId = GetMember(jsondata, "sid");
    if (node.TransferProtocol == "grpc" || node.TransferProtocol == "xhttp")
        node.GRPCMode = type;
    for (const auto &key : xrayLinkOptionKeys) {
        std::string value = GetMember(jsondata, key);
        if (!value.empty())
            node.XrayLinkOptions.emplace_back(key, std::move(value));
    }
}

void explodeStdVMess(std::string vmess, Proxy &node) {
    ParsedShareUri parsed;
    if (parseShareUri(vmess, "vmess", parsed) && isXrayUuid(parsed.user)) {
        XrayTransport transport;
        if (!transport.parse(parsed.query, node))
            return;
        std::string cipher = decodedUrlArg(parsed.query, "encryption");
        if (cipher.empty())
            cipher = "auto";
        std::string tls = decodedUrlArg(parsed.query, "security");
        std::string sni = decodedUrlArg(parsed.query, "sni");
        if (parsed.remark.empty())
            parsed.remark = parsed.host + ":" + parsed.port;
        vmessConstruct(node, V2RAY_DEFAULT_GROUP, parsed.remark, parsed.host, parsed.port, transport.header_type,
                       parsed.user, "0", transport.network, cipher, urlDecode(transport.path), transport.host, "", tls, sni,
                       getUrlAlpnList(parsed.query));
        node.Fingerprint = decodedUrlArg(parsed.query, "fp");
        node.AllowInsecure = getXrayAllowInsecure(parsed.query);
        node.GRPCMode = transport.mode;
        node.PublicKey = decodedUrlArg(parsed.query, "pbk");
        node.ShortId = decodedUrlArg(parsed.query, "sid");
        return;
    }

    std::string add, port, type, id, aid, net, path, host, tls, remarks;
    std::string addition;
    vmess = vmess.substr(8);

    extractRemark(vmess, remarks);
    const std::string stdvmess_matcher =
            R"(^([a-z]+)(?:\+([a-z]+))?:([\da-f]{4}(?:[\da-f]{4}-){4}[\da-f]{12})-(\d+)@(.+):(\d+)(?:\/?\?(.*))?$)";
    if (!regExtract(vmess, stdvmess_matcher,
                    {nullptr, &net, &tls, &id, &aid, &add, &port, &addition}))
        return;

    switch (hash_(net)) {
        case "tcp"_hash:
        case "kcp"_hash:
            type = getUrlArg(addition, "type");
            break;
        case "http"_hash:
        case "ws"_hash:
            host = getUrlArg(addition, "host");
            path = getUrlArg(addition, "path");
            break;
        case "quic"_hash:
            type = getUrlArg(addition, "security");
            host = getUrlArg(addition, "type");
            path = getUrlArg(addition, "key");
            break;
        default:
            return;
    }

    if (remarks.empty())
        remarks = add + ":" + port;
    vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, add, port, type, id, aid, net, "auto", path, host, "", tls, "",
                   legacyAlpn(addition));
}

void explodeShadowrocket(std::string rocket, Proxy &node) {
    std::string add, port, type, id, aid, net = "tcp", path, host, tls, cipher, remarks;
    std::string obfs; //for other style of link
    std::string addition;
    rocket = rocket.substr(8);

    string_size pos = rocket.find('?');
    addition = rocket.substr(pos + 1);
    rocket.erase(pos);

    if (!regExtract(urlSafeBase64Decode(rocket), "(.*?):(.*)@(.*):(.*)",
                    {nullptr, &cipher, &id, &add, &port}))
        return;
    if (port == "0")
        return;
    remarks = urlDecode(getUrlArg(addition, "remarks"));
    obfs = getUrlArg(addition, "obfs");
    if (!obfs.empty()) {
        if (obfs == "websocket") {
            net = "ws";
            host = getUrlArg(addition, "obfsParam");
            path = getUrlArg(addition, "path");
        }
    } else {
        net = getUrlArg(addition, "network");
        host = getUrlArg(addition, "wsHost");
        path = getUrlArg(addition, "wspath");
    }
    tls = getUrlArg(addition, "tls") == "1" ? "tls" : "";
    aid = getUrlArg(addition, "aid");

    if (aid.empty())
        aid = "0";

    if (remarks.empty())
        remarks = add + ":" + port;
    vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, add, port, type, id, aid, net, cipher, path, host, "", tls, "",
                   legacyAlpn(addition));
}

void explodeKitsunebi(std::string kit, Proxy &node) {
    std::string add, port, type, id, aid = "0", net = "tcp", path, host, tls, cipher = "auto", remarks;
    std::string addition;
    string_size pos;
    kit = kit.substr(9);

    pos = kit.find('#');
    if (pos != std::string::npos) {
        remarks = kit.substr(pos + 1);
        kit = kit.substr(0, pos);
    }

    pos = kit.find('?');
    addition = kit.substr(pos + 1);
    kit = kit.substr(0, pos);

    if (!regExtract(kit, "(.*?)@(.*):(.*)", {nullptr, &id, &add, &port}))
        return;
    pos = port.find('/');
    if (pos != std::string::npos) {
        path = port.substr(pos);
        port.erase(pos);
    }
    if (port == "0")
        return;
    net = getUrlArg(addition, "network");
    tls = getUrlArg(addition, "tls") == "true" ? "tls" : "";
    host = getUrlArg(addition, "ws.host");

    if (remarks.empty())
        remarks = add + ":" + port;
    vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, add, port, type, id, aid, net, cipher, path, host, "", tls, "",
                   legacyAlpn(addition));
}

void explodeQuan(const std::string &quan, Proxy &node) {
    std::string strTemp, itemName, itemVal;
    std::string group = V2RAY_DEFAULT_GROUP, ps, add, port, cipher, type = "none", id, aid = "0", net = "tcp", path,
            host, edge, tls;
    string_array configs, vArray, headers;
    strTemp = regReplace(quan, "(.*?) = (.*)", "$1,$2");
    configs = split(strTemp, ",");

    if (configs.size() < 6 || configs[1] != "vmess")
        return;
    ps = trim(configs[0]);
    add = trim(configs[2]);
    port = trim(configs[3]);
    if (port == "0")
        return;
    cipher = trim(configs[4]);
    id = trim(replaceAllDistinct(configs[5], "\"", ""));

    //read link
    for (uint32_t i = 6; i < configs.size(); i++) {
        vArray = split(configs[i], "=");
        if (vArray.size() < 2)
            continue;
        itemName = trim(vArray[0]);
        itemVal = trim(vArray[1]);
        switch (hash_(itemName)) {
            case "group"_hash:
                group = itemVal;
                break;
            case "over-tls"_hash:
                tls = itemVal == "true" ? "tls" : "";
                break;
            case "tls-host"_hash:
                host = itemVal;
                break;
            case "obfs-path"_hash:
                path = replaceAllDistinct(itemVal, "\"", "");
                break;
            case "obfs-header"_hash:
                headers = split(replaceAllDistinct(replaceAllDistinct(itemVal, "\"", ""), "[Rr][Nn]", "|"), "|");
                for (std::string &x: headers) {
                    if (regFind(x, "(?i)Host: "))
                        host = x.substr(6);
                    else if (regFind(x, "(?i)Edge: "))
                        edge = x.substr(6);
                }
                break;
            case "obfs"_hash:
                if (itemVal == "ws")
                    net = "ws";
                break;
            default:
                continue;
        }
    }
    if (path.empty())
        path = "/";

    vmessConstruct(node, group, ps, add, port, type, id, aid, net, cipher, path, host, edge, tls, "",
                   std::vector<std::string>{});
}

void explodeTrojan(std::string trojan, Proxy &node) {
    ParsedShareUri parsed;
    const std::string scheme = startsWith(trojan, "trojan-go://") ? "trojan-go" : "trojan";
    if (!parseShareUri(std::move(trojan), scheme, parsed))
        return;

    std::string group, fp, sni;
    XrayTransport transport;
    tribool tfo, scv;
    if (!transport.parse(parsed.query, node))
        return;

    sni = decodedUrlArg(parsed.query, "sni");
    if (transport.host.empty())
        transport.host = sni;
    if (transport.host.empty()) {
        sni = decodedUrlArg(parsed.query, "peer");
        transport.host = sni;
    }
    tfo = getUrlArg(parsed.query, "tfo");
    fp = decodedUrlArg(parsed.query, "fp");
    scv = getXrayAllowInsecure(parsed.query);
    group = decodedUrlArg(parsed.query, "group");

    if (getUrlArg(parsed.query, "ws") == "1") {
        transport.path = getUrlArg(parsed.query, "wspath");
        transport.network = "ws";
    }
    transport.path = urlDecode(transport.path);

    if (parsed.remark.empty())
        parsed.remark = parsed.host + ":" + parsed.port;
    if (group.empty())
        group = TROJAN_DEFAULT_GROUP;
    trojanConstruct(node, group, parsed.remark, parsed.host, parsed.port, parsed.user, transport.network, transport.host, transport.path, fp, sni,
                    getUrlAlpnList(parsed.query), true, tribool(),
                    tfo, scv);
    node.FakeType = transport.header_type;
    node.GRPCMode = transport.mode;
    readShareTlsOptions(parsed.query, node);
}

void explodeVless(std::string vless, Proxy &node) {
    if (regMatch(vless, "vless://(.*?)@(.*)")) {
        explodeStdVless(std::move(vless), node);
        return;
    }
}

void explodeStdVless(std::string vless, Proxy &node) {
    ParsedShareUri parsed;
    if (!parseShareUri(std::move(vless), "vless", parsed) || !isXrayUuid(parsed.user))
        return;

    XrayTransport transport;
    if (!transport.parse(parsed.query, node))
        return;

    if (parsed.remark.empty())
        parsed.remark = parsed.host + ":" + parsed.port;
    std::string encryption = decodedUrlArg(parsed.query, "encryption");
    if (encryption.empty())
        encryption = "none";
    const std::string security = decodedUrlArg(parsed.query, "security");
    const std::string sni = security == "reality"
                                ? resolveVlessRealitySni(parsed)
                                : decodedUrlArg(parsed.query, "sni");
    vlessConstruct(node, XRAY_DEFAULT_GROUP, parsed.remark, parsed.host, parsed.port, transport.header_type, parsed.user, "0", transport.network,
                   "auto", decodedUrlArg(parsed.query, "flow"), transport.mode, transport.path, transport.host, "",
                   security, decodedUrlArg(parsed.query, "pbk"),
                   decodedUrlArg(parsed.query, "sid"), decodedUrlArg(parsed.query, "fp"),
                   sni, getUrlAlpnList(parsed.query),
                   decodedUrlArg(parsed.query, "packet-encoding"), tribool(), tribool(),
                   getXrayAllowInsecure(parsed.query), tribool(), "",
                   tribool(), encryption);
    // Decode only share-URI fields, preserving the constructor's trim order.
    if (!transport.path.empty()) {
        std::string &transport_path = transport.network == "grpc" ? node.GRPCServiceName :
                                      transport.network == "quic" ? node.QUICSecret : node.Path;
        transport_path = urlDecode(transport_path);
    }
    return;
}
