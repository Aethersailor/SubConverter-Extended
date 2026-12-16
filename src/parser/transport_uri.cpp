#include "share_uri.h"
#include "mieru_uri.h"
#include "utils/logger.h"
#include "utils/regexp.h"
#include "utils/urlencode.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <limits>

using namespace subparser;

namespace subparser {

bool validHysteriaUriMbps(const std::string &value) {
    if (value.empty() ||
        !std::all_of(value.begin(), value.end(), [](unsigned char ch) {
            return std::isdigit(ch) != 0;
        }))
        return false;
    try {
        const unsigned long long parsed = std::stoull(value);
        return parsed > 0 &&
               parsed <= static_cast<unsigned long long>(
                             std::numeric_limits<int>::max());
    } catch (const std::exception &) {
        return false;
    }
}

bool normalizeHysteriaPortSpec(const std::string &value,
                               std::string &normalized,
                               uint16_t &first_port) {
    string_array normalized_ranges;
    first_port = 0;
    for (std::string range : split(value, ",")) {
        range = trim(range);
        if (range.empty())
            return false;
        if (range.find(':') != std::string::npos) {
            if (range.find(':') != range.rfind(':'))
                return false;
            range[range.find(':')] = '-';
        }
        uint16_t range_first = 0;
        if (!validHysteria2PortToken(range, range_first))
            return false;
        if (normalized_ranges.empty())
            first_port = range_first;
        normalized_ranges.emplace_back(std::move(range));
    }
    if (normalized_ranges.empty())
        return false;
    normalized = join(normalized_ranges, ",");
    return true;
}

bool normalizeHysteriaProtocol(std::string &protocol) {
    protocol = toLower(trim(protocol));
    if (protocol.empty())
        protocol = "udp";
    return protocol == "udp" || protocol == "wechat-video" ||
           protocol == "faketcp";
}

bool validHysteriaHopInterval(const std::string &interval) {
    return interval.empty() ||
           regMatch(interval, R"(^([1-9][0-9]*(?:ns|us|ms|s|m|h))+$)");
}

} // namespace subparser

namespace {

std::string nextMieruSourceId() {
    static std::atomic<uint64_t> next_id{1};
    return std::to_string(next_id.fetch_add(1, std::memory_order_relaxed));
}

void readHysteria2Options(const std::string &query, Proxy &node) {
    node.Fingerprint = decodedFirstUrlArg(query, {"pinSHA256", "pinsha256"});
    node.Hysteria2ECH = decodedUrlArg(query, "ech");
    if (toLower(trim(node.OBFSParam)) == "gecko") {
        node.Hysteria2GeckoMinPacketSize = decodedFirstUrlArg(
            query, {"minPacketSize", "min_packet_size"});
        node.Hysteria2GeckoMaxPacketSize = decodedFirstUrlArg(
            query, {"maxPacketSize", "max_packet_size"});
    }
}

} // namespace

void explodeHysteria(std::string hysteria, Proxy &node) {
    writeLog(LOG_LEVEL_DEBUG, "正在解析 Hysteria 节点。");
    if (startsWith(hysteria, "hy://"))
        hysteria.replace(0, 5, "hysteria://");
    explodeStdHysteria(std::move(hysteria), node);
}

void explodeHysteria2(std::string hysteria2, Proxy &node) {
    hysteria2 = regReplace(hysteria2, "(hysteria2|hy2)://", "hysteria2://");
    explodeStdHysteria2(std::move(hysteria2), node);
}

void explodeStdHysteria(std::string hysteria, Proxy &node) {
    ParsedShareUri parsed;
    if (!parseModernShareUri(std::move(hysteria), "hysteria", false, "", parsed))
        return;

    std::string protocol = decodedUrlArg(parsed.query, "protocol");
    if (!normalizeHysteriaProtocol(protocol))
        return;
    const std::string up = decodedFirstUrlArg(
        parsed.query, {"upmbps", "up_mbps", "up"});
    const std::string down = decodedFirstUrlArg(
        parsed.query, {"downmbps", "down_mbps", "down"});
    if (!validHysteriaUriMbps(up) || !validHysteriaUriMbps(down))
        return;

    std::string obfs_mode = toLower(trim(decodedUrlArg(parsed.query, "obfs")));
    if (!obfs_mode.empty() && obfs_mode != "xplus")
        return;
    const std::string auth = decodedFirstUrlArg(
        parsed.query, {"auth_str", "auth-str", "auth"});
    const std::string sni = decodedFirstUrlArg(
        parsed.query, {"peer", "sni", "server_name", "server-name"});
    const std::string insecure = decodedFirstUrlArg(
        parsed.query, {"insecure", "allow_insecure", "allow-insecure"});
    const std::vector<std::string> alpn_list = getUrlAlpnList(parsed.query);
    const std::string alpn = alpn_list.empty() ? std::string() : alpn_list.front();
    const std::string hop_interval = decodedFirstUrlArg(
        parsed.query, {"hop_interval", "hop-interval"});
    if (!validHysteriaHopInterval(hop_interval))
        return;

    if (parsed.remark.empty())
        parsed.remark = parsed.host + ":" + parsed.port;
    hysteriaConstruct(
        node, HYSTERIA_DEFAULT_GROUP, parsed.remark, parsed.host, parsed.port,
        protocol, "", auth, sni, up, down, alpn,
        decodedFirstUrlArg(parsed.query, {"obfsParam", "obfs-param"}),
        insecure, "", sni, tribool(), tribool(), tribool(insecure));
    node.OBFS = obfs_mode;
    node.AlpnList = alpn_list;
    node.HysteriaHopInterval = hop_interval;
    node.TLSSecure = true;
}

void explodeStdHysteria2(std::string hysteria2, Proxy &node) {
    ParsedShareUri parsed;
    std::string ports;
    if (!parseModernShareUri(std::move(hysteria2), "hysteria2", false, "443", parsed, &ports))
        return;

    std::string password = parsed.user;
    if (password.empty())
        password = decodedUrlArg(parsed.query, "password");
    std::string query_ports = decodedUrlArg(parsed.query, "ports");
    if (!query_ports.empty()) {
        for (const std::string &token : split(query_ports, ",")) {
            uint16_t ignored_port = 0;
            if (!validHysteria2PortToken(token, ignored_port))
                return;
        }
        ports = ports.empty() ? query_ports : ports + "," + query_ports;
    }
    const std::string sni = decodedUrlArg(parsed.query, "sni");
    if (parsed.remark.empty())
        parsed.remark = parsed.host + ":" + parsed.port;

    hysteria2Construct(node, HYSTERIA2_DEFAULT_GROUP, parsed.remark, parsed.host, parsed.port, password, sni,
                       decodedUrlArg(parsed.query, "up"), decodedUrlArg(parsed.query, "down"),
                       decodedUrlArg(parsed.query, "alpn"), decodedUrlArg(parsed.query, "obfs"),
                       decodedUrlArg(parsed.query, "obfs-password"), sni, "", ports,
                       tribool(), tribool(), tribool(getUrlArg(parsed.query, "insecure")));
    node.Hysteria2PortsAreAdditional = !ports.empty();
    readHysteria2Options(parsed.query, node);
}

void explodeHysteria2Realm(std::string hysteria2, Proxy &node) {
    const bool http = startsWith(hysteria2, "hysteria2+realm+http://");
    const std::string prefix =
        http ? "hysteria2+realm+http://" : "hysteria2+realm://";
    if (!startsWith(hysteria2, prefix))
        return;
    hysteria2.erase(0, prefix.size());

    std::string remark;
    extractRemark(hysteria2, remark);
    std::string query;
    const size_t query_pos = hysteria2.find('?');
    if (query_pos != std::string::npos) {
        query = hysteria2.substr(query_pos + 1);
        hysteria2.erase(query_pos);
    }

    const size_t at = hysteria2.rfind('@');
    const size_t path = at == std::string::npos
                            ? std::string::npos
                            : hysteria2.find('/', at + 1);
    if (at == std::string::npos || at == 0 || path == std::string::npos ||
        path == at + 1 || path + 1 >= hysteria2.size())
        return;
    const std::string token =
        decodeShareUriUserInfo(hysteria2.substr(0, at));
    const std::string authority = hysteria2.substr(at + 1, path - at - 1);
    const std::string realm_name = hysteria2.substr(path + 1);
    if (token.empty() || token.find_first_of("\r\n") != std::string::npos ||
        realm_name.find_first_of("/\r\n") != std::string::npos)
        return;

    std::string host;
    std::string port;
    if (!authority.empty() && authority.front() == '[') {
        const size_t bracket = authority.find(']');
        if (bracket == std::string::npos || bracket == 1)
            return;
        host = authority.substr(1, bracket - 1);
        if (bracket + 1 < authority.size()) {
            if (authority[bracket + 1] != ':' ||
                !validSharePort(authority.substr(bracket + 2)))
                return;
            port = authority.substr(bracket + 2);
        }
    } else {
        const size_t colon = authority.rfind(':');
        if (colon != std::string::npos && authority.find(':') == colon) {
            const std::string candidate_port = authority.substr(colon + 1);
            if (!validSharePort(candidate_port))
                return;
            host = authority.substr(0, colon);
            port = candidate_port;
        } else {
            host = authority;
        }
    }
    if (host.empty() || host.find_first_of("\r\n") != std::string::npos)
        return;
    if (port.empty())
        port = http ? "80" : "443";

    const std::string auth = decodedUrlArg(query, "auth");
    if (auth.empty())
        return;
    const std::string sni = decodedUrlArg(query, "sni");
    if (remark.empty())
        remark = host + ":" + port;

    std::string realm_url = http ? "realm+http://" : "realm://";
    realm_url += hysteria2;
    string_array stun_query;
    for (const std::string &entry : split(query, "&")) {
        const size_t equal = entry.find('=');
        if (equal == std::string::npos)
            continue;
        if (toLower(urlDecode(entry.substr(0, equal))) != "stun")
            continue;
        const std::string stun = urlDecode(entry.substr(equal + 1));
        if (stun.empty() || stun.find_first_of("\r\n") != std::string::npos)
            return;
        stun_query.emplace_back(entry);
    }
    if (!stun_query.empty())
        realm_url += "?" + join(stun_query, "&");

    hysteria2Construct(
        node, HYSTERIA2_DEFAULT_GROUP, remark, host, port, auth, sni,
        decodedUrlArg(query, "up"), decodedUrlArg(query, "down"),
        decodedUrlArg(query, "alpn"), decodedUrlArg(query, "obfs"),
        decodedUrlArg(query, "obfs-password"), sni, "", "", tribool(),
        tribool(), tribool(decodedUrlArg(query, "insecure")));
    node.TLSSecure = true;
    node.TLSStr = "tls";
    node.Hysteria2RealmUrl = std::move(realm_url);
    readHysteria2Options(query, node);
}

namespace subparser {

void explodeTuic(const std::string &tuic, Proxy &node) {
    ParsedShareUri parsed;
    if (!parseModernShareUri(tuic, "tuic", true, "", parsed))
        return;

    std::string uuid, password, token;
    const size_t credential_separator = parsed.user.find(':');
    if (credential_separator == std::string::npos) {
        token = parsed.user;
    } else {
        uuid = parsed.user.substr(0, credential_separator);
        password = parsed.user.substr(credential_separator + 1);
        if (!isXrayUuid(uuid) || password.empty())
            return;
    }
    const std::string query_token = decodedUrlArg(parsed.query, "token");
    if (!query_token.empty())
        token = query_token;
    if (parsed.remark.empty())
        parsed.remark = parsed.host + ":" + parsed.port;

    std::string udp_relay_mode = decodedFirstUrlArg(parsed.query, {"udp_relay_mode", "udp-relay-mode"});
    if (udp_relay_mode.empty())
        udp_relay_mode = "native";
    std::string insecure = decodedFirstUrlArg(parsed.query, {"insecure", "allow_insecure", "allow-insecure"});
    std::string reduce_rtt = decodedFirstUrlArg(parsed.query,
                                                {"zero_rtt_handshake", "zero-rtt-handshake", "reduce_rtt", "reduce-rtt"});
    std::string disable_sni = decodedFirstUrlArg(parsed.query, {"disable_sni", "disable-sni"});
    const uint16_t request_timeout = parseUint16Option(
        decodedFirstUrlArg(parsed.query, {"request_timeout", "request-timeout"}), 15000);

    tuicConstruct(node, TUIC_DEFAULT_GROUP, parsed.remark, parsed.host, parsed.port, password,
                  decodedFirstUrlArg(parsed.query, {"congestion_control", "congestion-controller"}),
                  decodedUrlArg(parsed.query, "alpn"), decodedUrlArg(parsed.query, "sni"), uuid,
                  udp_relay_mode, token, tribool(), tribool(), tribool(insecure), tribool(reduce_rtt),
                  tribool(disable_sni), request_timeout);
    readShareTlsOptions(parsed.query, node);
    node.Fingerprint = decodedUrlArg(parsed.query, "fp");
}

} // namespace subparser

void explodeAnyTLS(std::string anytls, Proxy &node) {
    ParsedShareUri parsed;
    if (!parseModernShareUri(std::move(anytls), "anytls", true, "443", parsed))
        return;
    if (parsed.remark.empty())
        parsed.remark = parsed.host + ":" + parsed.port;

    const uint16_t idle_check = parseUint16Option(
        decodedFirstUrlArg(parsed.query, {"idle_session_check_interval", "idle-session-check-interval"}), 30, true);
    const uint16_t idle_timeout = parseUint16Option(
        decodedFirstUrlArg(parsed.query, {"idle_session_timeout", "idle-session-timeout"}), 30, true);
    const uint16_t min_idle = parseUint16Option(
        decodedFirstUrlArg(parsed.query, {"min_idle_session", "min-idle-session"}), 0);
    const std::string insecure = decodedFirstUrlArg(parsed.query, {"insecure", "allow_insecure", "allow-insecure"});

    anyTlSConstruct(node, ANYTLS_DEFAULT_GROUP, parsed.remark, parsed.port, parsed.user, parsed.host,
                    getUrlAlpnList(parsed.query), decodedFirstUrlArg(parsed.query, {"fp", "fingerprint"}),
                    decodedUrlArg(parsed.query, "sni"), tribool(decodedUrlArg(parsed.query, "udp")),
                    tribool(decodedUrlArg(parsed.query, "tfo")), tribool(insecure), tribool(), "",
                    idle_check, idle_timeout, min_idle);
    readShareTlsOptions(parsed.query, node);
}

void explodeNaive(std::string naive, Proxy &node) {
    const bool quic = startsWith(naive, "naive+quic://");
    ParsedShareUri parsed;
    if (!parseModernShareUri(std::move(naive),
                             quic ? "naive+quic" : "naive+https", true,
                             "443", parsed))
        return;

    std::string username;
    std::string password = parsed.user;
    const size_t separator = parsed.user.find(':');
    if (separator != std::string::npos) {
        username = parsed.user.substr(0, separator);
        password = parsed.user.substr(separator + 1);
    }
    if (password.empty())
        return;

    uint32_t insecure_concurrency = 0;
    const std::string concurrency =
        decodedUrlArg(parsed.query, "insecure-concurrency");
    if (!concurrency.empty()) {
        if (!std::all_of(concurrency.begin(), concurrency.end(),
                         [](unsigned char ch) { return std::isdigit(ch) != 0; }))
            return;
        try {
            const unsigned long long parsed_value = std::stoull(concurrency);
            if (parsed_value == 0 ||
                parsed_value > std::numeric_limits<uint32_t>::max())
                return;
            insecure_concurrency = static_cast<uint32_t>(parsed_value);
        } catch (const std::exception &) {
            return;
        }
    }

    if (parsed.remark.empty())
        parsed.remark = parsed.host + ":" + parsed.port;
    const std::string insecure = decodedFirstUrlArg(
        parsed.query, {"insecure", "allow_insecure", "allow-insecure"});
    naiveConstruct(node, NAIVE_DEFAULT_GROUP, parsed.remark, parsed.port,
                   username, password, parsed.host,
                   getUrlAlpnList(parsed.query),
                   decodedFirstUrlArg(parsed.query, {"fp", "fingerprint"}),
                   decodedUrlArg(parsed.query, "sni"), tribool(insecure), quic,
                   insecure_concurrency);
    readShareTlsOptions(parsed.query, node);
}

void explodeMierus(std::string mierus, Proxy &node) {
    if (startsWith(mierus, "mierus://"))
        explodeStdMieru(std::move(mierus), node);
}

void explodeStdMieru(std::string mieru, Proxy &node) {
    std::vector<Proxy> parsed_nodes;
    explodeMierusNodes(mieru, parsed_nodes);
    if (parsed_nodes.size() == 1)
        node = std::move(parsed_nodes.front());
}

void explodeMierusNodes(const std::string &mieru, std::vector<Proxy> &nodes) {
    MieruSimpleConfig config;
    if (!parseMieruSimpleUri(mieru, config))
        return;

    nodes.reserve(nodes.size() + config.port_bindings.size());
    const std::string remark_base = config.remark.empty() ? config.profile : config.remark;
    const std::string source_id = nextMieruSourceId();
    for (size_t binding_index = 0;
         binding_index < config.port_bindings.size(); ++binding_index) {
        const MieruPortBinding &binding = config.port_bindings[binding_index];
        Proxy node;
        const std::string port = binding.is_range ? "0" : binding.port;
        const std::string ports = binding.is_range ? binding.port : std::string();
        const std::string remark = remark_base + ":" + binding.port + "/" + binding.protocol;
        mieruConstruct(node, MIERU_DEFAULT_GROUP, remark, port,
                       config.password, config.host, ports, config.username,
                       config.multiplexing, binding.protocol, tribool(true),
                       tribool(), tribool(), tribool(), "");
        node.Mtu = config.mtu;
        node.MieruProfile = config.profile;
        node.MieruSourceId = source_id;
        node.MieruSourceRemark = config.remark;
        node.MieruBindingIndex = static_cast<uint32_t>(binding_index);
        node.MieruHasUnknownParameters = config.has_unknown_parameters;
        node.MieruHandshakeMode = config.handshake_mode;
        node.MieruTrafficPattern = config.traffic_pattern;
        nodes.emplace_back(std::move(node));
    }
}
