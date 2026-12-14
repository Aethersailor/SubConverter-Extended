#include "subparser_internal.h"
#include "utils/base64/base64.h"

#include <algorithm>
#include <cctype>
#include <map>

using namespace subparser;

namespace {

struct ProxyOption {
    std::string value;
    bool quoted = false;
};

using ProxyOptions = std::map<std::string, ProxyOption>;

bool parseLoonValue(std::string input, ProxyOption &result,
                         bool require_quotes = false) {
    input = trim(input);
    if (input.empty() || input.find_first_of("\r\n") != std::string::npos)
        return false;
    if (input.front() == '"') {
        if (input.size() < 2 || input.back() != '"')
            return false;
        input = input.substr(1, input.size() - 2);
        if (input.find_first_of("\\\"\r\n") != std::string::npos)
            return false;
        result.quoted = true;
        result.value = std::move(input);
        return true;
    }
    if (require_quotes || input.front() == '\'' || input.back() == '\'' ||
        input.find('"') != std::string::npos)
        return false;
    result.value = std::move(input);
    return true;
}

bool parseProxyOptions(const std::vector<std::string> &configs, size_t start,
                       ProxyOptions &options, bool loon) {
    for (size_t i = start; i < configs.size(); ++i) {
        const size_t equal = configs[i].find('=');
        if (equal == std::string::npos || equal == 0)
            return false;
        const std::string key = toLower(trim(configs[i].substr(0, equal)));
        if (key.empty() || !std::all_of(key.begin(), key.end(), [](unsigned char ch) {
                return std::isalnum(ch) != 0 || ch == '-';
            }) || options.count(key) != 0)
            return false;
        ProxyOption value;
        auto raw_value = trim(configs[i].substr(equal + 1));
        if (loon) {
            if (!raw_value.empty() && !parseLoonValue(std::move(raw_value), value))
                return false;
        } else {
            if (hasLineBreak({raw_value}))
                return false;
            value.value = std::move(raw_value);
        }
        options.emplace(key, std::move(value));
    }
    return true;
}

bool optionsAreKnown(const ProxyOptions &options,
                         std::initializer_list<const char *> known) {
    for (const auto &item : options) {
        if (std::none_of(known.begin(), known.end(), [&](const char *key) {
                return item.first == key;
            }))
            return false;
    }
    return true;
}

bool readOption(const ProxyOptions &options, const std::string &key,
                std::string &value, bool require_quotes = false) {
    const auto found = options.find(key);
    if (found == options.end()) {
        value.clear();
        return true;
    }
    if (require_quotes && !found->second.quoted)
        return false;
    value = found->second.value;
    return true;
}

bool loonAliasedOption(const ProxyOptions &options, const std::string &first,
                       const std::string &second, std::string &value) {
    const auto a = options.find(first), b = options.find(second);
    if (a != options.end() && b != options.end() && a->second.value != b->second.value)
        return false;
    value = a != options.end() ? a->second.value
                               : b != options.end() ? b->second.value : std::string();
    return true;
}

bool proxyBoolOption(const ProxyOptions &options, const std::string &first,
                    const std::string &second, tribool &value) {
    const auto a = options.find(first), b = options.find(second);
    if (a != options.end() && b != options.end() && a != b &&
        a->second.value != b->second.value)
        return false;
    if (a == options.end() && b == options.end()) {
        value = tribool();
        return true;
    }
    const std::string &text = a != options.end() ? a->second.value : b->second.value;
    if (text != "true" && text != "false")
        return false;
    value = tribool(text);
    return true;
}

bool validLoonAlterId(const std::string &alter_id) {
    if (alter_id.empty() || alter_id.size() > 5 ||
        !std::all_of(alter_id.begin(), alter_id.end(), [](unsigned char ch) {
            return std::isdigit(ch) != 0;
        }))
        return false;
    return to_int(alter_id, -1) <= 65535;
}

bool isLoonPositionalCandidate(const std::vector<std::string> &configs,
                               const std::string &kind) {
    const size_t minimum = kind == "vmess" ? 5 : 4;
    if (configs.size() < minimum)
        return false;
    // Surge's same-named forms begin their fourth field with a named option
    // (`username=` / `password=`); Loon uses a positional cipher/password.
    const std::string &positional = configs[3];
    if (!positional.empty() && positional.front() == '"')
        return true;
    return positional.find('=') == std::string::npos;
}

ProxyLineResult parseLoonProxyLine(const std::vector<std::string> &configs,
                                        std::string remarks, Proxy &node) {
    const std::string kind = toLower(trim(configs.front()));
    if (kind != "vmess" && kind != "vless" && kind != "trojan" &&
        kind != "anytls" && kind != "hysteria2")
        return ProxyLineResult::Unrecognized;
    if (!isLoonPositionalCandidate(configs, kind))
        return ProxyLineResult::Unrecognized;

    ProxyOption remark_value, server_value, credential_value;
    if (!parseLoonValue(std::move(remarks), remark_value) ||
        !parseLoonValue(configs[1], server_value) ||
        server_value.quoted || !validSharePort(trim(configs[2])))
        return ProxyLineResult::Invalid;
    const std::string server = server_value.value;
    const std::string port = trim(configs[2]);
    const size_t option_start = kind == "vmess" ? 5 : 4;
    if (!parseLoonValue(configs[kind == "vmess" ? 4 : 3],
                             credential_value, true) ||
        credential_value.value.empty())
        return ProxyLineResult::Invalid;

    ProxyOptions options;
    if (!parseProxyOptions(configs, option_start, options, true))
        return ProxyLineResult::Invalid;
    for (const auto &option : options) {
        if (option.second.quoted && option.first != "public-key" &&
            option.first != "salamander-password")
            return ProxyLineResult::Invalid;
    }
    tribool udp, tfo, scv;
    std::string sni, fingerprint;
    if (!loonAliasedOption(options, "sni", "tls-name", sni) ||
        !readOption(options, "tls-profile", fingerprint) ||
        !proxyBoolOption(options, "udp", "udp-relay", udp) ||
        !proxyBoolOption(options, "fast-open", "tfo", tfo) ||
        !proxyBoolOption(options, "skip-cert-verify", "skip-cert-verify", scv))
        return ProxyLineResult::Invalid;

    if (kind == "vmess" || kind == "vless") {
        // Both Xray forms require explicit transport and TLS settings.
        // Only WebSocket and HTTP can carry a path or a Host header.
        std::string transport, path, host, over_tls;
        readOption(options, "transport", transport);
        readOption(options, "path", path);
        readOption(options, "host", host);
        readOption(options, "over-tls", over_tls);
        if (!isXrayUuid(credential_value.value) ||
            (transport != "tcp" && transport != "ws" && transport != "http") ||
            (transport == "tcp" && (!path.empty() || !host.empty())))
            return ProxyLineResult::Invalid;
        if ((over_tls != "true" && over_tls != "false") ||
            (!fingerprint.empty() && over_tls != "true"))
            return ProxyLineResult::Invalid;

        if (kind == "vmess") {
            if (!optionsAreKnown(options, {"transport", "alterid", "path", "host", "over-tls",
                                          "sni", "tls-name", "skip-cert-verify", "tls-profile",
                                          "fast-open", "tfo", "udp", "udp-relay"}))
                return ProxyLineResult::Invalid;
            ProxyOption method_value;
            const auto alter_id_option = options.find("alterid");
            // An omitted alterId defaults to AEAD. An explicit empty value is invalid.
            const std::string alter_id = alter_id_option == options.end()
                ? "0" : alter_id_option->second.value;
            if (!parseLoonValue(configs[3], method_value) || method_value.quoted ||
                method_value.value.empty() || !validLoonAlterId(alter_id) ||
                (!sni.empty() && over_tls != "true"))
                return ProxyLineResult::Invalid;
            vmessConstruct(node, V2RAY_DEFAULT_GROUP, remark_value.value, server, port, "",
                           credential_value.value, alter_id, transport, method_value.value,
                           path, host, "", over_tls == "true" ? "tls" : "", sni,
                           {}, udp, tfo, scv);
            node.Fingerprint = fingerprint;
            return ProxyLineResult::Parsed;
        }

        if (!optionsAreKnown(options, {"transport", "path", "host", "flow", "public-key", "short-id",
                                            "over-tls", "sni", "tls-name", "skip-cert-verify",
                                            "tls-profile", "fast-open", "tfo", "udp", "udp-relay"}))
            return ProxyLineResult::Invalid;
        std::string flow, public_key, short_id;
        readOption(options, "flow", flow);
        readOption(options, "short-id", short_id);
        if (!readOption(options, "public-key", public_key, true))
            return ProxyLineResult::Invalid;
        // Reject partial Reality settings before they can become an ordinary TLS node.
        const bool reality = !public_key.empty() || !flow.empty() || !short_id.empty();
        if (reality && (transport != "tcp" || over_tls != "true" ||
                        flow != "xtls-rprx-vision" || public_key.empty() || sni.empty()))
            return ProxyLineResult::Invalid;
        vlessConstruct(node, XRAY_DEFAULT_GROUP, remark_value.value, server, port, "",
                       credential_value.value, "0", transport, "auto", flow, "", path,
                       host, "", reality ? "reality" : over_tls == "true" ? "tls" : "",
                       public_key, short_id, fingerprint, sni, {}, "none", udp, tfo, scv);
        return ProxyLineResult::Parsed;
    }

    if (kind == "trojan") {
        if (!optionsAreKnown(options, {"transport", "path", "host", "alpn", "sni", "tls-name",
                                            "skip-cert-verify", "tls-profile", "fast-open", "tfo",
                                            "udp", "udp-relay"}))
            return ProxyLineResult::Invalid;
        std::string transport, path, host, alpn;
        if (!readOption(options, "transport", transport) ||
            !readOption(options, "path", path) || !readOption(options, "host", host) ||
            !readOption(options, "alpn", alpn) ||
            (transport.empty() ? false : transport != "tcp" && transport != "ws" && transport != "http") ||
            ((transport.empty() || transport == "tcp") && (!path.empty() || !host.empty())))
            return ProxyLineResult::Invalid;
        if (transport.empty())
            transport = "tcp";
        std::vector<std::string> alpn_list;
        if (!alpn.empty())
            alpn_list.emplace_back(alpn);
        trojanConstruct(node, TROJAN_DEFAULT_GROUP, remark_value.value, server, port,
                        credential_value.value, transport, host, path, fingerprint, sni,
                        alpn_list, true, udp, tfo, scv);
        return ProxyLineResult::Parsed;
    }

    if (kind == "anytls") {
        if (!optionsAreKnown(options, {"sni", "tls-name", "skip-cert-verify", "tls-profile",
                                            "fast-open", "tfo", "udp", "udp-relay", "block-quic"}))
            return ProxyLineResult::Invalid;
        std::string block_quic;
        if (!readOption(options, "block-quic", block_quic) ||
            (options.count("block-quic") != 0 && block_quic != "false"))
            return ProxyLineResult::Invalid;
        anyTlSConstruct(node, ANYTLS_DEFAULT_GROUP, remark_value.value, port,
                        credential_value.value, server, {}, fingerprint, sni, udp, tfo,
                        scv, tribool(), "", 30, 30, 0);
        return ProxyLineResult::Parsed;
    }

    if (!optionsAreKnown(options, {"sni", "tls-name", "skip-cert-verify", "tls-cert-sha256",
                                        "download-bandwidth", "salamander-password", "fast-open",
                                        "tfo", "udp", "udp-relay"}))
        return ProxyLineResult::Invalid;
    std::string certificate, down, salamander_password;
    if (!readOption(options, "tls-cert-sha256", certificate) ||
        !readOption(options, "download-bandwidth", down) ||
        !readOption(options, "salamander-password", salamander_password, true) ||
        (!down.empty() && !validHysteriaUriMbps(down)) ||
        (!certificate.empty() && !scv.is_undef() && scv.get()))
        return ProxyLineResult::Invalid;
    hysteria2Construct(node, HYSTERIA2_DEFAULT_GROUP, remark_value.value, server, port,
                       credential_value.value, sni, "", down, "",
                       salamander_password.empty() ? "" : "salamander",
                       salamander_password, sni, "", "", udp, tfo, scv);
    node.Fingerprint = certificate;
    return ProxyLineResult::Parsed;
}

bool parseQuanXEndpoint(const std::string &input, std::string &server,
                        std::string &port) {
    const std::string endpoint = trim(input);
    if (endpoint.empty() || endpoint.find_first_of(",\r\n") != std::string::npos)
        return false;
    if (endpoint.front() == '[') {
        const size_t closing = endpoint.find("]:");
        if (closing == std::string::npos)
            return false;
        server = endpoint.substr(1, closing - 1);
        port = endpoint.substr(closing + 2);
    } else {
        const size_t colon = endpoint.rfind(':');
        if (colon == std::string::npos)
            return false;
        server = endpoint.substr(0, colon);
        port = endpoint.substr(colon + 1);
    }
    return !server.empty() && validSharePort(port);
}

bool parseQuanXTlsAlpn(const std::string &hex, std::vector<std::string> &alpn_list) {
    alpn_list.clear();
    if (hex.empty())
        return true;
    if (hex.size() % 2 != 0 ||
        !std::all_of(hex.begin(), hex.end(), [](unsigned char ch) {
            return std::isxdigit(ch) != 0;
        }))
        return false;
    std::string bytes;
    bytes.reserve(hex.size() / 2);
    const auto nibble = [](unsigned char ch) -> unsigned char {
        if (ch >= '0' && ch <= '9')
            return ch - '0';
        ch = static_cast<unsigned char>(std::tolower(ch));
        return static_cast<unsigned char>(ch - 'a' + 10);
    };
    for (size_t i = 0; i < hex.size(); i += 2)
        bytes.push_back(static_cast<char>((nibble(hex[i]) << 4) | nibble(hex[i + 1])));
    for (size_t offset = 0; offset < bytes.size();) {
        const size_t length = static_cast<unsigned char>(bytes[offset++]);
        if (length == 0 || length > bytes.size() - offset)
            return false;
        alpn_list.emplace_back(bytes.substr(offset, length));
        offset += length;
    }
    return !alpn_list.empty();
}

bool validQuanXReality(const std::string &public_key, const std::string &short_id) {
    if (public_key.size() != 43 ||
        !std::all_of(public_key.begin(), public_key.end(), [](unsigned char ch) {
            return std::isalnum(ch) != 0 || ch == '-' || ch == '_';
        }))
        return false;
    const std::string decoded = urlSafeBase64Decode(public_key);
    if (decoded.size() != 32 || urlSafeBase64Encode(decoded) != public_key)
        return false;
    return short_id.empty() ||
           (short_id.size() <= 16 && short_id.size() % 2 == 0 &&
            std::all_of(short_id.begin(), short_id.end(), [](unsigned char ch) {
                return std::isxdigit(ch) != 0;
            }));
}

struct QuanXTransport {
    std::string network = "tcp";
    std::string fake_type;
    std::string host;
    std::string path;
    std::string sni;
    std::string tls;
};

bool parseQuanXTransport(const ProxyOptions &options, bool reality,
                         QuanXTransport &transport) {
    std::string obfs, host, path;
    readOption(options, "obfs", obfs);
    readOption(options, "obfs-host", host);
    readOption(options, "obfs-uri", path);
    if (obfs.empty())
        return host.empty() && path.empty() && !reality;
    if (obfs == "http") {
        if (reality)
            return false;
        transport.fake_type = "http";
        transport.host = host;
        transport.path = path;
        return true;
    }
    if (obfs == "ws") {
        if (reality)
            return false;
        transport.network = "ws";
        transport.host = host;
        transport.path = path;
        return true;
    }
    if (obfs == "over-tls") {
        if (!path.empty() || host.empty())
            return false;
        transport.sni = host;
        transport.tls = reality ? "reality" : "tls";
        return true;
    }
    if (obfs == "wss") {
        if (host.empty())
            return false;
        transport.network = "ws";
        transport.host = host;
        transport.path = path;
        transport.sni = host;
        transport.tls = reality ? "reality" : "tls";
        return true;
    }
    return false;
}

ProxyLineResult parseQuanXProxyLine(const std::vector<std::string> &configs,
                                          std::string kind, Proxy &node) {
    kind = toLower(trim(kind));
    if (kind != "vmess" && kind != "vless" && kind != "trojan" &&
        kind != "anytls")
        return ProxyLineResult::Unrecognized;
    if (configs.size() < 2)
        return ProxyLineResult::Invalid;
    // A Surge proxy can be named "vmess" or "trojan". A protocol in the
    // first field belongs to Surge, where QuanX expects a host and port.
    const std::string first = toLower(trim(configs.front()));
    if (first == "vmess" || first == "vless" || first == "trojan" ||
        first == "anytls" || first == "ss" || first == "socks5" ||
        first == "http" || first == "wireguard" || first == "snell" ||
        first == "custom" || first == "direct" || first == "reject" ||
        first == "reject-tinygif")
        return ProxyLineResult::Unrecognized;

    std::string server, port;
    ProxyOptions options;
    if (!parseQuanXEndpoint(configs.front(), server, port) ||
        !parseProxyOptions(configs, 1, options, false))
        return ProxyLineResult::Invalid;

    std::string remarks, password, public_key, short_id, alpn_hex;
    readOption(options, "tag", remarks);
    readOption(options, "password", password);
    readOption(options, "reality-base64-pubkey", public_key);
    readOption(options, "reality-hex-shortid", short_id);
    readOption(options, "tls-alpn", alpn_hex);
    const bool reality = !public_key.empty() || !short_id.empty();
    if (remarks.empty() || password.empty() ||
        (reality && !validQuanXReality(public_key, short_id)))
        return ProxyLineResult::Invalid;

    tribool udp, tfo, tls_verification;
    if (!proxyBoolOption(options, "udp-relay", "udp-relay", udp) ||
        !proxyBoolOption(options, "fast-open", "fast-open", tfo) ||
        !proxyBoolOption(options, "tls-verification", "tls-verification", tls_verification) ||
        (reality && !tfo.is_undef() && tfo.get()))
        return ProxyLineResult::Invalid;
    // QuanX expresses verification positively. Leave skip-cert-verify
    // unset when the source relies on the client's default.
    tribool scv;
    if (!tls_verification.is_undef())
        scv = !tls_verification.get();
    std::vector<std::string> alpn_list;
    if (!parseQuanXTlsAlpn(alpn_hex, alpn_list) ||
        (reality && (!alpn_list.empty() || !tls_verification.is_undef())))
        return ProxyLineResult::Invalid;

    if (kind == "vmess" || kind == "vless") {
        const bool vmess = kind == "vmess";
        if (!optionsAreKnown(
                options,
                vmess ? std::initializer_list<const char *>{
                            "method", "password", "aead", "obfs", "obfs-host", "obfs-uri",
                            "reality-base64-pubkey", "reality-hex-shortid", "tls-alpn",
                            "fast-open", "udp-relay", "tls-verification", "tag"}
                      : std::initializer_list<const char *>{
                            "method", "password", "obfs", "obfs-host", "obfs-uri",
                            "reality-base64-pubkey", "reality-hex-shortid", "vless-flow",
                            "tls-alpn", "fast-open", "udp-relay", "tls-verification", "tag"}) ||
            !isXrayUuid(password))
            return ProxyLineResult::Invalid;
        std::string method, aead_text, flow;
        readOption(options, "method", method);
        readOption(options, "aead", aead_text);
        readOption(options, "vless-flow", flow);
        tribool aead;
        if (method.empty() || (!vmess && method != "none") ||
            (!aead_text.empty() && !aead.set(aead_text)) ||
            (!flow.empty() && flow != "xtls-rprx-vision"))
            return ProxyLineResult::Invalid;
        QuanXTransport transport;
        if (!parseQuanXTransport(options, reality, transport) ||
            (!alpn_list.empty() && transport.tls != "tls") ||
            (!tls_verification.is_undef() && transport.tls != "tls") ||
            (!flow.empty() && (!reality || transport.network != "tcp")))
            return ProxyLineResult::Invalid;
        if (vmess) {
            vmessConstruct(node, V2RAY_DEFAULT_GROUP, remarks, server, port,
                           transport.fake_type, password,
                           !aead.is_undef() && !aead.get() ? "1" : "0",
                           transport.network, method, transport.path, transport.host, "",
                           transport.tls, transport.sni, alpn_list, udp, tfo, scv);
            node.PublicKey = public_key;
            node.ShortId = short_id;
        } else {
            vlessConstruct(node, XRAY_DEFAULT_GROUP, remarks, server, port,
                           transport.fake_type, password, "0", transport.network, method,
                           flow, "", transport.path, transport.host, "", transport.tls,
                           public_key, short_id, "", transport.sni, alpn_list, "none",
                           udp, tfo, scv);
        }
        return ProxyLineResult::Parsed;
    }

    if (kind == "trojan") {
        if (!optionsAreKnown(options, {"password", "over-tls", "tls-host", "obfs",
                                             "obfs-host", "obfs-uri", "reality-base64-pubkey",
                                             "reality-hex-shortid", "tls-alpn", "fast-open",
                                             "udp-relay", "tls-verification", "tag"}))
            return ProxyLineResult::Invalid;
        std::string over_tls, tls_host, obfs;
        readOption(options, "over-tls", over_tls);
        readOption(options, "tls-host", tls_host);
        readOption(options, "obfs", obfs);
        QuanXTransport transport;
        if (obfs.empty()) {
            if (over_tls != "true" || tls_host.empty())
                return ProxyLineResult::Invalid;
            transport.tls = reality ? "reality" : "tls";
            transport.sni = tls_host;
        } else if (!over_tls.empty() || !tls_host.empty() || obfs != "wss" ||
                   !parseQuanXTransport(options, reality, transport)) {
            return ProxyLineResult::Invalid;
        }
        if ((!alpn_list.empty() && transport.tls != "tls") ||
            (!tls_verification.is_undef() && transport.tls != "tls"))
            return ProxyLineResult::Invalid;
        trojanConstruct(node, TROJAN_DEFAULT_GROUP, remarks, server, port, password,
                        transport.network, transport.host, transport.path, "", transport.sni,
                        alpn_list, true, udp, tfo, scv);
        node.TLSStr = transport.tls;
        node.PublicKey = public_key;
        node.ShortId = short_id;
        return ProxyLineResult::Parsed;
    }

    if (!optionsAreKnown(options, {"password", "over-tls", "tls-host",
                                         "reality-base64-pubkey", "reality-hex-shortid",
                                         "tls-alpn", "fast-open", "udp-relay",
                                         "tls-verification", "tag"}))
        return ProxyLineResult::Invalid;
    std::string over_tls, tls_host;
    readOption(options, "over-tls", over_tls);
    readOption(options, "tls-host", tls_host);
    if (over_tls != "true" || (reality && tls_host.empty()))
        return ProxyLineResult::Invalid;
    anyTlSConstruct(node, ANYTLS_DEFAULT_GROUP, remarks, port, password, server,
                    alpn_list, "", tls_host, udp, tfo, scv, tribool(), "", 30, 30, 0);
    node.TLSStr = reality ? "reality" : "tls";
    node.TLSSecure = true;
    node.PublicKey = public_key;
    node.ShortId = short_id;
    return ProxyLineResult::Parsed;
}

} // namespace

namespace subparser {

ProxyLineResult parseProxyLine(const std::vector<std::string> &fields,
                               const std::string &name, Proxy &node) {
    const auto result = parseLoonProxyLine(fields, name, node);
    return result == ProxyLineResult::Unrecognized ? parseQuanXProxyLine(fields, name, node) : result;
}

} // namespace subparser
