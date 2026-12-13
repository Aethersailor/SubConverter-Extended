#include "share_uri.h"
#include "utils/regexp.h"
#include "utils/urlencode.h"

using namespace subparser;

namespace {

bool parseCredentials(const std::string &userinfo, std::string &username,
                      std::string &password) {
    std::string decoded;
    if (userinfo.find(':') != std::string::npos)
        decoded = decodeShareUriUserInfo(userinfo);
    else if (!decodeStrictBase64(userinfo, decoded))
        return false;

    const size_t colon = decoded.find(':');
    if (colon == std::string::npos)
        return false;
    username = decoded.substr(0, colon);
    password = decoded.substr(colon + 1);
    return true;
}

bool parseAuthenticatedProxy(const std::string &input, size_t at, std::string &username,
                             std::string &password, std::string &server, std::string &port) {
    return at != 0 && at + 1 < input.size() &&
           parseCredentials(input.substr(0, at), username, password) &&
           parseShareAuthority(input.substr(at + 1), server, port);
}

void parseTelegramProxy(const std::string &link, Proxy &node, bool socks) {
    const auto server = getUrlArg(link, "server");
    const auto port = getUrlArg(link, "port");
    const auto username = decodedUrlArg(link, "user");
    const auto password = decodedUrlArg(link, "pass");
    auto remarks = decodedUrlArg(link, "remarks");
    auto group = decodedUrlArg(link, "group");

    if (server.empty() || !validSharePort(port) ||
        hasLineBreak({server, username, password, remarks, group}))
        return;
    if (group.empty())
        group = socks ? SOCKS_DEFAULT_GROUP : HTTP_DEFAULT_GROUP;
    if (remarks.empty())
        remarks = server + ":" + port;
    if (socks)
        socksConstruct(node, group, remarks, server, port, username, password);
    else
        httpConstruct(node, group, remarks, server, port, username, password, strFind(link, "/https"));
}

} // namespace

void explodeSS(std::string ss, Proxy &node) {
    if (!startsWith(ss, "ss://"))
        return;

    std::string ps, password, method, server, port, plugin, pluginopts,
            addition, group = SS_DEFAULT_GROUP;
    ss.erase(0, 5);

    const size_t fragment_pos = ss.find('#');
    if (fragment_pos != std::string::npos) {
        ps = decodeShareUriUserInfo(ss.substr(fragment_pos + 1));
        ss.erase(fragment_pos);
    }
    const size_t query_pos = ss.find('?');
    if (query_pos != std::string::npos) {
        addition = ss.substr(query_pos + 1);
        ss.erase(query_pos);
        std::string plugin_value = urlDecode(getUrlArg(addition, "plugin"));
        const size_t plugin_separator = plugin_value.find(';');
        plugin = plugin_value.substr(0, plugin_separator);
        if (plugin_separator != std::string::npos)
            pluginopts = plugin_value.substr(plugin_separator + 1);

        std::string encoded_group = getUrlArg(addition, "group");
        std::string decoded_group;
        if (!encoded_group.empty() && decodeStrictBase64(encoded_group, decoded_group))
            group = std::move(decoded_group);
    }
    if (!ss.empty() && ss.back() == '/')
        ss.pop_back();

    const size_t at = ss.rfind('@');
    if (at != std::string::npos) {
        if (!parseAuthenticatedProxy(ss, at, method, password, server, port))
            return;
    } else {
        std::string decoded;
        if (!decodeStrictBase64(ss, decoded))
            return;
        const size_t decoded_at = decoded.rfind('@');
        if (decoded_at == std::string::npos || decoded_at == 0 ||
            decoded_at + 1 >= decoded.size())
            return;
        const size_t colon = decoded.find(':');
        if (colon == std::string::npos || colon >= decoded_at ||
            !parseShareAuthority(decoded.substr(decoded_at + 1), server, port))
            return;
        method = decoded.substr(0, colon);
        password = decoded.substr(colon + 1, decoded_at - colon - 1);
    }
    if (method.empty() || password.empty() ||
        hasLineBreak({method, password, group, ps, plugin, pluginopts}))
        return;
    if (ps.empty())
        ps = server + ":" + port;

    ssConstruct(node, group, ps, server, port, password, method, plugin, pluginopts);
}

void explodeSSR(std::string ssr, Proxy &node) {
    std::string strobfs;
    std::string remarks, group, server, port, method, password, protocol, protoparam, obfs, obfsparam;
    if (!startsWith(ssr, "ssr://"))
        return;
    if (!decodeStrictBase64(replaceAllDistinct(ssr.substr(6), "\r", ""), ssr))
        return;
    if (strFind(ssr, "/?")) {
        strobfs = ssr.substr(ssr.find("/?") + 2);
        ssr = ssr.substr(0, ssr.find("/?"));
        decodeStrictBase64(getUrlArg(strobfs, "group"), group);
        decodeStrictBase64(getUrlArg(strobfs, "remarks"), remarks);
        decodeStrictBase64(getUrlArg(strobfs, "obfsparam"), obfsparam);
        decodeStrictBase64(getUrlArg(strobfs, "protoparam"), protoparam);
        obfsparam = regReplace(obfsparam, "\\s", "");
        protoparam = regReplace(protoparam, "\\s", "");
    }

    size_t fields_start = 0;
    if (!ssr.empty() && ssr.front() == '[') {
        const size_t bracket = ssr.find(']');
        if (bracket == std::string::npos || bracket + 1 >= ssr.size() || ssr[bracket + 1] != ':')
            return;
        server = ssr.substr(1, bracket - 1);
        fields_start = bracket + 2;
    } else {
        const size_t colon = ssr.find(':');
        if (colon == std::string::npos)
            return;
        server = ssr.substr(0, colon);
        fields_start = colon + 1;
    }
    const string_array fields = split(ssr.substr(fields_start), ":");
    if (server.empty() || fields.size() != 5)
        return;
    port = fields[0];
    protocol = fields[1];
    method = fields[2];
    obfs = fields[3];
    if (!validSharePort(port) || protocol.empty() || method.empty() || obfs.empty() ||
        !decodeStrictBase64(fields[4], password))
        return;
    if (hasLineBreak({server, protocol, method, obfs, password, group, remarks}))
        return;

    if (group.empty())
        group = SSR_DEFAULT_GROUP;
    if (remarks.empty())
        remarks = server + ":" + port;

    if (isPlainShadowsocks(method, protocol, obfs)) {
        ssConstruct(node, group, remarks, server, port, password, method, "", "");
    } else {
        ssrConstruct(node, group, remarks, server, port, protocol, method, obfs, password, obfsparam, protoparam);
    }
}

namespace subparser {

void explodeSocks(std::string link, Proxy &node) {
    if (!startsWith(link, "socks://")) {
        parseTelegramProxy(link, node, true);
        return;
    }

    std::string remarks, server, port, username, password;
    link.erase(0, 8);
    if (const auto fragment = link.find('#'); fragment != std::string::npos) {
        remarks = decodeShareUriUserInfo(link.substr(fragment + 1));
        link.erase(fragment);
    }
    if (!link.empty() && link.back() == '/')
        link.pop_back();

    const auto at = link.rfind('@');
    if (at != std::string::npos) {
        if (!parseAuthenticatedProxy(link, at, username, password, server, port))
            return;
    } else if (!parseShareAuthority(link, server, port)) {
        std::string decoded;
        if (!decodeStrictBase64(link, decoded))
            return;
        const auto decoded_at = decoded.rfind('@');
        if (decoded_at == std::string::npos) {
            if (!parseShareAuthority(decoded, server, port))
                return;
        } else if (!parseAuthenticatedProxy(decoded, decoded_at, username, password, server, port)) {
            return;
        }
    }
    if (hasLineBreak({username, password, remarks}))
        return;
    if (remarks.empty())
        remarks = server + ":" + port;
    socksConstruct(node, SOCKS_DEFAULT_GROUP, remarks, server, port, username, password);
}

void explodeHTTP(const std::string &link, Proxy &node) {
    parseTelegramProxy(link, node, false);
}

void explodeHTTPSub(std::string link, Proxy &node) {
    std::string group, remarks, server, port, username, password;
    std::string addition;
    bool tls = strFind(link, "https://");
    auto pos = link.find('?');
    if (pos != std::string::npos) {
        addition = link.substr(pos + 1);
        link.erase(pos);
        remarks = urlDecode(getUrlArg(addition, "remarks"));
        group = urlDecode(getUrlArg(addition, "group"));
    }
    link.erase(0, link.find("://") + 3);
    std::string decoded_link;
    if (!decodeStrictBase64(link, decoded_link))
        return;
    link = std::move(decoded_link);
    const size_t at = link.rfind('@');
    std::string authority = link;
    if (at != std::string::npos) {
        if (at == 0 || at + 1 >= link.size())
            return;
        const std::string userinfo = link.substr(0, at);
        const size_t colon = userinfo.find(':');
        if (colon == std::string::npos)
            return;
        username = userinfo.substr(0, colon);
        password = userinfo.substr(colon + 1);
        authority = link.substr(at + 1);
    }
    if (!parseShareAuthority(authority, server, port) ||
        hasLineBreak({username, password, remarks, group}))
        return;

    if (group.empty())
        group = HTTP_DEFAULT_GROUP;
    if (remarks.empty())
        remarks = server + ":" + port;
    httpConstruct(node, group, remarks, server, port, username, password, tls);
}

} // namespace subparser

bool isLegacyHttpProxyUri(const std::string &link) {
    if (!startsWith(link, "http://") && !startsWith(link, "https://"))
        return false;

    const size_t scheme_end = link.find("://") + 3;
    const size_t query_start = link.find('?', scheme_end);
    const size_t fragment_start = link.find('#', scheme_end);
    if (fragment_start != std::string::npos)
        return false;

    const size_t authority_end = query_start == std::string::npos ? link.size() : query_start;
    if (authority_end == scheme_end || link.find('/', scheme_end) < authority_end)
        return false;

    bool has_legacy_metadata = false;
    if (query_start != std::string::npos) {
        for (const std::string &item : split(link.substr(query_start + 1), "&")) {
            if (item.empty())
                continue;
            const size_t equals = item.find('=');
            const std::string key = item.substr(0, equals);
            if (key != "remarks" && key != "group")
                return false;
            has_legacy_metadata = true;
        }
    }

    Proxy candidate;
    explodeHTTPSub(link, candidate);
    if ((candidate.Type == ProxyType::HTTP || candidate.Type == ProxyType::HTTPS) &&
        !candidate.Hostname.empty() && candidate.Port != 0)
        return true;

    // A no-path HTTP(S) URI carrying only the legacy remarks/group metadata is
    // still a direct-node candidate when its Base64 payload is malformed. Keep
    // it on the local parser path so it fails closed instead of being fetched as
    // a remote subscription.
    return has_legacy_metadata;
}
