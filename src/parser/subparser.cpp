#include "json_config.h"
#include "utils/base64/base64.h"
#include "utils/network.h"
#include "utils/parser_memory.h"
#include "utils/regexp.h"

#include <algorithm>
#include <cctype>
#include <string_view>

using namespace subparser;

namespace {

void parseLinkList(std::string &sub, std::vector<Proxy> &nodes) {
    const auto first = sub.find_first_not_of(" \t\r\n");
    const auto prefix = first == std::string::npos ? std::string_view{} : std::string_view(sub).substr(first, 32);
    // A short prefix distinguishes plain links without scanning a Base64 body.
    if (prefix.find("://") == std::string_view::npos) {
        sub = base64Decode(sub, true, true);
        if ((sub.find("[Proxy]") != std::string::npos ||
             regFind(sub, "(?i)(vmess|vless|shadowsocks|hysteria2|anytls|http|trojan)\\s*?=")) &&
            explodeSurge(sub, nodes))
            return;
    }

    const char delimiter = sub.find('\n') != std::string::npos ? '\n'
                         : sub.find('\r') != std::string::npos ? '\r' : ' ';
    std::string link;
    for (size_t start = 0; start < sub.size();) {
        const auto end = sub.find(delimiter, start);
        link.assign(sub, start, end - start);
        start = end == std::string::npos ? sub.size() : end + 1;
        if (link.rfind('\r') != std::string::npos)
            link.pop_back();
        if (link.empty())
            continue;
        if (startsWith(link, "mierus://")) {
            explodeMierusNodes(link, nodes);
            continue;
        }
        Proxy node;
        explode(link, node);
        if (node.Type != ProxyType::Unknown)
            nodes.emplace_back(std::move(node));
    }
}

void parseSubscription(std::string &sub, std::vector<Proxy> &nodes, bool surge_vless,
                       const rapidjson::Value *json = nullptr) {
    if (startsWith(sub, "ssd://")) {
        explodeSSD(std::move(sub), nodes);
        return;
    }
    if (parseClash(sub, nodes, surge_vless))
        return;

    const auto first = sub.find_first_not_of(" \t\r\n");
    if (first != std::string::npos && sub[first] == '{') {
        rapidjson::Document document;
        if (!json) {
            document.Parse(sub.c_str());
            json = &document;
        }
        if (json->IsObject() && parseSingbox(*json, nodes, surge_vless))
            return;
    }
    if (!explodeSurge(sub, nodes))
        parseLinkList(sub, nodes);
}

} // namespace

void explode(const std::string &link, Proxy &node) {
    if (startsWith(link, "ssr://"))
        explodeSSR(link, node);
    else if (startsWith(link, "vmess://") || startsWith(link, "vmess1://"))
        explodeVmess(link, node);
    else if (startsWith(link, "ss://"))
        explodeSS(link, node);
    else if (startsWith(link, "socks://") || startsWith(link, "https://t.me/socks") ||
             startsWith(link, "tg://socks"))
        explodeSocks(link, node);
    else if (startsWith(link, "https://t.me/http") || startsWith(link, "tg://http")) //telegram style http link
        explodeHTTP(link, node);
    else if (startsWith(link, "Netch://"))
        explodeNetch(link, node);
    else if (startsWith(link, "trojan://") || startsWith(link, "trojan-go://"))
        explodeTrojan(link, node);
    else if (strFind(link, "vless://") || strFind(link, "vless1://"))
        explodeVless(link, node);
    else if (strFind(link, "hysteria://") || strFind(link, "hy://"))
        explodeHysteria(link, node);
    else if (strFind(link, "tuic://"))
        explodeTuic(link, node);
    else if (strFind(link, "anytls://"))
        explodeAnyTLS(link, node);
    else if (startsWith(link, "naive+https://") ||
             startsWith(link, "naive+quic://"))
        explodeNaive(link, node);
    else if (startsWith(link, "wireguard://"))
        explodeWireGuard(link, node);
    else if (startsWith(link, "hysteria2+realm://") ||
             startsWith(link, "hysteria2+realm+http://"))
        explodeHysteria2Realm(link, node);
    else if (strFind(link, "hysteria2://") || strFind(link, "hy2://"))
        explodeHysteria2(link, node);
    else if (startsWith(link, "mierus://") || startsWith(link, "mieru://"))
        explodeMierus(link, node);
    else if (isLink(link))
        explodeHTTPSub(link, node);
}

void explodeSub(std::string sub, std::vector<Proxy> &nodes, bool surge_vless) {
    parseSubscription(sub, nodes, surge_vless);
}

int explodeConfContent(const std::string &content, std::vector<Proxy> &nodes, bool surge_vless) {
    reserveSubscriptionParseMemory(content);
    const auto first = std::find_if_not(content.begin(), content.end(), [](unsigned char ch) {
        return std::isspace(ch) != 0;
    });
    if (first != content.end() && (*first == '[' || *first == '{')) {
        rapidjson::Document document;
        document.Parse(content.c_str());
        if (!document.HasParseError() && parseJsonConfig(document, content, nodes))
            return !nodes.empty();

        // Keep the same document for sing-box after checking the legacy config formats.
        std::string sub = content;
        parseSubscription(sub, nodes, surge_vless, &document);
    } else {
        explodeSub(content, nodes, surge_vless);
    }
    return !nodes.empty();
}
