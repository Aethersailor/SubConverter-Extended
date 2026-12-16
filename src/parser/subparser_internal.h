#pragma once

#include <initializer_list>
#include <string_view>

#include "subparser.h"

namespace subparser {

inline bool hasLineBreak(std::initializer_list<std::string_view> fields) {
    for (const auto field : fields)
        if (field.find_first_of("\r\n") != std::string_view::npos)
            return true;
    return false;
}

inline void appendIndexedNode(std::vector<Proxy> &nodes, Proxy &&node) {
    node.Id = static_cast<uint32_t>(nodes.size());
    nodes.emplace_back(std::move(node));
}

bool validSharePort(const std::string &port);
uint16_t parseUint16Option(const std::string &value, uint16_t fallback,
                           bool allow_seconds_suffix = false);
bool isXrayUuid(const std::string &value);
std::string normalizeXrayTransport(std::string network);
void addVlessHeader(Proxy &node, const std::string &key, const std::string &value);
bool supportsSsCipher(const std::string &method);
bool isPlainShadowsocks(const std::string &method, const std::string &protocol,
                        const std::string &obfs);

bool validHysteriaUriMbps(const std::string &value);
bool normalizeHysteriaProtocol(std::string &protocol);
bool validHysteriaHopInterval(const std::string &interval);
bool validHysteria2PortToken(const std::string &token, uint16_t &first_port,
                             std::string *remaining = nullptr);
bool normalizeHysteriaPortSpec(const std::string &value, std::string &normalized,
                               uint16_t &first_port);

std::string stripProxyQuotes(std::string value);
std::string normalizeWireGuardAllowedIPs(const std::string &value);
std::string normalizeWireGuardReserved(std::string value);
bool validWireGuardPeer(const WireGuardPeer &peer);
void syncLegacyWireGuardProjection(Proxy &node);
void wireguardConstruct(Proxy &node, const std::string &group, const std::string &remarks, const std::string &server,
                        const std::string &port, const std::string &selfIp, const std::string &selfIpv6,
                        const std::string &privKey, const std::string &pubKey, const std::string &psk,
                        const string_array &dns, const std::string &mtu, const std::string &keepalive,
                        const std::string &testUrl, const std::string &clientId, const tribool &udp,
                        const std::string &underlying_proxy);

void explodeSocks(std::string link, Proxy &node);
void explodeHTTP(const std::string &link, Proxy &node);
void explodeHTTPSub(std::string link, Proxy &node);
void explodeNetch(const std::string &netch, Proxy &node);
void explodeTuic(const std::string &tuic, Proxy &node);

enum class ProxyLineResult { Unrecognized, Invalid, Parsed };
ProxyLineResult parseProxyLine(const std::vector<std::string> &fields,
                               const std::string &name, Proxy &node);
bool explodeSurge(const std::string &surge, std::vector<Proxy> &nodes);
bool parseClash(std::string &content, std::vector<Proxy> &nodes, bool surge_vless);

} // namespace subparser
