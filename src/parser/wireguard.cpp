#include "share_uri.h"
#include "utils/network.h"

#include <algorithm>
#include <cctype>

using namespace subparser;

namespace subparser {

std::string stripProxyQuotes(std::string value) {
    value = trim(value);
    if (value.size() >= 2 &&
        ((value.front() == '"' && value.back() == '"') ||
         (value.front() == '\'' && value.back() == '\'')))
        value = value.substr(1, value.size() - 2);
    return trim(value);
}

std::string normalizeWireGuardAllowedIPs(const std::string &value) {
    string_array networks;
    for (std::string network : split(value, ",")) {
        network = trim(network);
        if (network.empty())
            return {};
        const size_t slash = network.find('/');
        const std::string address = slash == std::string::npos
                                        ? network
                                        : network.substr(0, slash);
        const bool ipv4 = isIPv4(address);
        const bool ipv6 = isIPv6(address);
        if (!ipv4 && !ipv6)
            return {};
        if (slash == std::string::npos) {
            network += ipv6 ? "/128" : "/32";
        } else {
            const std::string prefix = network.substr(slash + 1);
            if (prefix.empty() ||
                !std::all_of(prefix.begin(), prefix.end(), [](unsigned char ch) {
                    return std::isdigit(ch) != 0;
                }))
                return {};
            const int bits = to_int(prefix, -1);
            if (bits < 0 || bits > (ipv6 ? 128 : 32))
                return {};
        }
        networks.emplace_back(std::move(network));
    }
    return join(networks, ", ");
}

bool validWireGuardPeer(const WireGuardPeer &peer) {
    return !peer.Hostname.empty() && peer.Port > 0 && !peer.PublicKey.empty() &&
           !peer.AllowedIPs.empty();
}

std::string normalizeWireGuardReserved(std::string value) {
    value = replaceAllDistinct(stripProxyQuotes(std::move(value)), "/", ",");
    string_array bytes;
    for (std::string item : split(value, ",")) {
        item = trim(item);
        if (item.empty() || item.size() > 3 ||
            !std::all_of(item.begin(), item.end(), [](unsigned char ch) {
                return std::isdigit(ch) != 0;
            }))
            return {};
        const int byte = to_int(item, -1);
        if (byte < 0 || byte > 255)
            return {};
        bytes.emplace_back(std::to_string(byte));
    }
    return join(bytes, ",");
}

void syncLegacyWireGuardProjection(Proxy &node) {
    if (node.WireGuardLocalAddresses.empty()) {
        if (!node.SelfIP.empty())
            node.WireGuardLocalAddresses.emplace_back(node.SelfIP);
        if (!node.SelfIPv6.empty())
            node.WireGuardLocalAddresses.emplace_back(node.SelfIPv6);
    }
    if (node.WireGuardPeers.empty()) {
        WireGuardPeer peer;
        peer.Hostname = node.Hostname;
        peer.Port = node.Port;
        peer.PublicKey = node.PublicKey;
        peer.PreSharedKey = node.PreSharedKey;
        peer.AllowedIPs = node.AllowedIPs;
        peer.Reserved = node.ClientId;
        peer.KeepAlive = node.KeepAlive;
        if (validWireGuardPeer(peer))
            node.WireGuardPeers.emplace_back(std::move(peer));
    }
    if (!node.WireGuardPeers.empty()) {
        const WireGuardPeer &peer = node.WireGuardPeers.front();
        node.Hostname = peer.Hostname;
        node.Port = peer.Port;
        node.PublicKey = peer.PublicKey;
        node.PreSharedKey = peer.PreSharedKey;
        node.AllowedIPs = peer.AllowedIPs;
        node.ClientId = peer.Reserved;
        node.KeepAlive = peer.KeepAlive;
    }
}

} // namespace subparser

void explodeWireGuard(std::string wireguard, Proxy &node) {
    ParsedShareUri parsed;
    if (!parseShareUri(std::move(wireguard), "wireguard", parsed))
        return;

    const std::string public_key = decodedUrlArg(parsed.query, "publickey");
    const std::string address = decodedUrlArg(parsed.query, "address");
    if (parsed.user.empty() || public_key.empty() || address.empty())
        return;

    string_array local_addresses;
    std::string self_ip;
    std::string self_ipv6;
    for (std::string item : split(address, ",")) {
        item = trim(item);
        if (item.empty())
            return;
        const size_t slash = item.find('/');
        const std::string host = slash == std::string::npos
                                     ? item
                                     : item.substr(0, slash);
        const std::string prefix = slash == std::string::npos
                                       ? std::string()
                                       : item.substr(slash + 1);
        if (slash != std::string::npos &&
            (prefix.empty() || prefix.size() > 3 ||
             !std::all_of(prefix.begin(), prefix.end(), [](unsigned char ch) {
                 return std::isdigit(ch) != 0;
             })))
            return;
        if (isIPv4(host)) {
            if (!self_ip.empty())
                return;
            if (!prefix.empty() && to_int(prefix, -1) > 32)
                return;
            self_ip = host;
            if (slash == std::string::npos)
                item += "/32";
        } else if (isIPv6(host)) {
            if (!self_ipv6.empty())
                return;
            if (!prefix.empty() && to_int(prefix, -1) > 128)
                return;
            self_ipv6 = host;
            if (slash == std::string::npos)
                item += "/128";
        } else {
            return;
        }
        local_addresses.emplace_back(std::move(item));
    }

    const std::string mtu = decodedUrlArg(parsed.query, "mtu");
    if (!mtu.empty() && parseUint16Option(mtu, 0) == 0)
        return;
    const std::string raw_reserved = decodedUrlArg(parsed.query, "reserved");
    const std::string reserved = normalizeWireGuardReserved(raw_reserved);
    if (!raw_reserved.empty() && reserved.empty())
        return;

    if (parsed.remark.empty())
        parsed.remark = parsed.host + ":" + parsed.port;
    wireguardConstruct(node, WG_DEFAULT_GROUP, parsed.remark, parsed.host,
                       parsed.port, self_ip, self_ipv6, parsed.user, public_key,
                       decodedUrlArg(parsed.query, "presharedkey"), {}, mtu,
                       "0", "", reserved, tribool(), "");
    node.WireGuardLocalAddresses = std::move(local_addresses);
}
