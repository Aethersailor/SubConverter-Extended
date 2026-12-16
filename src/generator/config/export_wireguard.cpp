#include "subexport_internal.h"

#include <algorithm>
#include <cctype>

#include "utils/network.h"
#include "utils/stl_extra.h"

namespace subexport {

std::vector<WireGuardPeer> wireGuardPeers(const Proxy &node) {
  if (!node.WireGuardPeers.empty())
    return node.WireGuardPeers;
  WireGuardPeer peer;
  peer.Hostname = node.Hostname;
  peer.Port = node.Port;
  peer.PublicKey = node.PublicKey;
  peer.PreSharedKey = node.PreSharedKey;
  peer.AllowedIPs = node.AllowedIPs;
  peer.Reserved = node.ClientId;
  peer.KeepAlive = node.KeepAlive;
  return {peer};
}

std::vector<std::string> wireGuardLocalAddresses(const Proxy &node) {
  if (!node.WireGuardLocalAddresses.empty())
    return node.WireGuardLocalAddresses;
  std::vector<std::string> addresses;
  if (!node.SelfIP.empty())
    addresses.emplace_back(node.SelfIP);
  if (!node.SelfIPv6.empty())
    addresses.emplace_back(node.SelfIPv6);
  return addresses;
}

std::string wireGuardAddressWithoutPrefix(std::string address) {
  address = trim(address);
  const size_t slash = address.find('/');
  return slash == std::string::npos ? address : address.substr(0, slash);
}

std::string wireGuardAddressWithDefaultPrefix(std::string address) {
  address = trim(address);
  if (address.find('/') != std::string::npos)
    return address;
  return address + (isIPv6(address) ? "/128" : "/32");
}

static std::string wireGuardEndpoint(const WireGuardPeer &peer) {
  const std::string host = isIPv6(peer.Hostname) ? "[" + peer.Hostname + "]"
                                                 : peer.Hostname;
  return host + ":" + std::to_string(peer.Port);
}

std::string generatePeer(const WireGuardPeer &peer,
                         bool client_id_as_reserved) {
  std::string result;
  result += "public-key = " + peer.PublicKey;
  result += ", endpoint = " + wireGuardEndpoint(peer);
  if (!peer.AllowedIPs.empty())
    result += ", allowed-ips = \"" + peer.AllowedIPs + "\"";
  if (!peer.Reserved.empty()) {
    if (client_id_as_reserved)
      result += ", reserved = [" +
                replaceAllDistinct(peer.Reserved, "/", ",") + "]";
    else
      result += ", client-id = " +
                replaceAllDistinct(peer.Reserved, ",", "/");
  }
  if (!peer.PreSharedKey.empty())
    result += client_id_as_reserved
                  ? ", preshared-key = \"" + peer.PreSharedKey + "\""
                  : ", preshared-key = " + peer.PreSharedKey;
  if (peer.KeepAlive > 0 && !client_id_as_reserved)
    result += ", keepalive = " + std::to_string(peer.KeepAlive);
  return result;
}

std::string generateLoonWireGuardPeer(const WireGuardPeer &peer) {
  std::string result = "public-key=\"" + peer.PublicKey + "\"";
  if (!peer.PreSharedKey.empty())
    result += ",preshared-key=\"" + peer.PreSharedKey + "\"";
  if (!peer.Reserved.empty())
    result += ",reserved=[" +
              replaceAllDistinct(peer.Reserved, "/", ",") + "]";
  if (!peer.AllowedIPs.empty())
    result += ",allowed-ips=\"" + peer.AllowedIPs + "\"";
  result += ",endpoint=" + wireGuardEndpoint(peer);
  return result;
}

bool wireGuardStructuredConfigIsSafe(const Proxy &node) {
  auto safe_scalar = [](const std::string &value) {
    return !value.empty() && value.find_first_of(",\"'\r\n(){}[]") == std::string::npos;
  };
  auto safe_list = [](const std::string &value) {
    return value.find_first_of("\"'\r\n{}[]") == std::string::npos;
  };
  auto valid_network = [](const std::string &value, bool require_prefix) {
    const std::string network = trim(value);
    const size_t slash = network.find('/');
    if (require_prefix && slash == std::string::npos)
      return false;
    const std::string address = slash == std::string::npos
                                    ? network
                                    : network.substr(0, slash);
    const bool ipv4 = isIPv4(address), ipv6 = isIPv6(address);
    if (!ipv4 && !ipv6)
      return false;
    if (slash == std::string::npos)
      return true;
    const std::string prefix = network.substr(slash + 1);
    if (prefix.empty() ||
        !std::all_of(prefix.begin(), prefix.end(), [](unsigned char ch) {
          return std::isdigit(ch) != 0;
        }))
      return false;
    const int bits = to_int(prefix, -1);
    return bits >= 0 && bits <= (ipv6 ? 128 : 32);
  };
  const auto addresses = wireGuardLocalAddresses(node);
  const auto peers = wireGuardPeers(node);
  if (!safe_scalar(node.PrivateKey) || addresses.empty() || peers.empty())
    return false;
  for (const std::string &address : addresses)
    if (!safe_scalar(address) || !valid_network(address, false))
      return false;
  for (const std::string &dns : node.DnsServers)
    if (!safe_scalar(dns))
      return false;
  for (const WireGuardPeer &peer : peers) {
    if (!safe_scalar(peer.Hostname) || peer.Port == 0 ||
        !safe_scalar(peer.PublicKey) ||
        (!peer.PreSharedKey.empty() && !safe_scalar(peer.PreSharedKey)) ||
        peer.AllowedIPs.empty() || !safe_list(peer.AllowedIPs) ||
        (!peer.Reserved.empty() &&
         !std::all_of(peer.Reserved.begin(), peer.Reserved.end(), [](unsigned char ch) {
           return std::isdigit(ch) != 0 || ch == ',';
         })))
      return false;
    const string_array allowed_ips = split(peer.AllowedIPs, ",");
    if (std::any_of(allowed_ips.begin(), allowed_ips.end(),
                    [&](const std::string &network) {
                      return !valid_network(network, true);
                    }))
      return false;
    if (!peer.Reserved.empty()) {
      const string_array reserved = split(peer.Reserved, ",");
      if (std::any_of(reserved.begin(), reserved.end(),
                      [](const std::string &value) {
                        const int byte = to_int(trim(value), -1);
                        return byte < 0 || byte > 255;
                      }))
        return false;
    }
  }
  return true;
}

} // namespace subexport
