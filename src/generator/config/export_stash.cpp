#include "subexport_internal.h"

#include <algorithm>
#include <cctype>
#include <functional>
#include <limits>
#include <unordered_map>

#include "external_rules.h"
#include "generator/config/clash_proxy.h"
#include "generator/config/planned_export.h"
#include "generator/config/planned_rules.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "utils/bounded_output.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/redact.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/urlencode.h"

using namespace subexport;

namespace {

bool stashNodeHasUnsupportedSharedFields(const Proxy &node) {
  return !node.UnderlyingProxy.empty() || !node.Edge.empty() ||
         !node.QUICSecure.empty() || !node.QUICSecret.empty() ||
         !node.ShadowTLSPassword.empty() || !node.ShadowTLSSNI.empty() ||
         node.ShadowTLSVersion != 0 || !node.XrayLinkOptions.empty() ||
         node.V2rayHttpUpgrade.get(false) || node.XUDP.get(false) ||
         node.TLS13.get(false);
}

void addStashTlsFields(YAML::Node &out, const Proxy &node, tribool insecure,
                       bool emit_tls, bool inherent_tls = false,
                       bool use_servername_key = false) {
  const std::string tls_state = toLower(trim(node.TLSStr));
  const bool tls_active = inherent_tls || node.TLSSecure ||
                          tls_state == "tls" || tls_state == "reality" ||
                          tls_state == "xtls" || !node.PublicKey.empty();
  if (emit_tls && tls_active)
    out["tls"] = true;
  if (tls_active && !insecure.is_undef())
    out["skip-cert-verify"] = insecure.get();
  const std::string &sni = !node.ServerName.empty() ? node.ServerName : node.SNI;
  if (tls_active && !sni.empty())
    out[use_servername_key ? "servername" : "sni"] = sni;
  if (tls_active && !node.AlpnList.empty())
    out["alpn"] = node.AlpnList;
  else if (tls_active && !node.Alpn.empty())
    out["alpn"].push_back(node.Alpn);
}

bool addStashV2RayTransport(YAML::Node &out, const Proxy &node,
                           bool allow_http, bool allow_h2, bool allow_grpc,
                           bool allow_xhttp = false) {
  const std::string network = toLower(node.TransferProtocol);
  if (network.empty() || network == "tcp")
    return node.FakeType.empty() || node.FakeType == "none";
  if (network == "ws") {
    out["network"] = "ws";
    if (!node.Path.empty())
      out["ws-opts"]["path"] = node.Path;
    if (!node.Host.empty())
      out["ws-opts"]["headers"]["Host"] = node.Host;
    return true;
  }
  if (network == "http" && allow_http) {
    out["network"] = "http";
    out["http-opts"]["method"] = "GET";
    if (!node.Path.empty())
      out["http-opts"]["path"].push_back(node.Path);
    if (!node.Host.empty())
      out["http-opts"]["headers"]["Host"].push_back(node.Host);
    return true;
  }
  if (network == "h2" && allow_h2) {
    out["network"] = "h2";
    if (!node.Path.empty())
      out["h2-opts"]["path"] = node.Path;
    if (!node.Host.empty())
      out["h2-opts"]["host"].push_back(node.Host);
    return true;
  }
  if (network == "grpc" && allow_grpc &&
      (node.GRPCMode.empty() || node.GRPCMode == "gun")) {
    out["network"] = "grpc";
    if (!node.GRPCServiceName.empty())
      out["grpc-opts"]["grpc-service-name"] = node.GRPCServiceName;
    return true;
  }
  if (network == "xhttp" && allow_xhttp) {
    static const std::unordered_set<std::string> modes = {
        "auto", "stream-one", "stream-up", "packet-up"};
    const std::string mode =
        node.GRPCMode.empty() ? std::string("auto") : node.GRPCMode;
    if (modes.find(mode) == modes.end())
      return false;
    out["network"] = "xhttp";
    out["xhttp-opts"]["mode"] = mode;
    if (!node.Path.empty())
      out["xhttp-opts"]["path"] = node.Path;
    if (!node.Host.empty())
      out["xhttp-opts"]["host"] = node.Host;
    return true;
  }
  return false;
}

bool stashStringIn(const std::string &value,
                   const std::unordered_set<std::string> &allowed) {
  return allowed.find(toLower(trim(value))) != allowed.end();
}

bool stashTlsStateIsValid(const Proxy &node, bool allow_reality,
                          bool allow_xtls = false) {
  const std::string declared = toLower(trim(node.TLSStr));
  if (declared.empty())
    return allow_reality || node.PublicKey.empty();
  if (declared == "none")
    return !node.TLSSecure && node.PublicKey.empty();
  if (declared == "tls")
    return node.PublicKey.empty() || allow_reality;
  if (declared == "xtls")
    return allow_xtls && node.PublicKey.empty();
  if (declared == "reality")
    return allow_reality && !node.PublicKey.empty();
  return false;
}

bool stashPortSpecIsValid(const std::string &spec) {
  if (spec.empty())
    return true;
  for (std::string token : split(spec, ",")) {
    token = trim(token);
    const size_t dash = token.find('-');
    if (dash == std::string::npos) {
      if (!generatorPortIsValid(token))
        return false;
      continue;
    }
    if (dash == 0 || dash + 1 >= token.size() ||
        token.find('-', dash + 1) != std::string::npos ||
        !generatorPortIsValid(token.substr(0, dash)) ||
        !generatorPortIsValid(token.substr(dash + 1)) ||
        std::stoul(token.substr(0, dash)) >
            std::stoul(token.substr(dash + 1)))
      return false;
  }
  return true;
}

bool stashSinglePortRangeIsValid(const std::string &range) {
  if (range.empty() || range.find(',') != std::string::npos)
    return false;
  const size_t dash = range.find('-');
  return dash != std::string::npos && dash > 0 && dash + 1 < range.size() &&
         range.find('-', dash + 1) == std::string::npos &&
         generatorPortIsValid(range.substr(0, dash)) &&
         generatorPortIsValid(range.substr(dash + 1)) &&
         std::stoul(range.substr(0, dash)) <=
             std::stoul(range.substr(dash + 1));
}

bool stashBase64ValueIsValid(const std::string &value) {
  return !value.empty() && value.size() % 4 == 0 &&
         regMatch(value, R"(^[A-Za-z0-9+/]+={0,2}$)");
}

bool stashHopIntervalSeconds(const std::string &value, int &seconds) {
  seconds = 0;
  if (value.empty())
    return true;
  if (isNumeric(value)) {
    try {
      const unsigned long parsed = std::stoul(value);
      if (parsed == 0 || parsed > static_cast<unsigned long>(INT_MAX))
        return false;
      seconds = static_cast<int>(parsed);
      return true;
    } catch (const std::exception &) {
      return false;
    }
  }

  uint64_t total_nanoseconds = 0;
  size_t position = 0;
  while (position < value.size()) {
    const size_t number_start = position;
    while (position < value.size() &&
           std::isdigit(static_cast<unsigned char>(value[position])))
      ++position;
    if (number_start == position)
      return false;
    uint64_t amount = 0;
    try {
      amount = std::stoull(value.substr(number_start, position - number_start));
    } catch (const std::exception &) {
      return false;
    }
    uint64_t multiplier = 0;
    if (value.compare(position, 2, "ns") == 0) {
      multiplier = 1;
      position += 2;
    } else if (value.compare(position, 2, "us") == 0) {
      multiplier = 1000;
      position += 2;
    } else if (value.compare(position, 2, "ms") == 0) {
      multiplier = 1000000;
      position += 2;
    } else if (position < value.size() && value[position] == 's') {
      multiplier = 1000000000ULL;
      ++position;
    } else if (position < value.size() && value[position] == 'm') {
      multiplier = 60ULL * 1000000000ULL;
      ++position;
    } else if (position < value.size() && value[position] == 'h') {
      multiplier = 3600ULL * 1000000000ULL;
      ++position;
    } else {
      return false;
    }
    if (amount > (std::numeric_limits<uint64_t>::max() - total_nanoseconds) /
                     multiplier)
      return false;
    total_nanoseconds += amount * multiplier;
  }
  constexpr uint64_t nanoseconds_per_second = 1000000000ULL;
  if (total_nanoseconds == 0 ||
      total_nanoseconds % nanoseconds_per_second != 0 ||
      total_nanoseconds / nanoseconds_per_second >
          static_cast<uint64_t>(INT_MAX))
    return false;
  seconds = static_cast<int>(total_nanoseconds / nanoseconds_per_second);
  return true;
}

std::string stashHysteriaPorts(const Proxy &node) {
  if (node.Ports.empty())
    return "";
  if (node.Hysteria2PortsAreAdditional)
    return std::to_string(node.Port) + "," + node.Ports;
  return node.Ports;
}

bool stashShadowsocksCipherIsSupported(const std::string &cipher) {
  static const std::unordered_set<std::string> ciphers = {
      "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "aes-128-cfb",
      "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr",
      "aes-256-ctr", "rc4-md5", "chacha20", "chacha20-ietf",
      "xchacha20", "chacha20-ietf-poly1305",
      "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
      "2022-blake3-aes-256-gcm"};
  return stashStringIn(cipher, ciphers);
}

bool addStashShadowsocksPlugin(YAML::Node &out, const Proxy &node,
                               tribool insecure) {
  const std::string options =
      replaceAllDistinct(node.PluginOption, ";", "&");
  const std::string plugin = toLower(node.Plugin);
  std::unordered_map<std::string, std::string> parsed_options;
  for (const std::string &raw_option : split(options, "&")) {
    if (raw_option.empty())
      continue;
    const size_t equals = raw_option.find('=');
    const std::string key =
        toLower(trim(raw_option.substr(0, equals)));
    const std::string value =
        equals == std::string::npos ? std::string()
                                    : raw_option.substr(equals + 1);
    if (key.empty() || !parsed_options.emplace(key, value).second)
      return false;
  }
  // A bare flag enables its option. Keep absence separate from explicit
  // false so the caller can distinguish a default from a conflict.
  auto flag_value = [&](const std::string &key, bool &present,
                        bool &value) {
    const auto found = parsed_options.find(key);
    present = found != parsed_options.end();
    if (!present)
      return true;
    const std::string normalized = toLower(trim(found->second));
    if (normalized.empty() || normalized == "true" || normalized == "1") {
      value = true;
      return true;
    }
    if (normalized == "false" || normalized == "0") {
      value = false;
      return true;
    }
    return false;
  };
  if (plugin == "simple-obfs" || plugin == "obfs-local") {
    if (std::any_of(parsed_options.begin(), parsed_options.end(),
                    [](const auto &option) {
                      return option.first != "obfs" &&
                             option.first != "obfs-host";
                    }))
      return false;
    const std::string mode =
        urlDecode(parsed_options.count("obfs") ? parsed_options["obfs"]
                                                : std::string());
    if (mode != "http" && mode != "tls")
      return false;
    out["plugin"] = "obfs";
    out["plugin-opts"]["mode"] = mode;
    const std::string host =
        urlDecode(parsed_options.count("obfs-host")
                      ? parsed_options["obfs-host"]
                      : std::string());
    if (!host.empty())
      out["plugin-opts"]["host"] = host;
  } else if (plugin == "v2ray-plugin") {
    if (std::any_of(parsed_options.begin(), parsed_options.end(),
                    [](const auto &option) {
                      return option.first != "mode" &&
                             option.first != "host" &&
                             option.first != "path" &&
                             option.first != "tls" &&
                             option.first != "skip-cert-verify";
                    }))
      return false;
    const std::string mode = parsed_options["mode"];
    if (!mode.empty() && mode != "websocket")
      return false;
    bool tls_present = false, tls_enabled = false;
    bool scv_present = false, scv_enabled = false;
    if (!flag_value("tls", tls_present, tls_enabled) ||
        !flag_value("skip-cert-verify", scv_present, scv_enabled))
      return false;
    // Stash reads certificate verification from the plugin options here.
    // Reject contradictory settings instead of silently changing one.
    if (!insecure.is_undef()) {
      if (scv_present && insecure.get() != scv_enabled)
        return false;
      scv_present = true;
      scv_enabled = insecure.get();
    }
    out["plugin"] = "v2ray-plugin";
    out["plugin-opts"]["mode"] = "websocket";
    const std::string host = parsed_options["host"];
    const std::string path = parsed_options["path"];
    if (!host.empty())
      out["plugin-opts"]["host"] = host;
    if (!path.empty())
      out["plugin-opts"]["path"] = path;
    if (tls_present)
      out["plugin-opts"]["tls"] = tls_enabled;
    if (scv_present)
      out["plugin-opts"]["skip-cert-verify"] = scv_enabled;
    if (tls_present && tls_enabled)
      out["plugin-opts"]["tls"] = true;
  } else {
    return false;
  }
  return true;
}

bool addStashVless(YAML::Node &out, const Proxy &node, tribool insecure) {
  static const std::unordered_set<std::string> flows = {
      "xtls-rprx-origin", "xtls-rprx-direct", "xtls-rprx-splice",
      "xtls-rprx-vision"};
  const std::string network = toLower(node.TransferProtocol);
  const std::string flow = toLower(trim(node.Flow));
  const std::string tls_state = toLower(trim(node.TLSStr));
  const bool tls_active = node.TLSSecure || !node.PublicKey.empty() ||
                          tls_state == "tls" || tls_state == "xtls" ||
                          tls_state == "reality";
  if (node.UserId.empty() ||
      (!node.Encryption.empty() && node.Encryption != "none") ||
      (!node.PacketEncoding.empty() && node.PacketEncoding != "none"))
    return false;
  if (!flow.empty() &&
      (!stashStringIn(flow, flows) || (!network.empty() && network != "tcp") ||
       !tls_active))
    return false;
  if (!stashTlsStateIsValid(node, true, true) ||
      !addStashV2RayTransport(out, node, true, true, true, true))
    return false;
  out["type"] = "vless";
  out["uuid"] = node.UserId;
  if (!flow.empty())
    out["flow"] = flow;
  addStashTlsFields(out, node, insecure, true);
  if (!node.PublicKey.empty()) {
    out["tls"] = true;
    out["reality-opts"]["public-key"] = node.PublicKey;
    if (!node.ShortId.empty())
      out["reality-opts"]["short-id"] = node.ShortId;
  } else if (!node.ShortId.empty()) {
    return false;
  }
  if (!node.Fingerprint.empty()) {
    if (!tls_active)
      return false;
    out["client-fingerprint"] = node.Fingerprint;
  }
  return true;
}

bool addStashQuicOptions(YAML::Node &out, const Proxy &node, tribool insecure) {
  addStashTlsFields(out, node, insecure, false, true);
  if (node.Type == ProxyType::TUIC && !out["alpn"].IsDefined())
    out["alpn"].push_back("h3");
  const std::string ports = stashHysteriaPorts(node);
  int hop_interval = 0;
  if (!stashPortSpecIsValid(ports) ||
      !stashHopIntervalSeconds(node.HysteriaHopInterval, hop_interval) ||
      (node.Type != ProxyType::TUIC && !node.TLSStr.empty() &&
       node.TLSStr != "tls"))
    return false;
  if (!ports.empty())
    out["ports"] = ports;
  if (hop_interval > 0)
    out["hop-interval"] = hop_interval;
  return true;
}

bool addStashHysteria2Speed(YAML::Node &out, const char *key,
                            const std::string &speed) {
  if (speed.empty())
    return true;
  int bandwidth = 0;
  if (!parseMbpsValue(speed, bandwidth) || bandwidth <= 0)
    return false;
  out[key] = bandwidth;
  return true;
}

bool addStashWireGuard(YAML::Node &out, const Proxy &node) {
  if (!wireGuardStructuredConfigIsSafe(node) ||
      !node.WireGuardInterfaceName.empty() || node.WireGuardSystem.get(false) ||
      node.WireGuardListenPort != 0 || node.WireGuardWorkers != 0 ||
      (!node.ClientId.empty() && node.WireGuardPeers.size() == 1 &&
       node.ClientId != node.WireGuardPeers.front().Reserved))
    return false;
  const auto peers = wireGuardPeers(node);
  const auto addresses = wireGuardLocalAddresses(node);
  std::unordered_set<std::string> allowed_ips;
  for (std::string value : split(peers.empty() ? std::string()
                                                : peers[0].AllowedIPs,
                                 ",")) {
    value = trim(value);
    if (!value.empty())
      allowed_ips.insert(value);
  }
  if (peers.size() != 1 || addresses.empty() || addresses.size() > 2 ||
      allowed_ips !=
          std::unordered_set<std::string>{"0.0.0.0/0", "::/0"})
    return false;
  out["type"] = "wireguard";
  out["server"] = peers[0].Hostname;
  out["port"] = peers[0].Port;
  out["private-key"] = node.PrivateKey;
  out["public-key"] = peers[0].PublicKey;
  if (!peers[0].PreSharedKey.empty())
    out["preshared-key"] = peers[0].PreSharedKey;
  size_t ipv4_count = 0, ipv6_count = 0;
  for (const std::string &address : addresses) {
    const std::string value = wireGuardAddressWithoutPrefix(address);
    if (isIPv4(value)) {
      if (++ipv4_count > 1)
        return false;
      out["ip"] = value;
    } else if (isIPv6(value)) {
      if (++ipv6_count > 1)
        return false;
      out["ipv6"] = value;
    } else
      return false;
  }
  if (ipv4_count != 1)
    return false;
  if (!node.DnsServers.empty())
    out["dns"] = node.DnsServers;
  if (node.Mtu > 0)
    out["mtu"] = node.Mtu;
  if (!peers[0].Reserved.empty()) {
    const string_array values = split(peers[0].Reserved, ",");
    if (values.size() != 3)
      return false;
    for (const std::string &value : values)
      out["reserved"].push_back(to_int(trim(value), -1));
  }
  if (peers[0].KeepAlive > 0)
    out["keepalive"] = peers[0].KeepAlive;
  return true;
}

bool buildStashNode(const Proxy &node, YAML::Node &out, tribool udp,
                    tribool tfo, tribool insecure, tribool tls13, NodeTrace trace) {
  // Mieru allows a port range in place of the scalar port. Keep the field
  // absent for that case and validate the range in the Mieru branch.
  const bool mieru_port_range =
      node.Type == ProxyType::Mieru && node.Port == 0 && !node.Ports.empty();
  if (node.Hostname.empty() || (node.Port == 0 && !mieru_port_range))
    return trace.reject(NodeReason::Endpoint);
  if (node.Remark.empty())
    return trace.reject(NodeReason::Name);
  if (tls13.get(false))
    return trace.reject(NodeReason::Tls13);
  if (std::any_of(node.AlpnList.begin(), node.AlpnList.end(),
                  [](const std::string &alpn) { return alpn.empty(); }))
    return trace.reject(NodeReason::Alpn);
  if (stashNodeHasUnsupportedSharedFields(node))
    return trace.reject(NodeReason::Options);

  out["name"] = node.Remark;
  out["server"] = node.Hostname;
  if (node.Port != 0)
    out["port"] = node.Port;

  switch (node.Type) {
  case ProxyType::Shadowsocks: {
    std::string cipher = toLower(trim(node.EncryptMethod));
    if (cipher == "aead_chacha20_poly1305")
      cipher = "chacha20-ietf-poly1305";
    if (node.Password.empty())
      return trace.reject(NodeReason::Missing);
    if (!stashShadowsocksCipherIsSupported(cipher))
      return trace.reject(NodeReason::Cipher);
    if (!node.Plugin.empty() && node.PluginOption.empty())
      return trace.reject(NodeReason::Plugin);
    out["type"] = "ss";
    out["cipher"] = cipher;
    out["password"] = node.Password;
    if (!node.Plugin.empty()) {
      if (!addStashShadowsocksPlugin(out, node, insecure))
        return trace.reject(NodeReason::Plugin);
    } else if (!node.PluginOption.empty() || insecure.get(false))
      return trace.reject(NodeReason::Options);
    break;
  }
  case ProxyType::ShadowsocksR: {
    static const std::unordered_set<std::string> protocols = {
        "origin", "auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1",
        "auth_chain_a", "auth_chain_b"};
    static const std::unordered_set<std::string> obfs_values = {
        "plain", "http_simple", "http_post", "random_head",
        "tls1.2_ticket_auth", "tls1.2_ticket_fastauth"};
    std::string cipher = toLower(trim(node.EncryptMethod));
    if (cipher == "aead_chacha20_poly1305")
      cipher = "chacha20-ietf-poly1305";
    const std::string protocol = toLower(trim(node.Protocol));
    const std::string obfs = toLower(trim(node.OBFS));
    if (node.Password.empty() || !stashShadowsocksCipherIsSupported(cipher) ||
        (!protocol.empty() && !stashStringIn(protocol, protocols)) ||
        (!obfs.empty() && !stashStringIn(obfs, obfs_values)) ||
        insecure.get(false))
      return trace.reject(NodeReason::Options);
    out["type"] = "ssr";
    out["cipher"] = cipher;
    out["password"] = node.Password;
    out["protocol"] = protocol;
    out["obfs"] = obfs;
    if (!node.ProtocolParam.empty())
      out["protocol-param"] = node.ProtocolParam;
    if (!node.OBFSParam.empty())
      out["obfs-param"] = node.OBFSParam;
    break;
  }
  case ProxyType::HTTP:
  case ProxyType::HTTPS:
    out["type"] = "http";
    if (!node.Username.empty())
      out["username"] = node.Username;
    if (!node.Password.empty())
      out["password"] = node.Password;
    if (node.Type == ProxyType::HTTPS || node.TLSSecure)
      out["tls"] = true;
    if (!stashTlsStateIsValid(node, false))
      return trace.reject(NodeReason::Tls);
    addStashTlsFields(out, node, insecure, true,
                      node.Type == ProxyType::HTTPS);
    break;
  case ProxyType::SOCKS5:
    out["type"] = "socks5";
    if (!node.Username.empty())
      out["username"] = node.Username;
    if (!node.Password.empty())
      out["password"] = node.Password;
    if (!stashTlsStateIsValid(node, false))
      return trace.reject(NodeReason::Tls);
    addStashTlsFields(out, node, insecure, true);
    break;
  case ProxyType::VMess: {
    static const std::unordered_set<std::string> ciphers = {
        "auto", "aes-128-gcm", "chacha20-poly1305", "none"};
    const std::string cipher = node.EncryptMethod.empty()
                                   ? std::string("auto")
                                   : toLower(trim(node.EncryptMethod));
    if (node.UserId.empty() || !node.PublicKey.empty() || !node.Flow.empty() ||
        !node.ShortId.empty() || !node.Fingerprint.empty() ||
        !node.Encryption.empty() || !stashStringIn(cipher, ciphers) ||
        !stashTlsStateIsValid(node, false) ||
        (!node.PacketEncoding.empty() && node.PacketEncoding != "none") ||
        !addStashV2RayTransport(out, node, true, true, true))
      return trace.reject(NodeReason::Options);
    out["type"] = "vmess";
    out["uuid"] = node.UserId;
    out["alterId"] = node.AlterId;
    out["cipher"] = cipher;
    addStashTlsFields(out, node, insecure, true, false, true);
    break;
  }
  case ProxyType::Trojan:
    if (node.Password.empty() || !node.PublicKey.empty() || !node.Flow.empty() ||
        !node.ShortId.empty() || !node.Fingerprint.empty() ||
        !node.Encryption.empty() || !node.PacketEncoding.empty() ||
        !stashTlsStateIsValid(node, false) ||
        toLower(trim(node.TLSStr)) == "none" ||
        !addStashV2RayTransport(out, node, false, false, true))
      return trace.reject(NodeReason::Options);
    out["type"] = "trojan";
    out["password"] = node.Password;
    addStashTlsFields(out, node, insecure, false, true);
    break;
  case ProxyType::VLESS:
    if (!addStashVless(out, node, insecure))
      return trace.reject(NodeReason::Options);
    break;
  case ProxyType::Snell:
    if (node.Password.empty() || node.SnellVersion == 0 ||
        node.SnellVersion > 5 ||
        !node.SnellReuse.is_undef() || !node.SnellUserKey.empty() ||
        !node.SnellNetwork.empty() || !node.SnellMode.empty() ||
        node.SnellUDPPort != 0 || !node.Path.empty())
      return trace.reject(NodeReason::Options);
    out["type"] = "snell";
    out["psk"] = node.Password;
    out["version"] = node.SnellVersion;
    if (!node.OBFS.empty() && node.OBFS != "none") {
      if (node.OBFS != "http" && node.OBFS != "tls")
        return trace.reject(NodeReason::Options);
      out["obfs-opts"]["mode"] = node.OBFS;
      if (!node.Host.empty())
        out["obfs-opts"]["host"] = node.Host;
    }
    if (udp.get(false) && node.SnellVersion < 3)
      return trace.reject(NodeReason::Udp);
    break;
  case ProxyType::AnyTLS:
    if (node.Password.empty() || !node.PublicKey.empty() ||
        !node.ShortId.empty() || !node.Fingerprint.empty() ||
        !node.Flow.empty() || !node.Encryption.empty() ||
        !node.PacketEncoding.empty() ||
        (!node.TransferProtocol.empty() &&
         toLower(node.TransferProtocol) != "tcp") ||
        !node.FakeType.empty() || !node.Path.empty() ||
        !node.GRPCServiceName.empty() || !node.GRPCMode.empty() ||
        node.IdleSessionCheckInterval != 30 ||
        node.IdleSessionTimeout != 30 || node.MinIdleSession != 0 ||
        (!node.TLSStr.empty() && node.TLSStr != "tls"))
      return trace.reject(NodeReason::Options);
    out["type"] = "anytls";
    out["password"] = node.Password;
    addStashTlsFields(out, node, insecure, false, true);
    break;
  case ProxyType::Hysteria: {
    // Hysteria requires both rates. Hysteria2 permits either to be omitted.
    int up = 0, down = 0;
    if (!parseMbpsValue(node.UpMbps, up) || !parseMbpsValue(node.DownMbps, down) ||
        up <= 0 || down <= 0 ||
        (!node.FakeType.empty() && node.FakeType != "udp" &&
         node.FakeType != "wechat-video") || !node.Fingerprint.empty() ||
        (!node.OBFS.empty() && node.OBFS != "xplus"))
      return trace.reject(NodeReason::Options);
    out["type"] = "hysteria";
    out["up-speed"] = up;
    out["down-speed"] = down;
    if (!node.AuthStr.empty() && !node.Auth.empty())
      return trace.reject(NodeReason::Authentication);
    if (!node.AuthStr.empty())
      out["auth-str"] = node.AuthStr;
    else if (!node.Auth.empty()) {
      if (!stashBase64ValueIsValid(node.Auth))
        return trace.reject(NodeReason::Authentication);
      out["auth"] = node.Auth;
    }
    if (!node.FakeType.empty())
      out["protocol"] = node.FakeType;
    if (!node.OBFSParam.empty())
      out["obfs"] = node.OBFSParam;
    if (!addStashQuicOptions(out, node, insecure))
      return trace.reject(NodeReason::Options);
    break;
  }
  case ProxyType::Hysteria2: {
    if (node.Password.empty() || !node.Hysteria2RealmUrl.empty() ||
        !node.Hysteria2ECH.empty() ||
        !node.Hysteria2GeckoMinPacketSize.empty() ||
        !node.Hysteria2GeckoMaxPacketSize.empty() ||
        !node.PublicKey.empty() || !node.Fingerprint.empty() ||
        (!node.OBFSParam.empty() && node.OBFSParam != "salamander" &&
         node.OBFSParam != "gecko") ||
        (node.OBFSParam.empty() != node.OBFSPassword.empty()))
      return trace.reject(NodeReason::Options);
    out["type"] = "hysteria2";
    out["auth"] = node.Password;
    if (!node.OBFSParam.empty()) {
      out["obfs"] = node.OBFSParam;
      out["obfs-password"] = node.OBFSPassword;
    }
    if (!addStashHysteria2Speed(out, "up-speed", node.UpMbps) ||
        !addStashHysteria2Speed(out, "down-speed", node.DownMbps))
      return trace.reject(NodeReason::Options);
    if (!addStashQuicOptions(out, node, insecure))
      return trace.reject(NodeReason::Options);
    break;
  }
  case ProxyType::TUIC: {
    // Token and UUID/password identify different TUIC versions. A mixed
    // credential set would silently lose one identity on export.
    const bool v4 = !node.token.empty() && node.UserId.empty() &&
                    node.Password.empty();
    const bool v5 = node.token.empty() && !node.UserId.empty() &&
                    !node.Password.empty();
    if (!v4 && !v5)
      return trace.reject(NodeReason::Authentication);
    if ((!node.CongestionControl.empty() &&
         node.CongestionControl != "cubic") ||
        (!node.UdpRelayMode.empty() && node.UdpRelayMode != "native") ||
        node.ReduceRtt.get(false) || node.DisableSni.get(false) ||
        !node.PublicKey.empty() || !node.ShortId.empty() ||
        !node.Fingerprint.empty() ||
        node.RequestTimeout != 15000 ||
        (!node.TLSStr.empty() && node.TLSStr != "tls"))
      return trace.reject(NodeReason::Options);
    out["type"] = "tuic";
    out["version"] = v4 ? 4 : 5;
    if (v4)
      out["token"] = node.token;
    else {
      out["uuid"] = node.UserId;
      out["password"] = node.Password;
    }
    if (!addStashQuicOptions(out, node, insecure))
      return trace.reject(NodeReason::Options);
    break;
  }
  case ProxyType::Mieru: {
    const std::string transport = toLower(trim(node.TransferProtocol));
    if (node.Username.empty() || node.Password.empty())
      return trace.reject(NodeReason::Missing);
    if (transport != "tcp" && transport != "udp")
      return trace.reject(NodeReason::Transport);
    if ((!node.MieruProfile.empty() && node.MieruProfile != "default") ||
        node.Mtu != 0 ||
        (!node.Multiplexing.empty() &&
         node.Multiplexing != "MULTIPLEXING_LOW") ||
        !node.MieruHandshakeMode.empty() || !node.MieruTrafficPattern.empty() ||
        node.MieruHasUnknownParameters)
      return trace.reject(NodeReason::Options);
    if ((node.Port == 0 && !stashSinglePortRangeIsValid(node.Ports)) ||
        (node.Port != 0 && !node.Ports.empty()))
      return trace.reject(NodeReason::Endpoint);
    out["type"] = "mieru";
    out["username"] = node.Username;
    out["password"] = node.Password;
    out["transport"] = transport;
    if (node.Port == 0)
      out["port-range"] = node.Ports;
    break;
  }
  case ProxyType::WireGuard:
    if (!addStashWireGuard(out, node))
      return trace.reject(NodeReason::WireGuard);
    break;
  case ProxyType::Naive:
  case ProxyType::Unknown:
  default:
    return false;
  }

  if (!udp.is_undef()) {
    if (node.Type == ProxyType::Shadowsocks ||
        node.Type == ProxyType::SOCKS5 || node.Type == ProxyType::Snell ||
        node.Type == ProxyType::Trojan) {
      out["udp"] = udp.get();
    } else if (node.Type == ProxyType::HTTP || node.Type == ProxyType::HTTPS ||
               node.Type == ProxyType::AnyTLS) {
      if (udp.get())
        return trace.reject(NodeReason::Udp);
    } else if (node.Type == ProxyType::Mieru) {
      // Mieru's transport selects its carrier and is not an UDP-relay toggle.
      // Stash has no separate Mieru UDP override, so the generic preference is
      // intentionally not projected onto this protocol. A node-local false
      // value is nevertheless semantic and cannot be preserved.
      if (!udp.get())
        return trace.reject(NodeReason::Udp);
    } else if (!udp.get())
      return trace.reject(NodeReason::Udp);
  }
  if (!tfo.is_undef()) {
    if (node.Type == ProxyType::Hysteria2)
      out["fast-open"] = tfo.get();
    else if (tfo.get())
      return trace.reject(NodeReason::Options);
  }
  if (insecure.get(false) &&
      (node.Type == ProxyType::Snell || node.Type == ProxyType::Mieru ||
       node.Type == ProxyType::WireGuard))
    return trace.reject(NodeReason::Tls);
  if (!node.TestUrl.empty())
    out["benchmark-url"] = node.TestUrl;
  return true;
}

struct StashGroupProviderSelection {
  std::vector<const StashProxyProvider *> providers;
  std::string filter;
  bool valid = true;
};

StashGroupProviderSelection stashProvidersForGroup(
    const ProxyGroupConfig &group, const GroupSelectors &selectors,
    const std::vector<StashProxyProvider> &providers) {
  StashGroupProviderSelection selection;
  if (providers.empty())
    return selection;
  auto add_matching = [&](auto predicate) {
    for (const StashProxyProvider &provider : providers)
      if (predicate(provider) &&
          std::find(selection.providers.begin(), selection.providers.end(),
                    &provider) == selection.providers.end())
        selection.providers.push_back(&provider);
  };

  if (!group.UsingProvider.empty()) {
    add_matching([&](const StashProxyProvider &provider) {
      return std::any_of(group.UsingProvider.begin(), group.UsingProvider.end(),
                         [&](const std::string &requested) {
                           return requested == provider.name ||
                                  requested == provider.requested_name ||
                                  requested == provider.selection_name;
                         });
    });
    return selection;
  }

  bool saw_dynamic_selector = false;
  for (const auto &rule : selectors) {
    if (rule.isRemoteLiteral())
      continue;
    const std::string normalized_rule = toLower(rule.original);
    if (startsWith(normalized_rule, "http://") ||
        startsWith(normalized_rule, "https://"))
      continue;
    if (!rule.isSource() && rule.kind != SelectorKind::Remark)
      continue;
    add_matching([&](const StashProxyProvider &provider) {
      return matchesRemoteSource(rule, provider.group_id, provider.source_tag);
    });
    const auto &server_pattern = rule.remarkPattern();
    if (saw_dynamic_selector && selection.filter != server_pattern) {
      selection.valid = false;
      return selection;
    }
    saw_dynamic_selector = true;
    selection.filter = server_pattern;
  }
  return selection;
}

} // namespace

static std::string proxyToStashImpl(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes) {
  YAML::Node root;
  try {
    root = YAML::Load(base_conf);
  } catch (const std::exception &e) {
    writeLog(LOG_LEVEL_ERROR,
             "STASH_BASE_CONFIG_PARSE_FAILED detail=" +
                 summarizeSensitiveTextForLog(e.what()));
    ext.external_rule_error =
        "Invalid request: the selected Stash base template is not valid "
        "YAML.\n"
        "无效请求：所选 Stash 基础模板不是有效的 YAML。";
    return "";
  }
  if (!root.IsMap()) {
    ext.external_rule_error =
        "Invalid request: the selected Stash base template must be a YAML "
        "mapping.\n"
        "无效请求：所选 Stash 基础模板必须是 YAML 映射。";
    return "";
  }
  auto require_collection_type = [&](const char *key, YAML::NodeType::value type,
                                     const char *expected) {
    const YAML::Node value = root[key];
    if (!value.IsDefined() || value.IsNull() || value.Type() == type)
      return true;
    ext.external_rule_error =
        "Invalid request: Stash base field '" + std::string(key) +
        "' must be " + expected + ".\n无效请求：Stash 基础模板字段 '" +
        key + "' 的类型无效。";
    return false;
  };
  if (!require_collection_type("proxies", YAML::NodeType::Sequence,
                               "a YAML sequence") ||
      !require_collection_type("proxy-providers", YAML::NodeType::Map,
                               "a YAML mapping") ||
      !require_collection_type("proxy-groups", YAML::NodeType::Sequence,
                               "a YAML sequence") ||
      !require_collection_type("rules", YAML::NodeType::Sequence,
                               "a YAML sequence"))
    return "";

  // Stash selects DoH3 through a URL fragment and requires the complete URL to
  // remain quoted. yaml-cpp does not retain the scalar style from a custom or
  // built-in base document, so mark every Stash DNS DoH3 URL for canonical
  // quoted emission before generated fields are merged.
  std::function<void(YAML::Node)> quote_stash_doh3_urls =
      [&](YAML::Node node) {
        if (node.IsScalar()) {
          const std::string value = node.as<std::string>();
          if (value.rfind("https://", 0) == 0 &&
              value.find("#h3=true") != std::string::npos)
            node = buildQuotedYamlString(value);
          return;
        }
        if (node.IsSequence()) {
          for (size_t index = 0; index < node.size(); ++index)
            quote_stash_doh3_urls(node[index]);
          return;
        }
        if (node.IsMap())
          for (auto entry : node)
            quote_stash_doh3_urls(entry.second);
      };
  if (root["dns"].IsDefined() && !root["dns"].IsNull())
    quote_stash_doh3_urls(root["dns"]);

  TargetGenerationStats &stats = ext.target_generation_stats;
  stats = TargetGenerationStats{};
  stats.input_nodes = nodes.size();
  YAML::Node generated_nodes = root["proxies"].IsSequence()
                                   ? YAML::Clone(root["proxies"])
                                   : YAML::Node(YAML::NodeType::Sequence);
  generated_nodes.SetStyle(YAML::EmitterStyle::Block);
  if (!generated_nodes.IsSequence())
    generated_nodes = YAML::Node(YAML::NodeType::Sequence);
  YAML::Node base_groups = root["proxy-groups"].IsSequence()
                               ? YAML::Clone(root["proxy-groups"])
                               : YAML::Node(YAML::NodeType::Sequence);
  auto fail_base_schema = [&](const std::string &field) {
    ext.external_rule_error =
        "Invalid request: the selected Stash base has an invalid '" + field +
        "' entry.\n无效请求：所选 Stash 基础模板中的 '" + field +
        "' 条目无效。";
    return false;
  };
  if (root["rules"].IsSequence())
    for (const YAML::Node &rule : root["rules"])
      if (!rule.IsScalar())
        return fail_base_schema("rules"), std::string();
  if (root["sub-rules"].IsDefined() && !root["sub-rules"].IsNull()) {
    if (!root["sub-rules"].IsMap())
      return fail_base_schema("sub-rules"), std::string();
    for (const auto &sub_rule : root["sub-rules"]) {
      if (!sub_rule.first.IsScalar() || !sub_rule.second.IsSequence())
        return fail_base_schema("sub-rules"), std::string();
      for (const YAML::Node &rule : sub_rule.second)
        if (!rule.IsScalar())
          return fail_base_schema("sub-rules"), std::string();
    }
  }

  // RemarkSet holds string views. Finish collecting template and group
  // names before inserting views so vector growth cannot invalidate them.
  std::vector<std::string> base_remark_storage;
  base_remark_storage.reserve(generated_nodes.size() + base_groups.size());
  std::unordered_set<std::string> base_remark_keys;
  for (const YAML::Node &item : generated_nodes) {
    if (!item.IsMap() || !item["name"].IsScalar())
      return fail_base_schema("proxies"), std::string();
    const std::string name = item["name"].as<std::string>();
    if (name.empty() || subscription::stashReservedName(name) ||
        !base_remark_keys.insert(name).second)
      return fail_base_schema("proxies.name"), std::string();
    base_remark_storage.push_back(name);
  }
  std::unordered_set<std::string> base_group_names;
  if (base_groups.IsSequence()) {
    for (const YAML::Node &group : base_groups) {
      if (!group.IsMap() || !group["name"].IsScalar() ||
          !group["type"].IsScalar() ||
          (group["proxies"].IsDefined() && !group["proxies"].IsNull() &&
           !group["proxies"].IsSequence()) ||
          (group["use"].IsDefined() && !group["use"].IsNull() &&
           !group["use"].IsSequence()))
        return fail_base_schema("proxy-groups"), std::string();
      const std::string name = group["name"].as<std::string>();
      if (name.empty() || subscription::stashReservedName(name) ||
          base_remark_keys.find(name) != base_remark_keys.end() ||
          !base_group_names.insert(name).second)
        return fail_base_schema("proxy-groups.name"), std::string();
      for (const char *member_key : {"proxies", "use"}) {
        const YAML::Node members = group[member_key];
        if (!members.IsDefined() || members.IsNull())
          continue;
        if (!members.IsSequence())
          return fail_base_schema("proxy-groups"), std::string();
        for (const YAML::Node &member : members)
          if (!member.IsScalar())
            return fail_base_schema("proxy-groups"), std::string();
      }
      base_remark_storage.push_back(name);
    }
  }
  std::unordered_set<std::string> planned_custom_group_names;
  const auto &planned_groups = group_plan.entries();
  for (const auto &entry : planned_groups) {
    const auto &group = entry.config;
    if (group.Name.empty() || subscription::stashReservedName(group.Name) ||
        base_remark_keys.find(group.Name) != base_remark_keys.end() ||
        !planned_custom_group_names.insert(group.Name).second)
      return fail_base_schema("custom proxy-group name"), std::string();
  }
  // GroupNodes also borrows references. Reserve room for every accepted
  // node before adding the first group member.
  std::vector<Proxy> emitted_nodes;
  emitted_nodes.reserve(nodes.size());
  GroupNodes group_nodes;
  RemarkSet used_remarks;
  used_remarks.reserve(nodes.size() + base_remark_storage.size() + planned_groups.size() +
                       subscription::stashBuiltinPolicies.size());
  for (const auto name : subscription::stashBuiltinPolicies)
    used_remarks.emplace(name);
  for (const std::string &name : base_remark_storage)
    used_remarks.emplace(name);
  for (const auto &entry : planned_groups) {
    // Reserving a name chosen by an override could suffix an existing node
    // and silently break an exact selector. Check those names after export.
    if (entry.projection.name_overridden)
      used_remarks.erase(entry.config.Name);
    else
      used_remarks.emplace(entry.config.Name);
  }

  for (const Proxy &original : nodes) {
    const auto trace = group_plan.node(nodes, original);
    TracedNodeGenerationTracker tracker(stats, original.Type, trace);
    Proxy node = original;
    prepareRemark(node, used_remarks, ext.append_proxy_type, false);
    // Some protocols lack UDP or fast-open switches. For those, only an
    // explicit request or node option should constrain export. Applying
    // global defaults would discard otherwise compatible nodes.
    const bool stash_udp_field =
        node.Type == ProxyType::Shadowsocks ||
        node.Type == ProxyType::SOCKS5 || node.Type == ProxyType::Snell ||
        node.Type == ProxyType::Trojan;
    if (node.Type == ProxyType::Mieru && !ext.stash_request_udp.is_undef()) {
      trace.reject(NodeReason::Udp);
      continue;
    }
    const auto udp = resolveNodeOption(
        stash_udp_field ? ext.udp : ext.stash_request_udp, node.UDP);
    const auto tfo = resolveNodeOption(
        node.Type == ProxyType::Hysteria2 ? ext.tfo : ext.stash_request_tfo,
        node.TCPFastOpen);
    const bool stash_tls_capable =
        node.Type == ProxyType::HTTP || node.Type == ProxyType::HTTPS ||
        node.Type == ProxyType::SOCKS5 || node.Type == ProxyType::VMess ||
        node.Type == ProxyType::Trojan || node.Type == ProxyType::VLESS ||
        node.Type == ProxyType::AnyTLS || node.Type == ProxyType::Hysteria ||
        node.Type == ProxyType::Hysteria2 || node.Type == ProxyType::TUIC ||
        (node.Type == ProxyType::Shadowsocks &&
         toLower(node.Plugin) == "v2ray-plugin");
    const auto insecure = resolveNodeOption(
        stash_tls_capable ? ext.skip_cert_verify : tribool(), node.AllowInsecure);
    const auto tls13 = resolveNodeOption(ext.stash_request_tls13, node.TLS13);
    YAML::Node generated;
    generated.SetStyle(YAML::EmitterStyle::Block);
    if (!buildStashNode(node, generated, udp, tfo, insecure, tls13, trace))
      continue;
    // used_remarks includes reserved group names. Check only the final
    // emitted node against group names to preserve Stash's normal suffixes.
    if (group_plan.structured() && planned_custom_group_names.contains(node.Remark))
      throw subscription::PolicyNameConflict{};
    if (trace) {
      trace.option(NodeField::Udp, ext.udp, node.UDP, stash_udp_field);
      trace.option(NodeField::Tfo, ext.tfo, node.TCPFastOpen,
                   node.Type == ProxyType::Hysteria2);
      // Inspect the final map without creating missing YAML entries.
      if (!ext.skip_cert_verify.is_undef()) {
        const YAML::Node &result = generated;
        const auto plugin = result["plugin-opts"];
        trace.option(NodeField::Scv, ext.skip_cert_verify, node.AllowInsecure,
                     result["skip-cert-verify"].IsDefined() ||
                     (plugin.IsDefined() && plugin.IsMap() &&
                      plugin["skip-cert-verify"].IsDefined()));
      }
    }
    generated_nodes.push_back(generated);
    emitted_nodes.push_back(std::move(node));
    if (!planned_groups.empty())
      group_nodes.emplace_back(emitted_nodes.back());
    used_remarks.emplace(emitted_nodes.back().Remark);
    tracker.markEmitted();
  }
  root["proxies"] = generated_nodes;

  YAML::Node providers = root["proxy-providers"].IsMap()
                             ? YAML::Clone(root["proxy-providers"])
                             : YAML::Node(YAML::NodeType::Map);
  if (!providers.IsMap())
    providers = YAML::Node(YAML::NodeType::Map);
  std::unordered_set<std::string> provider_name_keys;
  std::unordered_set<std::string> provider_path_keys;
  for (const auto &entry : providers) {
    if (!entry.first.IsScalar() || !entry.second.IsMap())
      return fail_base_schema("proxy-providers"), std::string();
    const std::string name = entry.first.as<std::string>();
    if (name.empty() || !provider_name_keys.insert(toLower(name)).second)
      return fail_base_schema("proxy-providers.name"), std::string();
    const YAML::Node path = entry.second["path"];
    if (path.IsDefined() && !path.IsNull()) {
      if (!path.IsScalar())
        return fail_base_schema("proxy-providers.path"), std::string();
      const std::string normalized_path = toLower(path.as<std::string>());
      if (!normalized_path.empty() &&
          !provider_path_keys.insert(normalized_path).second)
        return fail_base_schema("proxy-providers.path"), std::string();
    }
  }
  for (const StashProxyProvider &provider : ext.stash_proxy_providers) {
    if (!provider_name_keys.insert(toLower(provider.name)).second ||
        !provider_path_keys.insert(toLower(provider.path)).second) {
      ext.external_rule_error =
          "Invalid request: a generated Stash proxy-provider name or path conflicts "
          "with the selected base template.\n"
          "无效请求：生成的 Stash proxy-provider 名称或路径与所选基础模板冲突。";
      return "";
    }
    YAML::Node item;
    item.SetStyle(YAML::EmitterStyle::Block);
    item["url"] = provider.url;
    item["path"] = provider.path;
    item["interval"] = provider.interval;
    if (!provider.headers.empty()) {
      YAML::Node headers(YAML::NodeType::Map);
      headers.SetStyle(YAML::EmitterStyle::Block);
      for (const auto &[name, value] : provider.headers)
        headers[name] = value;
      item["headers"] = headers;
    }
    if (group_plan.structured())
      providers.force_insert(buildYamlString(provider.name), item);
    else
      providers[provider.name] = item;
  }
  providers.SetStyle(providers.size() == 0 ? YAML::EmitterStyle::Flow
                                           : YAML::EmitterStyle::Block);
  root["proxy-providers"] = providers;

  YAML::Node groups(YAML::NodeType::Sequence);
  std::unordered_set<std::string> referenced_providers;
  std::unordered_set<std::string> generated_group_names;
  std::string preferred_entry_group;
  bool preferred_entry_has_provider = false;
  // Without custom groups, extend the template's Proxy selector in place.
  // With custom groups, replace the group list and keep Proxy as an entry
  // point for rules that still refer to it by name.
  if (planned_groups.empty() &&
      (!emitted_nodes.empty() || !ext.stash_proxy_providers.empty())) {
    bool attached = false;
    if (base_groups.IsSequence()) {
      for (YAML::Node group : base_groups) {
        if (!group["name"].IsDefined() ||
            group["name"].as<std::string>() != "Proxy")
          continue;
        if (group["type"].as<std::string>() != "select") {
          ext.external_rule_error =
              "Invalid request: the built-in Stash 'Proxy' group must be a "
              "select group before generated nodes or providers can be attached.\n"
              "无效请求：内置 Stash 'Proxy' 策略组必须是 select 类型，才能附加生成的节点或 provider。";
          return "";
        }
        std::unordered_set<std::string> existing_members;
        if (group["proxies"].IsSequence())
          for (const YAML::Node &member : group["proxies"])
            if (member.IsScalar())
              existing_members.insert(member.as<std::string>());
        for (const Proxy &node : emitted_nodes)
          if (existing_members.insert(node.Remark).second)
            group["proxies"].push_back(node.Remark);
        std::unordered_set<std::string> existing_uses;
        if (group["use"].IsSequence())
          for (const YAML::Node &use : group["use"])
            existing_uses.insert(use.as<std::string>());
        for (const StashProxyProvider &provider : ext.stash_proxy_providers)
          if (existing_uses.insert(provider.name).second) {
            group["use"].push_back(provider.name);
            referenced_providers.insert(provider.name);
          }
        attached = true;
        break;
      }
    }
    if (!attached) {
      YAML::Node group;
      group["name"] = "Proxy";
      group["type"] = "select";
      group["proxies"].push_back("DIRECT");
      for (const Proxy &node : emitted_nodes)
        group["proxies"].push_back(node.Remark);
      for (const StashProxyProvider &provider : ext.stash_proxy_providers) {
        group["use"].push_back(provider.name);
        referenced_providers.insert(provider.name);
      }
      base_groups.push_back(group);
    }
    root["proxy-groups"] = base_groups;
  }
  for (const auto &entry : planned_groups) {
    const auto &group = entry.config;
    const auto &projection = entry.projection;
    if (projection.action == subscription::GroupAction::Reject) {
      ext.external_rule_error =
          "Invalid request: the selected Stash target cannot represent a "
          "Smart or SSID custom proxy group without changing its semantics.\n"
          "无效请求：Stash 目标无法在不改变语义的前提下表示 Smart "
          "或 SSID 自定义策略组。";
      return "";
    }
    generated_group_names.insert(group.Name);
    if (group.DisableUdp.get(false) || group.Persistent.get(false) ||
        group.EvaluateBeforeUse.get(false)) {
      ext.external_rule_error =
          "Invalid request: the selected Stash target cannot represent one "
          "or more enabled custom proxy-group options.\n"
          "无效请求：Stash 目标无法表示一个或多个已启用的自定义策略组选项。";
      return "";
    }
    const auto &selectors = entry.selectors;
    const StashGroupProviderSelection remote =
        stashProvidersForGroup(group, selectors, ext.stash_proxy_providers);
    if (!remote.valid) {
      ext.external_rule_error =
          "Invalid request: a Stash proxy group contains multiple remote "
          "selectors with different filters.\n"
          "无效请求：Stash 策略组包含筛选条件不同的多个远程选择器。";
      return "";
    }
    if (projection.remote == subscription::RemoteGroupPolicy::RejectDynamic &&
        !remote.providers.empty()) {
      ext.external_rule_error =
          "Invalid request: a Stash relay group cannot preserve the order of "
          "a dynamic proxy-provider.\n"
          "无效请求：Stash relay 策略组无法保留动态 proxy-provider 的顺序。";
      return "";
    }

    if (projection.action == subscription::GroupAction::Skip)
      continue;
    YAML::Node item;
    item["name"] = group_plan.structured() ? buildYamlString(group.Name)
                                           : YAML::Node(group.Name);
    item["type"] = projection.type;
    if (group.Type == ProxyGroupType::LoadBalance)
      item["strategy"] = group.StrategyStr();
    if (group.Type == ProxyGroupType::Relay) {
      if (!group.Url.empty())
        item["benchmark-url"] = group.Url;
      if (group.Timeout > 0)
        item["benchmark-timeout"] = group.Timeout;
    }
    string_array local_members;
    for (const auto &rule : selectors)
      groupGenerate(rule, group_nodes, local_members, true, ext);
    // A provider-only group can resolve its members at runtime. Adding
    // DIRECT here would introduce an unintended bypass option.
    const size_t local_count = local_members.size();
    const bool direct = local_count == 0 && remote.providers.empty();
    if (direct)
      local_members.emplace_back("DIRECT");
    if (!local_members.empty()) {
      if (group_plan.structured()) {
        for (const auto &member : local_members)
          item["proxies"].push_back(buildYamlString(member));
      } else {
        item["proxies"] = local_members;
      }
    }
    for (const StashProxyProvider *provider : remote.providers) {
      if (group_plan.structured()) {
        reserveBoundedOutputBytes(512 + 4 * provider->name.size());
        item["use"].push_back(buildYamlString(provider->name));
      } else {
        item["use"].push_back(provider->name);
      }
      referenced_providers.insert(provider->name);
    }
    if (!remote.providers.empty() && !remote.filter.empty())
      item["filter"] = group_plan.structured() ? buildYamlString(remote.filter)
                                               : YAML::Node(remote.filter);
    if (group.Interval != 0)
      item["interval"] = group.Interval;
    if (!group.Lazy.is_undef())
      item["lazy"] = group.Lazy.get();
    if (preferred_entry_group.empty() ||
        (!preferred_entry_has_provider && !remote.providers.empty())) {
      preferred_entry_group = group.Name;
      preferred_entry_has_provider = !remote.providers.empty();
    }
    groups.push_back(item);
    if (group_plan.tracing())
      group_plan.recordGroup(entry, local_count, remote.providers.size(),
                             direct ? subscription::GroupFallback::Direct
                                    : subscription::GroupFallback::None);
  }
  if (groups.size() > 0 &&
      generated_group_names.find("Proxy") == generated_group_names.end()) {
    bool references_proxy = false;
    for (const auto &entry : planned_groups)
      if (std::any_of(entry.selectors.begin(), entry.selectors.end(),
                      [](const ParsedSelector &selector) {
                        return selector.kind == SelectorKind::Literal &&
                               selector.literalValue() == "Proxy";
                      }))
        references_proxy = true;
    if (references_proxy) {
      ext.external_rule_error =
          "Invalid request: adding the required Stash 'Proxy' entry group "
          "would create a proxy-group cycle.\n"
          "无效请求：补充必需的 Stash 'Proxy' 入口策略组会形成循环引用。";
      return "";
    }
    YAML::Node entry;
    entry["name"] = "Proxy";
    entry["type"] = "select";
    const auto &preferred = preferred_entry_group.empty()
                                ? std::string("DIRECT") : preferred_entry_group;
    if (group_plan.structured())
      entry["proxies"].push_back(buildYamlString(preferred));
    else
      entry["proxies"].push_back(preferred);
    groups.push_back(entry);
  }
  if (groups.size() > 0) {
    const bool ignored_benchmark_tuning =
        std::any_of(planned_groups.begin(), planned_groups.end(),
                    [](const subscription::PlannedGroup &entry) {
                      const auto &group = entry.config;
                      return group.Type != ProxyGroupType::Relay &&
                             (!group.Url.empty() || group.Timeout != 0 ||
                              group.Tolerance != 0);
                    });
    if (ignored_benchmark_tuning)
      writeLog(LOG_LEVEL_WARNING,
               "STASH_GROUP_BENCHMARK_DEFAULTS client=stash reason="
               "unsupported-group-specific-url-timeout-tolerance");
    root["proxy-groups"] = groups;
  }
  stats.remote_references_emitted = referenced_providers.size();

  if (ext.enable_rule_generator) {
    std::string stash_rule_error;
    if (!rulesetToStashPlanned(root, ruleset_content_array, ext.overwrite_original_rules,
                               ext.stash_rule_stats, ext.rule_stats, stash_rule_error,
                               max_output_bytes, group_plan.ruleOutcomes())) {
      ext.external_rule_error = std::move(stash_rule_error);
      writeLog(LOG_LEVEL_WARNING,
               "STASH_RULE_GENERATION input=" +
                   std::to_string(ext.stash_rule_stats.input_sources) +
                   " inline=" +
                   std::to_string(ext.stash_rule_stats.inline_sources) +
                   " expanded=" +
                   std::to_string(ext.stash_rule_stats.expanded_sources) +
                   " providers=" +
                   std::to_string(ext.stash_rule_stats.providerized_sources) +
                   " unsupported=" +
                   std::to_string(ext.stash_rule_stats.unsupported_sources));
      return "";
    }
    writeLog(LOG_LEVEL_INFO,
             "STASH_RULE_GENERATION input=" +
                 std::to_string(ext.stash_rule_stats.input_sources) +
                 " inline=" +
                 std::to_string(ext.stash_rule_stats.inline_sources) +
                 " expanded=" +
                 std::to_string(ext.stash_rule_stats.expanded_sources) +
                 " providers=" +
                 std::to_string(ext.stash_rule_stats.providerized_sources) +
                 " emitted_rules=" +
                 std::to_string(ext.stash_rule_stats.emitted_rules) +
                 " unsupported=0");
  }
  if (!ext.rule_prepend.empty() || !ext.rule_append.empty()) {
    string_array current_rules;
    if (root["rules"].IsDefined() && root["rules"].IsSequence())
      current_rules = safe_as<string_array>(root["rules"]);
    string_array merged;
    if (!mergeClashRulesWithinLimit(
            ext.rule_prepend, {}, current_rules, ext.rule_append,
            effectiveSettings().maxAllowedRules, merged)) {
      ext.external_rule_error =
          "Invalid request: the final Stash rule count exceeds "
          "max_allowed_rules.\n"
          "无效请求：最终 Stash 规则数量超过 max_allowed_rules 限制。";
      return "";
    }
    root["rules"] = merged;
  }

  // A custom Stash base is deployment input. Validate the final reference
  // graph after every generated group/rule rewrite so a syntactically valid
  // YAML document cannot retain a dangling policy/provider or a group cycle.
  auto fail_reference_graph = [&]() {
    ext.external_rule_error =
        "Invalid request: the final Stash configuration contains a dangling "
        "or cyclic policy reference.\n"
        "无效请求：最终 Stash 配置包含悬空或循环的策略引用。";
    return std::string();
  };
  std::unordered_set<std::string> proxy_names = {"DIRECT", "REJECT",
                                                  "REJECT-DROP", "PASS"};
  if (root["proxies"].IsSequence()) {
    for (const YAML::Node &proxy : root["proxies"])
      if (!proxy.IsMap() || !proxy["name"].IsScalar())
        return fail_reference_graph();
      else
        proxy_names.insert(proxy["name"].as<std::string>());
  }

  std::unordered_set<std::string> provider_names;
  if (root["proxy-providers"].IsMap()) {
    for (const auto &provider : root["proxy-providers"])
      if (!provider.first.IsScalar())
        return fail_reference_graph();
      else
        provider_names.insert(provider.first.as<std::string>());
  }

  std::unordered_set<std::string> rule_provider_names;
  if (root["rule-providers"].IsDefined() &&
      !root["rule-providers"].IsNull()) {
    if (!root["rule-providers"].IsMap())
      return fail_reference_graph();
    for (const auto &provider : root["rule-providers"])
      if (!provider.first.IsScalar())
        return fail_reference_graph();
      else
        rule_provider_names.insert(provider.first.as<std::string>());
  }

  std::unordered_set<std::string> script_shortcut_names;
  YAML::Node script_shortcuts;
  if (root["script"].IsDefined() && !root["script"].IsNull()) {
    if (!root["script"].IsMap())
      return fail_reference_graph();
    script_shortcuts = root["script"]["shortcuts"];
  }
  if (script_shortcuts.IsDefined() && !script_shortcuts.IsNull()) {
    if (!script_shortcuts.IsMap())
      return fail_reference_graph();
    for (const auto &shortcut : script_shortcuts)
      if (!shortcut.first.IsScalar())
        return fail_reference_graph();
      else
        script_shortcut_names.insert(shortcut.first.as<std::string>());
  }

  std::unordered_set<std::string> group_names;
  if (root["proxy-groups"].IsSequence())
    for (const YAML::Node &group : root["proxy-groups"])
      if (!group.IsMap() || !group["name"].IsScalar() ||
          proxy_names.find(group["name"].as<std::string>()) !=
              proxy_names.end() ||
          !group_names.insert(group["name"].as<std::string>()).second)
        return fail_reference_graph();

  std::unordered_set<std::string> sub_rule_names;
  if (root["sub-rules"].IsDefined() && !root["sub-rules"].IsNull()) {
    if (!root["sub-rules"].IsMap())
      return fail_reference_graph();
    for (const auto &sub_rule : root["sub-rules"])
      if (!sub_rule.first.IsScalar() || !sub_rule.second.IsSequence())
        return fail_reference_graph();
      else
        sub_rule_names.insert(sub_rule.first.as<std::string>());
  }

  std::unordered_map<std::string, std::vector<std::string>> group_edges;
  if (root["proxy-groups"].IsSequence()) {
    for (const YAML::Node &group : root["proxy-groups"]) {
      const std::string name = group["name"].as<std::string>();
      if (group["proxies"].IsDefined() && !group["proxies"].IsNull()) {
        if (!group["proxies"].IsSequence())
          return fail_reference_graph();
        for (const YAML::Node &member_node : group["proxies"]) {
          if (!member_node.IsScalar())
            return fail_reference_graph();
          const std::string member = member_node.as<std::string>();
          if (proxy_names.find(member) == proxy_names.end() &&
              group_names.find(member) == group_names.end())
            return fail_reference_graph();
          if (group_names.find(member) != group_names.end())
            group_edges[name].push_back(member);
        }
      }
      if (group["use"].IsDefined() && !group["use"].IsNull()) {
        if (!group["use"].IsSequence())
          return fail_reference_graph();
        for (const YAML::Node &provider_node : group["use"])
          if (!provider_node.IsScalar() ||
              provider_names.find(provider_node.as<std::string>()) ==
                  provider_names.end())
            return fail_reference_graph();
      }
      if (group["ssid-policy"].IsDefined() &&
          !group["ssid-policy"].IsNull()) {
        if (!group["ssid-policy"].IsMap())
          return fail_reference_graph();
        for (const auto &mapping : group["ssid-policy"]) {
          if (!mapping.first.IsScalar() || !mapping.second.IsScalar())
            return fail_reference_graph();
          const std::string member = mapping.second.as<std::string>();
          if (proxy_names.find(member) == proxy_names.end() &&
              group_names.find(member) == group_names.end())
            return fail_reference_graph();
          if (group_names.find(member) != group_names.end())
            group_edges[name].push_back(member);
        }
      }
    }
  }

  std::unordered_map<std::string, unsigned char> visit_state;
  std::function<bool(const std::string &)> has_group_cycle =
      [&](const std::string &name) {
        unsigned char &state = visit_state[name];
        if (state == 1)
          return true;
        if (state == 2)
          return false;
        state = 1;
        for (const std::string &child : group_edges[name])
          if (has_group_cycle(child))
            return true;
        state = 2;
        return false;
      };
  for (const std::string &name : group_names)
    if (has_group_cycle(name))
      return fail_reference_graph();

  // Logical rules can reference providers or shortcuts inside nested
  // expressions. Checking only the outer rule type misses those names.
  auto embedded_rule_references_are_closed =
      [&](const std::string &rule) {
        const string_array references = regGetAllMatch(
            rule,
            R"((?:^|\()\s*([A-Za-z-]+)\s*,\s*([^,()]+))",
            true);
        if (references.size() % 2 != 0)
          return false;
        for (size_t i = 0; i < references.size(); i += 2) {
          const std::string kind = toUpper(trim(references[i]));
          if (kind != "RULE-SET" && kind != "SCRIPT")
            continue;
          const std::string reference = trim(references[i + 1]);
          if (reference.empty())
            return false;
          if (kind == "RULE-SET" &&
              rule_provider_names.find(reference) == rule_provider_names.end())
            return false;
          if (kind == "SCRIPT" &&
              script_shortcut_names.find(reference) ==
                  script_shortcut_names.end())
            return false;
        }
        return true;
      };
  auto rule_sequence_is_closed = [&](const YAML::Node &rules) {
    if (!rules.IsSequence())
      return false;
    for (const YAML::Node &rule_node : rules) {
      if (!rule_node.IsScalar())
        return false;
      const std::string rule = rule_node.as<std::string>();
      if (!embedded_rule_references_are_closed(rule))
        return false;
      string_array fields = split(rule, ",");
      if (fields.size() < 2)
        return false;
      size_t policy_index = fields.size() - 1;
      while (policy_index > 0) {
        const std::string option = toLower(trim(fields[policy_index]));
        if (option != "no-resolve" && option != "no-track")
          break;
        --policy_index;
      }
      if (policy_index == 0)
        return false;
      const std::string rule_type = toUpper(trim(fields.front()));
      if (rule_type == "RULE-SET" &&
          (fields.size() < 3 ||
           rule_provider_names.find(trim(fields[1])) ==
               rule_provider_names.end()))
        return false;
      if (rule_type == "SCRIPT" &&
          (fields.size() < 3 ||
           script_shortcut_names.find(trim(fields[1])) ==
               script_shortcut_names.end()))
        return false;
      const std::string policy = trim(fields[policy_index]);
      const bool valid_sub_rule =
          rule_type == "SUB-RULE" &&
          sub_rule_names.find(policy) != sub_rule_names.end();
      if (!valid_sub_rule && proxy_names.find(policy) == proxy_names.end() &&
          group_names.find(policy) == group_names.end())
        return false;
    }
    return true;
  };
  if (root["rules"].IsDefined() && !root["rules"].IsNull() &&
      !rule_sequence_is_closed(root["rules"]))
    return fail_reference_graph();
  if (root["sub-rules"].IsMap()) {
    for (const auto &sub_rule : root["sub-rules"])
      if (!rule_sequence_is_closed(sub_rule.second))
        return fail_reference_graph();
  }
  ext.stash_rule_stats.final_provider_count = rule_provider_names.size();
  return dumpCanonicalClashYaml(root, max_output_bytes);
}

std::string proxyToStash(std::vector<Proxy> &nodes,
                         const std::string &base_conf,
                         std::vector<RulesetContent> &ruleset_content_array,
                         const ProxyGroupConfigs &extra_proxy_group,
                         extra_settings &ext, size_t max_output_bytes) {
  const subscription::GroupPlan group_plan(extra_proxy_group,
                                           subscription::TargetKind::Stash);
  return generateStashConfig(nodes, base_conf, ruleset_content_array,
                             group_plan, ext, max_output_bytes);
}

std::string generateStashConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes) {
  try {
    return proxyToStashImpl(nodes, base_conf, ruleset_content_array,
                            group_plan, ext, max_output_bytes);
  } catch (const BoundedOutputExceeded &) {
    throw;
  } catch (const RulesetConversionError &) {
    throw;
  } catch (const subscription::PolicyNameConflict &) {
    throw;
  } catch (const std::exception &e) {
    writeLog(LOG_LEVEL_ERROR,
             "STASH_CONFIG_GENERATION_FAILED detail=" +
                 summarizeSensitiveTextForLog(e.what()));
  } catch (...) {
    writeLog(LOG_LEVEL_ERROR,
             "STASH_CONFIG_GENERATION_FAILED detail=unknown-exception");
  }
  ext.external_rule_error =
      "Invalid request: the Stash configuration could not be generated from "
      "the selected inputs.\n"
      "无效请求：无法根据所选输入生成 Stash 配置。";
  return "";
}
