#include "subexport_internal.h"

#include <algorithm>
#include <cctype>
#include <optional>

#include "generator/config/planned_export.h"
#include "generator/config/planned_rules.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "policy/surge.h"
#include "utils/bitwise.h"
#include "utils/bounded_output.h"
#include "utils/base64/base64.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/redact.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/urlencode.h"

using namespace subexport;

namespace {

template <typename Resource> struct PolicyPathSelector {
  const Resource *resource = nullptr;
  std::string policy_pattern;
};

template <typename Resource>
PolicyPathSelector<Resource> policyPathSelectorForGroup(
    const ProxyGroupConfig &group, const GroupSelectors &selectors,
    const std::vector<Resource> &resources) {
  PolicyPathSelector<Resource> selector;
  if (resources.size() != 1)
    return selector;

  const Resource &resource = resources.front();
  if (!group.UsingProvider.empty()) {
    const bool selected =
        std::find(group.UsingProvider.begin(), group.UsingProvider.end(),
                  resource.requested_name) != group.UsingProvider.end();
    if (selected) {
      selector.resource = &resource;
      selector.policy_pattern = ".*";
    }
    return selector;
  }

  for (const auto &rule : selectors) {
    if (rule.isRemoteLiteral())
      continue;

    // Direct generator callers can pass a malformed GROUP selector. The
    // legacy policy-path matcher used its empty capture as a tag pattern.
    const bool empty_group = rule.kind == SelectorKind::Group &&
                             rule.target.empty() && !resource.source_tag.empty() &&
                             regFind(resource.source_tag, rule.target);
    if (empty_group ||
        matchesRemoteSource(rule, resource.group_id, resource.source_tag)) {
      selector.resource = &resource;
      selector.policy_pattern = rule.remarkPattern();
      if (rule.kind != SelectorKind::Remark && selector.policy_pattern.empty())
        selector.policy_pattern = ".*";
    }
    break;
  }
  return selector;
}

std::string safePolicyPathUrl(const std::string &url) {
  return replaceAllDistinct(url, ",", "%2C");
}

std::string surfboardPolicyPattern(const std::string &pattern) {
  if (pattern == ".*")
    return pattern;
  return ".*(?:" + pattern + ").*";
}

} // namespace

static bool surgeVlessScalar(const std::string &value) {
  return trim(value) == value && std::none_of(value.begin(), value.end(),
      [](unsigned char c) { return c < 0x20 || c == 0x7f || c == ',' || c == '"'; });
}

static bool surgeVlessSupportsTransport(const Proxy &node) {
  const std::string &net = node.TransferProtocol;
  const bool raw = net.empty() || net == "tcp";
  const bool ws = net == "ws" || net == "httpupgrade";
  const bool grpc = net == "grpc";
  const bool xhttp = net == "xhttp";
  const bool reality = !node.PublicKey.empty();
  const bool tls = node.TLSSecure;
  const bool encrypted = !node.Encryption.empty() && node.Encryption != "none";
  if (!raw && !ws && !grpc && !xhttp)
    return false;
  if ((!node.FakeType.empty() && node.FakeType != "none") ||
      (!node.PacketEncoding.empty() && node.PacketEncoding != "xudp"))
    return false;
  if (!node.TLSStr.empty() && node.TLSStr != "none" && node.TLSStr != "false" &&
      node.TLSStr != "tls" && node.TLSStr != "reality")
    return false;
  if (reality && (ws || node.ServerName.empty() || node.ServerName == "off"))
    return false;
  if (!reality && (node.TLSStr == "reality" || !node.ShortId.empty() || (grpc && !tls)))
    return false;
  if (encrypted && !startsWith(node.Encryption, "mlkem768x25519plus."))
    return false;
  if (node.Flow.empty())
    return true;
  const bool vision = node.Flow == "xtls-rprx-vision" || node.Flow == "xtls-rprx-vision-udp443";
  return vision && !grpc && (encrypted || (raw && (tls || reality)));
}

static bool appendSurgeVlessOption(std::string &policy, const char *key,
                                   const std::string &value) {
  if (!surgeVlessScalar(value))
    return false;
  if (!value.empty())
    policy += ", " + std::string(key) + "=" + value;
  return true;
}

static bool appendSurgeVlessSecurity(const Proxy &node, tribool insecure,
                                     std::string &policy) {
  const bool reality = !node.PublicKey.empty();
  const bool tls = node.TLSSecure;
  if (reality) {
    std::string key = node.PublicKey;
    if (key.size() == 44 && key.back() == '=')
      key.pop_back();
    std::replace(key.begin(), key.end(), '+', '-');
    std::replace(key.begin(), key.end(), '/', '_');
    if (!realityPublicKeyIsValid(key) || !realityShortIdIsValid(node.ShortId))
      return false;
    appendSurgeVlessOption(policy, "reality-public-key", key);
    appendSurgeVlessOption(policy, "reality-short-id", node.ShortId);
  } else if (tls) {
    policy += ", tls=true";
    if (!insecure.is_undef())
      appendSurgeVlessOption(policy, "skip-cert-verify", insecure.get_str());
  }
  if ((tls || reality) && !appendSurgeVlessOption(policy, "sni", node.ServerName))
    return false;
  if (node.Encryption != "none" && !appendSurgeVlessOption(policy, "encryption", node.Encryption))
    return false;
  appendSurgeVlessOption(policy, "flow", node.Flow);
  if ((tls || reality) && !node.AlpnList.empty()) {
    for (const auto &alpn : node.AlpnList)
      if (alpn.empty() || !surgeVlessScalar(alpn))
        return false;
    policy += ", alpn=\"" + join(node.AlpnList, ",") + "\"";
  }
  for (const auto &[key, value] : node.XrayLinkOptions) {
    if (key == "spx") // Unused by Surge's REALITY client.
      continue;
    if (key == "authority" && node.TransferProtocol == "grpc" && appendSurgeVlessOption(policy, "grpc-authority", value))
      continue;
    if (key == "vcn" && tls && !reality && appendSurgeVlessOption(policy, "server-cert-verify-name", value))
      continue;
    if (key == "pcs" && tls && !reality) {
      const std::string pin = replaceAllDistinct(value, ":", "");
      if (pin.size() == 64 && std::all_of(pin.begin(), pin.end(),
            [](unsigned char c) { return std::isxdigit(c); })) {
        appendSurgeVlessOption(policy, "server-cert-fingerprint-sha256", pin);
        continue;
      }
    }
    return false;
  }
  return true;
}

static bool appendSurgeVlessTransport(const Proxy &node, std::string &policy) {
  const auto &net = node.TransferProtocol;
  if (net == "grpc") {
    policy += ", grpc=true";
    return (node.GRPCMode.empty() || node.GRPCMode == "gun" || node.GRPCMode == "multi") &&
           appendSurgeVlessOption(policy, "grpc-mode", node.GRPCMode) &&
           (node.GRPCServiceName == "/" || appendSurgeVlessOption(policy, "grpc-service-name", node.GRPCServiceName));
  }
  if (net.empty() || net == "tcp")
    return true;
  if (!node.Path.empty() && node.Path.front() != '/')
    return false;
  string_array headers = node.VlessTransportHeaders;
  if (node.VlessHasTransportHost && node.Host.find('|') != std::string::npos)
    return false;
  const bool ws = net == "ws" || net == "httpupgrade";
  if (ws) {
    policy += ", ws=true";
    if (net == "httpupgrade" || node.V2rayHttpUpgrade.get(false))
      policy += ", ws-http-upgrade=true";
    if (!appendSurgeVlessOption(policy, "ws-path", node.Path))
      return false;
    if (node.VlessHasTransportHost)
      headers.emplace_back("Host:" + node.Host);
    if (!node.Edge.empty())
      headers.emplace_back("Edge:" + node.Edge);
  } else {
    policy += ", xhttp=true";
    if ((!node.GRPCMode.empty() && node.GRPCMode != "auto" &&
         node.GRPCMode != "stream-one" && node.GRPCMode != "stream-up" &&
         node.GRPCMode != "packet-up") || !appendSurgeVlessOption(policy, "xhttp-mode", node.GRPCMode) ||
        !appendSurgeVlessOption(policy, "xhttp-path", node.Path) ||
        (node.VlessHasTransportHost && !appendSurgeVlessOption(policy, "xhttp-host", node.Host)))
      return false;
  }
  for (const auto &header : headers)
    if (header.find('|') != std::string::npos || !surgeVlessScalar(header))
      return false;
  return appendSurgeVlessOption(policy, ws ? "ws-headers" : "xhttp-headers", join(headers, "|"));
}

static bool surgeVlessPolicy(const Proxy &node, tribool insecure, std::string &policy,
                             NodeTrace trace) {
  if (!node.VlessSurgeCompatible)
    return trace.reject(NodeReason::Options);
  if (!surgeVlessSupportsTransport(node))
    return trace.reject(NodeReason::Transport);
  if (node.Hostname.empty() || !node.Port || node.UserId.empty())
    return trace.reject(NodeReason::Missing);
  if ((node.UserId.size() > 30 && !isV2RayProfileUuid(node.UserId)) ||
      !surgeVlessScalar(node.Hostname) || !surgeVlessScalar(node.UserId) ||
      !surgeVlessScalar(node.UnderlyingProxy))
    return trace.reject(NodeReason::Scalar);
  policy = "vless, " + node.Hostname + ", " + std::to_string(node.Port) +
           ", username=" + node.UserId;
  if (!appendSurgeVlessSecurity(node, insecure, policy))
    return trace.reject(NodeReason::Options);
  if (!appendSurgeVlessTransport(node, policy))
    return trace.reject(NodeReason::Transport);
  return true;
}

static bool appendSurgeShadowsocksPlugin(const Proxy &x, std::string &proxy) {
  if (x.Plugin.empty())
    return true;
  if (!surgeProxyScalarIsSafe(x.PluginOption))
    return false;
  switch (hash_(x.Plugin)) {
  case "simple-obfs"_hash:
  case "obfs-local"_hash:
    if (!x.PluginOption.empty())
      proxy += "," + replaceAllDistinct(x.PluginOption, ";", ",");
    return true;
  default:
    return false;
  }
}

static void appendSurgeVMessWebSocket(const Proxy &x, std::string &proxy) {
  proxy += ", ws=true, ws-path=" + x.Path + ", sni=" +
           (x.Host.empty() ? x.Hostname : x.Host);
  string_array headers;
  if (!x.Host.empty())
    headers.push_back("Host:" + x.Host);
  if (!x.Edge.empty())
    headers.push_back("Edge:" + x.Edge);
  if (!headers.empty())
    proxy += ", ws-headers=" + join(headers, "|");
}

static bool surgeSnellPolicy(const Proxy &x, const std::string &port,
                             std::string &proxy) {
  const uint16_t version = x.SnellVersion == 0 ? 1 : x.SnellVersion;
  if (version > 6 || x.Password.empty() || !x.SnellUserKey.empty() ||
      !x.SnellNetwork.empty())
    return false;

  if (version == 6 && (!x.OBFS.empty() || !x.Host.empty() || !x.Path.empty()))
    return false;
  if (!x.OBFS.empty() && x.OBFS != "http" && x.OBFS != "tls" &&
      x.OBFS != "shadow-tls")
    return false;
  if ((version >= 4 && x.OBFS == "tls") ||
      (!x.Path.empty() && x.OBFS != "http") ||
      (x.SnellUDPPort != 0 && version < 3))
    return false;
  if (version == 6) {
    if (!x.SnellMode.empty() && x.SnellMode != "default" &&
        x.SnellMode != "unshaped" && x.SnellMode != "unsafe-raw")
      return false;
  } else if (!x.SnellMode.empty()) {
    return false;
  }

  if (!x.ShadowTLSPassword.empty() || !x.ShadowTLSSNI.empty() ||
      x.ShadowTLSVersion != 0) {
    if (x.ShadowTLSPassword.empty() ||
        (!x.OBFS.empty() && x.OBFS != "shadow-tls"))
      return false;
    if (x.ShadowTLSVersion != 0 && x.ShadowTLSVersion != 2 &&
        x.ShadowTLSVersion != 3)
      return false;
    if (x.ShadowTLSVersion == 3 && x.ShadowTLSSNI.empty())
      return false;
  }
  if (!surgeProxyScalarIsSafe(x.Hostname) ||
      !surgeProxyScalarIsSafe(x.Password) || !surgeProxyScalarIsSafe(x.OBFS) ||
      !surgeProxyScalarIsSafe(x.Host) || !surgeProxyScalarIsSafe(x.Path) ||
      !surgeProxyScalarIsSafe(x.ShadowTLSPassword) ||
      !surgeProxyScalarIsSafe(x.ShadowTLSSNI))
    return false;

  proxy = "snell, " + x.Hostname + ", " + port + ", psk=" + x.Password;
  if (x.OBFS == "http" || x.OBFS == "tls") {
    proxy += ", obfs=" + x.OBFS;
    if (!x.Host.empty())
      proxy += ", obfs-host=" + x.Host;
  }
  if (!x.Path.empty())
    proxy += ", obfs-uri=" + x.Path;
  proxy += ", version=" + std::to_string(version);
  if (!x.SnellReuse.is_undef())
    proxy += ", reuse=" + x.SnellReuse.get_str();
  if (x.SnellUDPPort != 0)
    proxy += ", udp-port=" + std::to_string(x.SnellUDPPort);
  if (!x.SnellMode.empty())
    proxy += ", mode=" + x.SnellMode;
  if (!x.ShadowTLSPassword.empty())
    proxy += ", shadow-tls-password=" + x.ShadowTLSPassword;
  if (!x.ShadowTLSSNI.empty())
    proxy += ", shadow-tls-sni=" + x.ShadowTLSSNI;
  if (x.ShadowTLSVersion > 0)
    proxy += ", shadow-tls-version=" + std::to_string(x.ShadowTLSVersion);
  return true;
}

static bool surgeHysteria2Policy(const Proxy &x, const std::string &port,
                                 tribool scv, std::string &proxy) {
  if (!surgeProxyScalarIsSafe(x.Hostname) ||
      !surgeProxyScalarIsSafe(x.Password) ||
      !surgeProxyScalarIsSafe(x.ServerName) ||
      !surgeProxyScalarIsSafe(x.Fingerprint) ||
      !surgeProxyScalarIsSafe(x.OBFSPassword) ||
      !surgeProxyScalarIsSafe(x.Alpn) || !x.Hysteria2RealmUrl.empty() ||
      !x.Hysteria2GeckoMinPacketSize.empty() ||
      !x.Hysteria2GeckoMaxPacketSize.empty())
    return false;

  proxy = "hysteria2, " + x.Hostname + ", " + port + ", password=" + x.Password;
  int download_bandwidth = 0;
  if (parseMbpsValue(x.DownMbps, download_bandwidth))
    proxy += ", download-bandwidth=" + std::to_string(download_bandwidth);
  if (!scv.is_undef())
    proxy +=
        ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
  if (!x.Fingerprint.empty())
    proxy += ",server-cert-fingerprint-sha256=" + x.Fingerprint;
  if (!x.ServerName.empty())
    proxy += ",sni=" + x.ServerName;
  if (!x.Alpn.empty())
    proxy += ",alpn=" + trim(split(x.Alpn, ",").front());
  if (!x.OBFSPassword.empty()) {
    if (x.OBFSParam == "salamander")
      proxy += ",salamander-password=" + x.OBFSPassword;
    else if (x.OBFSParam == "gecko")
      proxy += ",gecko-password=" + x.OBFSPassword;
  }
  if (!x.Ports.empty()) {
    proxy += ",port-hopping=" +
             replaceAllDistinct(hysteria2PortSpec(x), ",", ";");
  }
  return true;
}

static void writeSurgeWireGuardSection(INIReader &ini, const Proxy &x,
                                       const std::string &section) {
  const std::string real_section = "WireGuard " + section;
  ini.set(real_section, "private-key", x.PrivateKey);
  for (const std::string &address : wireGuardLocalAddresses(x)) {
    const std::string bare = wireGuardAddressWithoutPrefix(address);
    if (isIPv4(bare))
      ini.set(real_section, "self-ip", bare);
    else if (isIPv6(bare))
      ini.set(real_section, "self-ip-v6", bare);
  }
  if (!x.DnsServers.empty())
    ini.set(real_section, "dns-server", join(x.DnsServers, ","));
  if (x.Mtu > 0)
    ini.set(real_section, "mtu", std::to_string(x.Mtu));
  std::string peer_value;
  for (const WireGuardPeer &peer : wireGuardPeers(x)) {
    if (!peer_value.empty())
      peer_value += ",";
    peer_value += "(" + generatePeer(peer) + ")";
  }
  ini.set(real_section, "peer", peer_value);
}

std::string proxyToSurge(std::vector<Proxy> &nodes,
                         const std::string &base_conf,
                         std::vector<RulesetContent> &ruleset_content_array,
                         const ProxyGroupConfigs &extra_proxy_group,
                         int surge_ver, extra_settings &ext,
                         size_t max_output_bytes) {
  const auto target = surge_ver == -3 ? subscription::TargetKind::Surfboard
                                      : subscription::TargetKind::Surge;
  const subscription::GroupPlan group_plan(extra_proxy_group, target, surge_ver);
  return generateSurgeConfig(nodes, base_conf, ruleset_content_array,
                             group_plan, surge_ver, ext, max_output_bytes);
}

std::string generateSurgeConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, int surge_ver,
    extra_settings &ext, size_t max_output_bytes) {
  const bool resolve_hostname = effectiveSettings().surgeResolveHostname;
  INIReader ini;
  std::optional<BoundedOutputSink> output_nodelist;
  if (ext.nodelist)
    output_nodelist.emplace(max_output_bytes);
  GroupNodes nodelist;
  // Each external SSR process needs its own local port. The launcher
  // argument and the policy's local-port must refer to the same listener.
  unsigned short local_port = 1080;
  RemarkSet used_remarks;
  used_remarks.reserve(nodes.size());
  // The -3 selector shares the Surge renderer. Include Surfboard only in
  // the version checks for policy formats it can represent.
  const bool surfboard = surge_ver == -3;
  TargetGenerationStats &generation_stats = ext.target_generation_stats;
  generation_stats = TargetGenerationStats{};
  generation_stats.input_nodes = nodes.size();
  TargetGenerationStatsMirror generation_stats_mirror(
      generation_stats, surfboard ? ext.surfboard_generation_stats
                                  : ext.surge_generation_stats);

  ini.store_any_line = true;
  // Preserve free-form lines such as scripts and rewrites in the base config.
  ini.add_direct_save_section("General");
  ini.add_direct_save_section("Replica");
  ini.add_direct_save_section("Rule");
  ini.add_direct_save_section("MITM");
  ini.add_direct_save_section("Script");
  ini.add_direct_save_section("Host");
  ini.add_direct_save_section("URL Rewrite");
  ini.add_direct_save_section("Header Rewrite");
  if (ini.parse(base_conf) != 0 && !ext.nodelist) {
    writeLog(LOG_LEVEL_ERROR, "SURGE_BASE_CONFIG_PARSE_FAILED detail=" +
                    summarizeSensitiveTextForLog(ini.get_last_error()));
    return "";
  }

  ini.set_current_section("Proxy");
  ini.erase_section();
  ini.set("{NONAME}", "DIRECT = direct");

  for (Proxy &x : nodes) {
    const auto trace = group_plan.node(nodes, x);
    bool supported = true;
    if (ext.append_proxy_type) {
      std::string type = getProxyTypeName(x.Type);
      x.Remark = "[" + type + "] " + x.Remark;
    }

    // Validate VLESS names before processRemark adds quotes around commas.
    // An unquoted leading comment marker would hide the entire policy.
    if (x.Type == ProxyType::VLESS && (x.Remark.empty() ||
        x.Remark.find_first_of("\"\r\n") != std::string::npos ||
        x.Remark.front() == '#' || x.Remark.front() == ';')) {
      trace.reject(NodeReason::Name);
      generation_stats.unsupported_by_type[x.Type]++;
      continue;
    }
    processRemark(x.Remark, used_remarks);
    if (!subscription::surgeVersionSupports(surge_ver, x.Type)) {
      trace.reject(surfboard ? NodeReason::Protocol : NodeReason::Version);
      generation_stats.unsupported_by_type[x.Type]++;
      continue;
    }

    std::string &hostname = x.Hostname,
                &username = x.Username, &password = x.Password,
                &method = x.EncryptMethod, &id = x.UserId,
                &transproto = x.TransferProtocol, &protocol = x.Protocol,
                &protoparam = x.ProtocolParam, &obfs = x.OBFS,
                &obfsparam = x.OBFSParam,
                &underlying_proxy = x.UnderlyingProxy;
    std::string port = std::to_string(x.Port);
    bool &tlssecure = x.TLSSecure;

    const auto udp = resolveNodeOption(ext.udp, x.UDP);
    const auto tfo = resolveNodeOption(ext.tfo, x.TCPFastOpen);
    const auto scv = resolveNodeOption(ext.skip_cert_verify, x.AllowInsecure);
    const auto tls13 = resolveNodeOption(ext.tls13, x.TLS13);

    std::string proxy;
    string_array args;
    switch (x.Type) {
    case ProxyType::Shadowsocks:
      if (!surgeProxyScalarIsSafe(x.Remark) ||
          !surgeProxyScalarIsSafe(hostname) ||
          !surgeProxyScalarIsSafe(method) ||
          !surgeProxyScalarIsSafe(password)) {
        supported = trace.reject(NodeReason::Scalar);
        break;
      }
      if (surge_ver >= 3 || surfboard) {
        proxy = "ss, " + hostname + ", " + port + ", encrypt-method=" + method +
                ", password=" + password;
      } else {
        proxy =
            "custom, " + hostname + ", " + port + ", " + method + ", " +
            password +
            ", "
            "https://github.com/pobizhe/SSEncrypt/raw/master/SSEncrypt.module";
      }
      supported = appendSurgeShadowsocksPlugin(x, proxy);
      if (!supported)
        trace.reject(NodeReason::Plugin);
      break;
    case ProxyType::VLESS:
      supported = surgeVlessPolicy(x, scv, proxy, trace);
      break;
    case ProxyType::VMess:
      proxy = "vmess, " + hostname + ", " + port + ", username=" + id +
              ", tls=" + (tlssecure ? "true" : "false") +
              ", vmess-aead=" + (x.AlterId == 0 ? "true" : "false");
      if (tlssecure && !tls13.is_undef())
        proxy += ", tls13=" + std::string(tls13 ? "true" : "false");
      switch (hash_(transproto)) {
      case "tcp"_hash:
        break;
      case "ws"_hash:
        appendSurgeVMessWebSocket(x, proxy);
        break;
      default:
        supported = trace.reject(NodeReason::Transport);
        break;
      }
      if (!scv.is_undef())
        proxy += ", skip-cert-verify=" + scv.get_str();
      break;
    case ProxyType::ShadowsocksR:
      if (ext.surge_ssr_path.empty()) {
        supported = trace.reject(NodeReason::ExternalMissing);
        break;
      }
      proxy = "external, exec=\"" + ext.surge_ssr_path + "\", args=\"";
      args = {"-l", std::to_string(local_port),
              "-s", hostname,
              "-p", port,
              "-m", method,
              "-k", password,
              "-o", obfs,
              "-O", protocol};
      if (!obfsparam.empty()) {
        args.emplace_back("-g");
        args.emplace_back(std::move(obfsparam));
      }
      if (!protoparam.empty()) {
        args.emplace_back("-G");
        args.emplace_back(std::move(protoparam));
      }
      proxy += join(args, "\", args=\"");
      proxy += "\", local-port=" + std::to_string(local_port);
      if (isIPv4(hostname) || isIPv6(hostname))
        proxy += ", addresses=" + hostname;
      else if (resolve_hostname)
        proxy += ", addresses=" + hostnameToIPAddr(hostname);
      local_port++;
      break;
    case ProxyType::SOCKS5:
      proxy = "socks5, " + hostname + ", " + port;
      if (!username.empty())
        proxy += ", username=" + username;
      if (!password.empty())
        proxy += ", password=" + password;
      if (!scv.is_undef())
        proxy += ", skip-cert-verify=" + scv.get_str();
      break;
    case ProxyType::HTTPS:
      if (surfboard) {
        proxy = "https, " + hostname + ", " + port + ", " + username + ", " +
                password;
        if (!scv.is_undef())
          proxy += ", skip-cert-verify=" + scv.get_str();
        break;
      }
      [[fallthrough]];
    case ProxyType::HTTP:
      proxy = "http, " + hostname + ", " + port;
      if (!username.empty())
        proxy += ", username=" + username;
      if (!password.empty())
        proxy += ", password=" + password;
      proxy += std::string(", tls=") + (x.TLSSecure ? "true" : "false");
      if (!scv.is_undef())
        proxy += ", skip-cert-verify=" + scv.get_str();
      break;
    case ProxyType::Trojan:
      proxy = "trojan, " + hostname + ", " + port + ", password=" + password;
      if (x.SnellVersion != 0)
        proxy += ", version=" + std::to_string(x.SnellVersion);
      if (const auto &server_name = trojanServerName(x); !server_name.empty())
        proxy += ", sni=" + server_name;
      if (!scv.is_undef())
        proxy += ", skip-cert-verify=" + scv.get_str();
      break;
    case ProxyType::Snell:
      supported = surgeSnellPolicy(x, port, proxy);
      if (!supported)
        trace.reject(NodeReason::Options);
      break;
    case ProxyType::Hysteria2:
      supported = surgeHysteria2Policy(x, port, scv, proxy);
      if (!supported)
        trace.reject(NodeReason::Options);
      break;
    case ProxyType::TUIC:
      if (x.token.empty() ||
          !surgeProxyScalarIsSafe(hostname) ||
          !surgeProxyScalarIsSafe(x.token) ||
          !surgeProxyScalarIsSafe(x.ServerName) ||
          !surgeProxyScalarIsSafe(x.Alpn)) {
        supported = trace.reject(x.token.empty() ? NodeReason::Missing : NodeReason::Scalar);
        break;
      }
      proxy = "tuic, " + hostname + ", " + port + ", token=" + x.token;
      if (!scv.is_undef())
        proxy += ",skip-cert-verify=" + scv.get_str();
      if (!x.ServerName.empty())
        proxy += ",sni=" + x.ServerName;
      if (!x.Alpn.empty())
        proxy += ",alpn=" + trim(split(x.Alpn, ",").front());
      if (!x.Ports.empty())
        proxy += ",port-hopping=" +
                 replaceAllDistinct(x.Ports, ",", ";");
      break;
    case ProxyType::AnyTLS:
      if (!surgeProxyScalarIsSafe(hostname) ||
          !surgeProxyScalarIsSafe(password) ||
          !surgeProxyScalarIsSafe(x.ServerName) ||
          (!x.AlpnList.empty() &&
           !surgeProxyScalarIsSafe(x.AlpnList.front()))) {
        supported = trace.reject(NodeReason::Scalar);
        break;
      }
      proxy = "anytls, " + hostname + ", " + port + ", password=" +
              password;
      if (!scv.is_undef())
        proxy += ",skip-cert-verify=" + scv.get_str();
      if (!x.ServerName.empty())
        proxy += ",sni=" + x.ServerName;
      if (!x.AlpnList.empty())
        proxy += ",alpn=" + x.AlpnList.front();
      break;
    case ProxyType::WireGuard: {
      if (!wireGuardStructuredConfigIsSafe(x)) {
        supported = trace.reject(NodeReason::WireGuard);
        break;
      }
      const std::string section = randomStr(5);
      proxy = "wireguard, section-name=" + section;
      if (!x.TestUrl.empty())
        proxy += ", test-url=" + x.TestUrl;
      writeSurgeWireGuardSection(ini, x, section);
      break;
    }
    default:
      supported = false;
      break;
    }

    if (!supported) {
      generation_stats.unsupported_by_type[x.Type]++;
      continue;
    }

    if (!tfo.is_undef())
      proxy += ", tfo=" + tfo.get_str();
    if (!udp.is_undef() && x.Type != ProxyType::AnyTLS)
      proxy += ", udp-relay=" + udp.get_str();
    if (underlying_proxy != "")
      proxy += ", underlying-proxy=" + underlying_proxy;
    if (ext.nodelist) {
      output_nodelist->append(x.Remark);
      output_nodelist->append(" = ");
      output_nodelist->append(proxy);
      output_nodelist->append("\n");
    } else {
      ini.set("{NONAME}", x.Remark + " = " + proxy);
      if (!group_plan.entries().empty())
        nodelist.emplace_back(x);
    }
    used_remarks.emplace(x.Remark);
    generation_stats.emitted_nodes++;
    if (x.Type == ProxyType::VMess && tlssecure)
      group_plan.recordTls13(trace, ext.tls13, x.TLS13);
    if (trace) {
      trace.option(NodeField::Tfo, ext.tfo, x.TCPFastOpen);
      trace.option(NodeField::Udp, ext.udp, x.UDP, x.Type != ProxyType::AnyTLS);
      trace.option(NodeField::Scv, ext.skip_cert_verify, x.AllowInsecure,
                   x.Type != ProxyType::Shadowsocks && x.Type != ProxyType::ShadowsocksR &&
                   x.Type != ProxyType::Snell && x.Type != ProxyType::WireGuard &&
                   (x.Type != ProxyType::VLESS || (x.PublicKey.empty() && x.TLSSecure)));
      if ((x.Type == ProxyType::AnyTLS && x.AlpnList.size() > 1) ||
          ((x.Type == ProxyType::TUIC || x.Type == ProxyType::Hysteria2) &&
           x.Alpn.find(',') != std::string::npos)) {
        trace.field(NodeField::Alpn, NodeFieldAction::Limited);
        trace.emit(NodeDecision::Approximate, NodeReason::LimitedAlpn);
      } else if (x.Type == ProxyType::Trojan && !transproto.empty() && transproto != "tcp") {
        trace.field(NodeField::Transport, NodeFieldAction::Omitted);
        trace.emit(NodeDecision::Approximate, NodeReason::TransportOmitted);
      } else if (x.Type == ProxyType::ShadowsocksR) {
        trace.emit(NodeDecision::Equivalent, NodeReason::External);
      } else {
        trace.emit();
      }
    }
  }

  if (ext.nodelist)
    return output_nodelist->release();

  ini.set_current_section("Proxy Group");
  ini.erase_section();
  size_t surfboard_test_url_fallbacks = 0;
  group_plan.validateNodeNames(used_remarks);
  for (const auto &entry : group_plan.entries()) {
    const auto &x = entry.config;
    const auto &projection = entry.projection;
    if (projection.action == subscription::GroupAction::Skip)
      continue;
    string_array filtered_nodelist;
    std::string group;
    if (projection.action == subscription::GroupAction::SSID) {
      // A provider-only group has no literal default for the SSID header.
      if (x.Proxies.empty())
        continue;
      group = std::string(projection.type) + ",default=" + x.Proxies[0] + ",";
      group += join(x.Proxies.begin() + 1, x.Proxies.end(), ",");
      ini.set("{NONAME}", x.Name + " = " + group); // insert order
      continue;
    }

    const auto &selectors = entry.selectors;
    const auto surge_remote_selector =
        policyPathSelectorForGroup(x, selectors, ext.surge_policy_paths);
    const auto surfboard_remote_selector =
        policyPathSelectorForGroup(x, selectors, ext.surfboard_policy_paths);
    const bool has_remote_selector =
        surfboard ? surfboard_remote_selector.resource != nullptr
                  : surge_remote_selector.resource != nullptr;
    for (const auto &selector : selectors)
      groupGenerate(selector, nodelist, filtered_nodelist, true, ext);

    // A policy-path supplies members at load time. Preserve the group when
    // local matching yields no nodes or only a built-in policy.
    const size_t local_count = filtered_nodelist.size();
    if (local_count == 0 && !has_remote_selector)
      filtered_nodelist.emplace_back("DIRECT");

    // In a structured document only the exact builtin tokens (including
    // the empty-group default) can denote actions. A group or a node named
    // "Direct" must remain a reference, even as the sole member.
    if (filtered_nodelist.size() == 1 && !has_remote_selector &&
        (!group_plan.structured() || filtered_nodelist.front() == "DIRECT" ||
         filtered_nodelist.front() == "REJECT")) {
      group = toLower(filtered_nodelist[0]);
      switch (hash_(group)) {
      case "direct"_hash:
      case "reject"_hash:
      case "reject-tinygif"_hash:
        ini.set("Proxy", "{NONAME}", x.Name + " = " + group);
        if (group_plan.tracing())
          group_plan.recordGroup(
              entry, local_count, 0,
              local_count == 0 ? subscription::GroupFallback::Direct
                               : subscription::GroupFallback::None,
              subscription::GroupForm::Builtin);
        continue;
      }
    }

    group = projection.type;
    if (!filtered_nodelist.empty())
      group += "," + join(filtered_nodelist, ",");
    if (has_remote_selector) {
      if (surfboard) {
        const SurfboardPolicyPathResource &resource =
            *surfboard_remote_selector.resource;
        group += ",policy-path=" + safePolicyPathUrl(resource.url);
        // Surfboard needs an explicit substring match around the filter.
        group += ",policy-regex-filter=\"" +
                 surfboardPolicyPattern(
                     surfboard_remote_selector.policy_pattern) +
                 "\"";
      } else {
        const SurgePolicyPathResource &resource =
            *surge_remote_selector.resource;
        group += ",policy-path=" + safePolicyPathUrl(resource.url);
        if (resource.has_update_interval)
          group += ",update-interval=" +
                   std::to_string(resource.update_interval);
        group += ",policy-regex-filter=\"" +
                 surge_remote_selector.policy_pattern + "\"";
      }
      generation_stats.remote_references_emitted++;
    }
    if (projection.probe) {
      std::string test_url = x.Url;
      // Surfboard only accepts HTTP test URLs; keep this compatibility fallback.
      if (surfboard && !test_url.empty() &&
          !startsWith(toLower(test_url), "http://")) {
        test_url = "http://www.gstatic.com/generate_204";
        surfboard_test_url_fallbacks++;
      }
      if (surfboard && !test_url.empty())
        group += ",url=" + test_url;
      else if (!surfboard)
        group += ",url=" + test_url;
      group += ",interval=" + std::to_string(x.Interval);
      if (x.Tolerance > 0 &&
          (!surfboard || x.Type == ProxyGroupType::URLTest))
        group += ",tolerance=" + std::to_string(x.Tolerance);
      if (x.Timeout > 0)
        group += ",timeout=" + std::to_string(x.Timeout);
      if (!surfboard && !x.Persistent.is_undef())
        group += ",persistent=" + x.Persistent.get_str();
      if (!surfboard && !x.EvaluateBeforeUse.is_undef())
        group += ",evaluate-before-use=" + x.EvaluateBeforeUse.get_str();
    }

    ini.set("{NONAME}", x.Name + " = " + group); // insert order
    if (group_plan.tracing())
      group_plan.recordGroup(entry, local_count, has_remote_selector ? 1 : 0);
  }

  if (surfboard_test_url_fallbacks) {
    writeLog(LOG_LEVEL_WARNING,
             "SURFBOARD_TEST_URL_NORMALIZED count=" +
                 std::to_string(surfboard_test_url_fallbacks) +
                 " fallback=http://www.gstatic.com/generate_204");
  }

  if (ext.enable_rule_generator)
    rulesetToSurgePlanned(ini, ruleset_content_array, surge_ver,
                          ext.overwrite_original_rules, ext.managed_config_prefix,
                          ext.rule_stats, max_output_bytes, group_plan.ruleOutcomes());

  return ini.to_string(max_output_bytes);
}
