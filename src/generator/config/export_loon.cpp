#include "subexport_internal.h"

#include <algorithm>
#include <optional>

#include "generator/config/planned_export.h"
#include "generator/config/planned_rules.h"
#include "utils/bitwise.h"
#include "utils/bounded_output.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/redact.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/urlencode.h"

using namespace subexport;

static bool loonProxyScalarIsSafe(const std::string &value) {
  return value.find_first_of(",\"\r\n") == std::string::npos;
}

static bool loonQuotedScalarIsSafe(const std::string &value) {
  // Loon documents double-quoted positional values, but does not document an
  // escaping convention. Reject ambiguous input instead of producing a node
  // whose credentials may be parsed differently by the client.
  return value.find_first_of("\\\"\r\n") == std::string::npos;
}

static bool loonPlainXrayTransportIsSafe(const Proxy &proxy) {
  return proxy.Edge.empty() && proxy.GRPCServiceName.empty() &&
         proxy.GRPCMode.empty() && proxy.QUICSecure.empty() &&
         proxy.QUICSecret.empty() && proxy.XrayLinkOptions.empty() &&
         proxy.UnderlyingProxy.empty() && !proxy.V2rayHttpUpgrade;
}

static bool loonSupportsBasicTransport(const Proxy &x) {
  if (x.TransferProtocol == "tcp")
    return true;
  return (x.TransferProtocol == "ws" || x.TransferProtocol == "http") &&
         loonProxyScalarIsSafe(x.Path) && loonProxyScalarIsSafe(x.Host);
}

static bool loonXrayTlsIsCompatible(const Proxy &x) {
  if ((x.TLSStr == "none" && x.TLSSecure) ||
      (x.TLSStr == "tls" && !x.TLSSecure) ||
      (!x.FakeType.empty() && x.FakeType != "none"))
    return false;
  if (!x.Fingerprint.empty() &&
      (!x.TLSSecure || !loonProxyScalarIsSafe(x.Fingerprint)))
    return false;
  return x.ServerName.empty() ||
         (x.TLSSecure && loonProxyScalarIsSafe(x.ServerName));
}

static bool loonSupportsVmess(const Proxy &x) {
  if (x.Port == 0 || x.EncryptMethod.empty() || x.UserId.empty() ||
      !loonProxyScalarIsSafe(x.Hostname) ||
      !loonProxyScalarIsSafe(x.EncryptMethod) ||
      !loonQuotedScalarIsSafe(x.UserId))
    return false;
  if (!loonPlainXrayTransportIsSafe(x) || !x.AlpnList.empty() ||
      !x.PacketEncoding.empty() || !x.TLS13.is_undef() || x.XUDP)
    return false;
  return (x.TLSStr.empty() || x.TLSStr == "none" || x.TLSStr == "tls") &&
         loonXrayTlsIsCompatible(x) && loonSupportsBasicTransport(x);
}

static bool loonSupportsVless(const Proxy &x, bool reality) {
  if (x.Port == 0 || x.UserId.empty() || !loonProxyScalarIsSafe(x.Hostname) ||
      !loonQuotedScalarIsSafe(x.UserId) || !loonPlainXrayTransportIsSafe(x) ||
      !x.AlpnList.empty())
    return false;
  if ((!x.Encryption.empty() && x.Encryption != "none") ||
      (!x.PacketEncoding.empty() && x.PacketEncoding != "none"))
    return false;
  if (!x.TLS13.is_undef() || x.XUDP || !loonXrayTlsIsCompatible(x))
    return false;
  if (reality)
    return x.TLSSecure && x.TransferProtocol == "tcp" &&
           x.Flow == "xtls-rprx-vision" && !x.PublicKey.empty() &&
           !x.ServerName.empty() && loonQuotedScalarIsSafe(x.PublicKey) &&
           loonProxyScalarIsSafe(x.ShortId);
  if (!x.TLSStr.empty() && x.TLSStr != "none" && x.TLSStr != "tls")
    return false;
  return x.Flow.empty() && x.PublicKey.empty() && x.ShortId.empty() &&
         loonSupportsBasicTransport(x);
}

static bool loonSupportsTrojan(const Proxy &x) {
  if (x.Port == 0 || x.Password.empty() || !x.TLSSecure ||
      !loonProxyScalarIsSafe(x.Hostname) ||
      !loonQuotedScalarIsSafe(x.Password) ||
      !loonPlainXrayTransportIsSafe(x) || !loonSupportsBasicTransport(x))
    return false;
  if (x.AlpnList.size() > 1 || !x.PublicKey.empty() || !x.ShortId.empty() ||
      !x.Flow.empty() || !x.PacketEncoding.empty() || !x.TLS13.is_undef() ||
      x.XUDP)
    return false;
  if ((!x.TLSStr.empty() && x.TLSStr != "tls") ||
      (!x.FakeType.empty() && x.FakeType != "none"))
    return false;
  return (x.ServerName.empty() || loonProxyScalarIsSafe(x.ServerName)) &&
         (x.Fingerprint.empty() || loonProxyScalarIsSafe(x.Fingerprint)) &&
         (x.AlpnList.empty() || loonProxyScalarIsSafe(x.AlpnList.front()));
}

static bool loonSupportsHysteria2(const Proxy &x, tribool scv, bool salamander) {
  if (x.Port == 0 || x.Password.empty() || !loonProxyScalarIsSafe(x.Hostname) ||
      !loonQuotedScalarIsSafe(x.Password) || !x.UpMbps.empty() ||
      !x.Ports.empty() || !x.Hysteria2ECH.empty() || !x.Alpn.empty() ||
      !x.AlpnList.empty() || !x.PublicKey.empty() || !x.OBFS.empty() ||
      !x.HysteriaHopInterval.empty() || !x.Hysteria2RealmUrl.empty() ||
      !x.Hysteria2GeckoMinPacketSize.empty() ||
      !x.Hysteria2GeckoMaxPacketSize.empty())
    return false;
  if (!x.ServerName.empty() && !loonProxyScalarIsSafe(x.ServerName))
    return false;
  if (!x.Fingerprint.empty() &&
      (!loonProxyScalarIsSafe(x.Fingerprint) || (!scv.is_undef() && scv.get())))
    return false;
  return (x.OBFSParam.empty() && x.OBFSPassword.empty()) ||
         (salamander && !x.OBFSPassword.empty() &&
          loonQuotedScalarIsSafe(x.OBFSPassword));
}

static bool appendLoonWireGuardPeers(const Proxy &x, std::string &proxy) {
  // Loon stores a single keepalive interval for the entire interface.
  const auto peers = wireGuardPeers(x);
  const uint16_t common_keepalive = peers.empty() ? 0 : peers.front().KeepAlive;
  if (std::any_of(peers.begin(), peers.end(),
                  [common_keepalive](const WireGuardPeer &peer) {
                    return peer.KeepAlive != common_keepalive;
                  }))
    return false;
  if (common_keepalive > 0)
    proxy += ", keepalive=" + std::to_string(common_keepalive);
  proxy += ", peers=[";
  for (size_t peer_index = 0; peer_index < peers.size(); ++peer_index) {
    if (peer_index > 0)
      proxy += ",";
    proxy += "{" + generateLoonWireGuardPeer(peers[peer_index]) + "}";
  }
  proxy += "]";
  return true;
}

static void collectLoonSectionNames(INIReader &ini, const std::string &section,
                                    std::unordered_set<std::string> &names) {
  string_multimap items;
  ini.set_current_section(section);
  ini.get_items(items);
  for (const auto &[name, value] : items) {
    (void)value;
    std::string normalized = trimWhitespace(name, true, true);
    if (!normalized.empty() && normalized != "{NONAME}")
      names.emplace(std::move(normalized));
  }
}

static std::string reserveLoonAlias(std::unordered_set<std::string> &used,
                                    const std::string &base,
                                    const std::string &fallback) {
  std::string normalized = truncateUtf8(base, 64);
  if (normalized.empty())
    normalized = fallback;
  if (used.insert(normalized).second)
    return normalized;
  int suffix_index = 1;
  while (true) {
    const std::string suffix = "_" + std::to_string(suffix_index++);
    const size_t max_base = 64 > suffix.size() ? 64 - suffix.size() : 0;
    const std::string candidate =
        truncateUtf8(normalized, max_base) + suffix;
    if (used.insert(candidate).second)
      return candidate;
  }
}

static std::vector<LoonRemoteProxyResource *>
loonResourcesForRule(const ParsedSelector &rule,
                     std::vector<LoonRemoteProxyResource> &remotes,
                     std::string &server_pattern) {
  std::vector<LoonRemoteProxyResource *> selected;
  selected.reserve(remotes.size());
  for (LoonRemoteProxyResource &remote : remotes)
    if (matchesRemoteSource(rule, remote.group_id, remote.source_tag))
      selected.emplace_back(&remote);

  server_pattern = rule.remarkPattern();
  if (server_pattern.empty())
    server_pattern = ".*";
  return selected;
}

static void appendLoonRemoteProxies(
    INIReader &ini, std::vector<Proxy> &nodes,
    const ProxyGroupConfigs &extra_proxy_group, extra_settings &ext,
    std::unordered_set<std::string> &used_aliases) {
  collectLoonSectionNames(ini, "Remote Proxy", used_aliases);
  collectLoonSectionNames(ini, "Remote Filter", used_aliases);
  collectLoonSectionNames(ini, "Proxy", used_aliases);
  collectLoonSectionNames(ini, "Proxy Group", used_aliases);
  for (const ProxyGroupConfig &group : extra_proxy_group)
    used_aliases.emplace(group.Name);
  for (const Proxy &node : nodes)
    used_aliases.emplace(node.Remark);

  ini.set_current_section("Remote Proxy");
  for (LoonRemoteProxyResource &remote : ext.loon_remote_proxies) {
    const std::string final_name = reserveLoonAlias(
        used_aliases, remote.resource_name, "SubConverter_Remote");
    if (final_name != remote.resource_name) {
      remote.resource_name = final_name;
      writeLog(LOG_LEVEL_INFO, "LOON_REMOTE_PROXY_RENAMED group_id=" +
                                   std::to_string(remote.group_id));
    }
    ini.set(remote.resource_name,
            replaceAllDistinct(remote.url, ",", "%2C"));
  }
}

std::string proxyToLoon(std::vector<Proxy> &nodes, const std::string &base_conf,
                        std::vector<RulesetContent> &ruleset_content_array,
                        const ProxyGroupConfigs &extra_proxy_group,
                        extra_settings &ext, size_t max_output_bytes) {
  const subscription::GroupPlan group_plan(extra_proxy_group,
                                           subscription::TargetKind::Loon);
  return generateLoonConfig(nodes, base_conf, ruleset_content_array, group_plan,
                            ext, max_output_bytes);
}

std::string generateLoonConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes) {
  INIReader ini;
  std::optional<BoundedOutputSink> output_nodelist;
  if (ext.nodelist)
    output_nodelist.emplace(max_output_bytes);
  GroupNodes nodelist;
  TargetGenerationStats &generation_stats = ext.target_generation_stats;
  generation_stats = TargetGenerationStats{};
  generation_stats.input_nodes = nodes.size();
  TargetGenerationStatsMirror generation_stats_mirror(
      generation_stats, ext.loon_generation_stats);

  RemarkSet used_remarks;
  used_remarks.reserve(nodes.size());

  ini.store_any_line = true;
  ini.add_direct_save_section("Plugin");
  if (ini.parse(base_conf) != INIREADER_EXCEPTION_NONE && !ext.nodelist) {
    writeLog(LOG_LEVEL_ERROR, "LOON_BASE_CONFIG_PARSE_FAILED detail=" +
                    summarizeSensitiveTextForLog(ini.get_last_error()));
    return "";
  }

  // Remote resources and filters share the namespace of local proxies and
  // groups. Reserve their aliases before replacing the template sections.
  std::unordered_set<std::string> used_remote_aliases;
  if (!ext.nodelist)
    appendLoonRemoteProxies(ini, nodes, group_plan.configs(), ext,
                            used_remote_aliases);

  ini.set_current_section("Proxy");
  ini.erase_section();

  for (Proxy &x : nodes) {
    const auto trace = group_plan.node(nodes, x);
    // Check the raw name before prepareRemark quotes names containing commas.
    if (!loonQuotedScalarIsSafe(x.Remark)) {
      trace.reject(NodeReason::Name);
      generation_stats.unsupported_by_type[x.Type]++;
      continue;
    }
    prepareRemark(x, used_remarks, ext.append_proxy_type);

    std::string &hostname = x.Hostname, &username = x.Username,
                &password = x.Password, &method = x.EncryptMethod,
                &plugin = x.Plugin, &pluginopts = x.PluginOption,
                &id = x.UserId, &transproto = x.TransferProtocol,
                &host = x.Host, &path = x.Path, &protocol = x.Protocol,
                &protoparam = x.ProtocolParam, &obfs = x.OBFS,
                &obfsparam = x.OBFSParam, pk = x.PublicKey,
                shortId = x.ShortId, sni = x.ServerName;
    std::string port = std::to_string(x.Port), aid = std::to_string(x.AlterId);
    bool &tlssecure = x.TLSSecure;

    const auto scv = resolveNodeOption(ext.skip_cert_verify, x.AllowInsecure);
    const auto udp = resolveNodeOption(ext.udp, x.UDP);
    const auto tfo = resolveNodeOption(ext.tfo, x.TCPFastOpen);
    std::string proxy;

    switch (x.Type) {
    case ProxyType::Shadowsocks:
      proxy = "Shadowsocks," + hostname + "," + port + "," + method + ",\"" +
              password + "\"";
      if (plugin == "simple-obfs" || plugin == "obfs-local") {
        if (!pluginopts.empty())
          proxy += "," + replaceAllDistinct(
                             replaceAllDistinct(pluginopts, ";obfs-host=", ","),
                             "obfs=", "");
      } else if (!plugin.empty()) {
        trace.reject(NodeReason::Plugin);
        generation_stats.unsupported_by_type[x.Type]++;
        continue;
      }
      break;
    case ProxyType::VMess:
      if (!loonSupportsVmess(x)) {
        trace.reject(NodeReason::Options);
        generation_stats.unsupported_by_type[x.Type]++;
        continue;
      }
      proxy = "vmess," + hostname + "," + port + "," + method + ",\"" + id +
              "\",transport=" + transproto + ",alterId=" + aid;
      if (transproto == "ws" || transproto == "http")
        proxy += ",path=" + path + ",host=" + host;
      proxy += ",over-tls=" + std::string(tlssecure ? "true" : "false");
      if (tlssecure && !sni.empty())
        proxy += ",sni=" + sni;
      if (tlssecure && !x.Fingerprint.empty())
        proxy += ",tls-profile=" + x.Fingerprint;
      if (!scv.is_undef())
        proxy +=
            ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      break;
    case ProxyType::VLESS: {
      const bool reality = x.TLSStr == "reality";
      if (!loonSupportsVless(x, reality)) {
        trace.reject(NodeReason::Options);
        generation_stats.unsupported_by_type[x.Type]++;
        continue;
      }
      if (reality) {
        proxy = "VLESS," + hostname + "," + port + ",\"" + id +
                "\",transport=tcp,flow=xtls-rprx-vision,public-key=\"" + pk + "\"";
        if (!shortId.empty())
          proxy += ",short-id=" + shortId;
        proxy += ",over-tls=true,sni=" + sni;
      } else {
        proxy = "VLESS," + hostname + "," + port + ",\"" + id +
                "\",transport=" + transproto;
        if (transproto == "ws" || transproto == "http")
          proxy += ",path=" + path + ",host=" + host;
        proxy += ",over-tls=" + std::string(tlssecure ? "true" : "false");
        if (tlssecure && !sni.empty())
          proxy += ",sni=" + sni;
      }
      if (tlssecure && !x.Fingerprint.empty())
        proxy += ",tls-profile=" + x.Fingerprint;
      if (!scv.is_undef())
        proxy +=
            ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      break;
    }
    case ProxyType::ShadowsocksR:
      proxy = "ShadowsocksR," + hostname + "," + port + "," + method + ",\"" +
              password + "\",protocol=" + protocol +
              ",protocol-param=" + protoparam + ",obfs=" + obfs +
              ",obfs-param=" + obfsparam;
      break;
    case ProxyType::HTTP:
      proxy = "http," + hostname + "," + port + "," + username + ",\"" +
              password + "\"";
      break;
    case ProxyType::HTTPS:
      proxy = "https," + hostname + "," + port + "," + username + ",\"" +
              password + "\"";
      if (!host.empty())
        proxy += ",tls-name=" + host;
      if (!scv.is_undef())
        proxy +=
            ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      break;
    case ProxyType::Trojan:
      if (!loonSupportsTrojan(x)) {
        trace.reject(NodeReason::Options);
        generation_stats.unsupported_by_type[x.Type]++;
        continue;
      }
      proxy = "trojan," + hostname + "," + port + ",\"" + password + "\"";
      if (transproto == "ws" || transproto == "http")
        proxy += ",transport=" + transproto + ",path=" + path + ",host=" + host;
      if (!x.AlpnList.empty())
        proxy += ",alpn=" + x.AlpnList.front();
      if (!sni.empty())
        proxy += ",sni=" + sni;
      if (!x.Fingerprint.empty())
        proxy += ",tls-profile=" + x.Fingerprint;
      if (!scv.is_undef())
        proxy +=
            ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      break;
    case ProxyType::AnyTLS:
      if (x.Port == 0 || password.empty() || !loonProxyScalarIsSafe(hostname) ||
          !loonQuotedScalarIsSafe(password) || !x.AlpnList.empty() ||
          !x.UnderlyingProxy.empty() || x.IdleSessionCheckInterval != 30 ||
          x.IdleSessionTimeout != 30 || x.MinIdleSession != 0 ||
          !x.TLS13.is_undef() ||
          (!x.SNI.empty() && x.SNI != sni) ||
          (!sni.empty() && !loonProxyScalarIsSafe(sni)) ||
          (!x.Fingerprint.empty() && !loonProxyScalarIsSafe(x.Fingerprint))) {
        trace.reject(password.empty() ? NodeReason::Missing : NodeReason::Options);
        generation_stats.unsupported_by_type[x.Type]++;
        continue;
      }
      proxy = "AnyTLS," + hostname + "," + port + ",\"" + password + "\"";
      if (!sni.empty())
        proxy += ",sni=" + sni;
      if (!x.Fingerprint.empty())
        proxy += ",tls-profile=" + x.Fingerprint;
      if (!scv.is_undef())
        proxy +=
            ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      proxy += ",block-quic=false";
      break;
    case ProxyType::SOCKS5:
      proxy = "socks5," + hostname + "," + port;
      if (!username.empty() && !password.empty())
        proxy += "," + username + ",\"" + password + "\"";
      proxy += ",over-tls=" + std::string(tlssecure ? "true" : "false");
      if (tlssecure) {
        if (!host.empty())
          proxy += ",tls-name=" + host;
        if (!scv.is_undef())
          proxy +=
              ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      }
      break;
    case ProxyType::WireGuard:
      if (!wireGuardStructuredConfigIsSafe(x)) {
        trace.reject(NodeReason::WireGuard);
        generation_stats.unsupported_by_type[x.Type]++;
        continue;
      }
      proxy = "wireguard";
      for (const std::string &address : wireGuardLocalAddresses(x)) {
        const std::string bare = wireGuardAddressWithoutPrefix(address);
        if (isIPv4(bare))
          proxy += ", interface-ip=" + bare;
        else if (isIPv6(bare))
          proxy += ", interface-ipV6=" + bare;
      }
      proxy += ", private-key=\"" + x.PrivateKey + "\"";
      for (const auto &y : x.DnsServers) {
        if (isIPv4(y))
          proxy += ", dns=" + y;
        else if (isIPv6(y))
          proxy += ", dnsV6=" + y;
      }
      if (x.Mtu > 0)
        proxy += ", mtu=" + std::to_string(x.Mtu);
      if (!appendLoonWireGuardPeers(x, proxy)) {
        trace.reject(NodeReason::Keepalive);
        generation_stats.unsupported_by_type[x.Type]++;
        continue;
      }
      break;
    case ProxyType::Hysteria2: {
      const bool salamander = x.OBFSParam == "salamander";
      int download_bandwidth = 0;
      if (!loonSupportsHysteria2(x, scv, salamander) ||
          (!x.DownMbps.empty() &&
           (!parseMbpsValue(x.DownMbps, download_bandwidth) ||
            download_bandwidth <= 0))) {
        trace.reject(NodeReason::Options);
        generation_stats.unsupported_by_type[x.Type]++;
        continue;
      }
      proxy = "Hysteria2," + hostname + "," + port + ",\"" + password + "\"";
      if (!x.ServerName.empty()) {
        proxy += ",sni=" + x.ServerName;
      }
      if (!x.Fingerprint.empty())
        proxy += ",tls-cert-sha256=" + x.Fingerprint;
      if (!x.DownMbps.empty())
        proxy += ",download-bandwidth=" + std::to_string(download_bandwidth);
      if (salamander)
        proxy += ",salamander-password=\"" + x.OBFSPassword + "\"";
      if (!scv.is_undef())
        proxy +=
            ",skip-cert-verify=" + std::string(scv.get() ? "true" : "false");
      break;
    }
    default:
      generation_stats.unsupported_by_type[x.Type]++;
      continue;
    }

    if (!tfo.is_undef())
      proxy += ",fast-open=" + std::string(tfo.get() ? "true" : "false");
    if (!udp.is_undef())
      proxy += ",udp=" + std::string(udp.get() ? "true" : "false");

    if (ext.nodelist) {
      output_nodelist->append(x.Remark);
      output_nodelist->append(" = ");
      output_nodelist->append(proxy);
      output_nodelist->append("\n");
    } else {
      ini.set("{NONAME}", x.Remark + " = " + proxy);
      if (!group_plan.entries().empty())
        nodelist.emplace_back(x);
      used_remarks.emplace(x.Remark);
    }
    generation_stats.emitted_nodes++;
    if (trace) {
      trace.option(NodeField::Tfo, ext.tfo, x.TCPFastOpen);
      trace.option(NodeField::Udp, ext.udp, x.UDP);
      trace.option(NodeField::Scv, ext.skip_cert_verify, x.AllowInsecure,
                   x.Type == ProxyType::VMess || x.Type == ProxyType::VLESS ||
                   x.Type == ProxyType::HTTPS || x.Type == ProxyType::Trojan ||
                   x.Type == ProxyType::AnyTLS || x.Type == ProxyType::Hysteria2 ||
                   (x.Type == ProxyType::SOCKS5 && tlssecure));
      trace.emit();
    }
  }

  if (ext.nodelist)
    return output_nodelist->release();

  string_multimap original_groups;
  ini.set_current_section("Proxy Group");
  ini.get_items(original_groups);
  ini.erase_section();

  size_t loon_group_index = 0;
  size_t generated_remote_filters = 0;
  group_plan.validateNodeNames(used_remarks);
  for (const auto &entry : group_plan.entries()) {
    const size_t current_group_index = ++loon_group_index;
    const auto &x = entry.config;
    const auto &projection = entry.projection;
    if (projection.action == subscription::GroupAction::Skip)
      continue;
    string_array filtered_nodelist;
    std::string group = projection.type;
    if (projection.action == subscription::GroupAction::SSID) {
      if (x.Proxies.size() < 2)
        continue;
      group += ",default=" + x.Proxies[0] + ",";
      group += join(x.Proxies.begin() + 1, x.Proxies.end(), ",");
      ini.set("{NONAME}", x.Name + " = " + group); // insert order
      continue;
    }

    const auto selectors = entry.selectors();
    for (const auto &selector : selectors)
      groupGenerate(selector, nodelist, filtered_nodelist, true, ext);

    // A literal [] member can already refer to a remote. Count the selected
    // resource once even when its name need not be appended to the group.
    const size_t local_count = filtered_nodelist.size();
    std::unordered_set<std::string> selected_remotes;
    auto add_remote_member = [&](const std::string &member) {
      if (!selected_remotes.insert(member).second)
        return;
      const auto end = filtered_nodelist.begin() + local_count;
      if (std::find(filtered_nodelist.begin(), end, member) == end)
        filtered_nodelist.emplace_back(member);
    };

    for (const std::string &provider : x.UsingProvider) {
      // A group name can force the first resource to inherit another
      // resource's selection name. Prefer the subscription identities.
      bool matched = false;
      for (const auto &remote : ext.loon_remote_proxies) {
        if (provider == remote.requested_name || provider == remote.selection_name) {
          add_remote_member(remote.resource_name);
          matched = true;
        }
      }
      if (!matched) {
        for (const auto &remote : ext.loon_remote_proxies)
          if (provider == remote.resource_name)
            add_remote_member(remote.resource_name);
      }
    }

    size_t remote_rule_index = 0;
    for (const auto &rule : selectors) {
      if (rule.isRemoteLiteral())
        continue;
      {
        const std::string normalized_rule = toLower(rule.original);
        if (startsWith(normalized_rule, "http://") ||
            startsWith(normalized_rule, "https://"))
          continue;
      }
      std::string server_pattern;
      std::vector<LoonRemoteProxyResource *> selected =
          loonResourcesForRule(rule, ext.loon_remote_proxies, server_pattern);
      if (selected.empty())
        continue;
      // An unrestricted match can reference resources directly. Only a
      // narrower server pattern needs a separate Remote Filter alias.
      if (server_pattern == ".*") {
        for (const LoonRemoteProxyResource *remote : selected)
          add_remote_member(remote->resource_name);
        continue;
      }

      const std::string filter_name = reserveLoonAlias(
          used_remote_aliases,
          "SubConverter_Filter_" + std::to_string(current_group_index) +
              "_" + std::to_string(++remote_rule_index),
          "SubConverter_Filter");
      string_array resource_names;
      resource_names.reserve(selected.size());
      for (const LoonRemoteProxyResource *remote : selected)
        resource_names.emplace_back(remote->resource_name);
      ini.set("Remote Filter", filter_name,
              "NameRegex," + join(resource_names, ",") +
                  ",FilterKey=\"" + server_pattern + "\"");
      generated_remote_filters++;
      add_remote_member(filter_name);
    }

    generation_stats.remote_references_emitted += selected_remotes.size();
    const bool direct = filtered_nodelist.empty();
    if (direct)
      filtered_nodelist.emplace_back("DIRECT");

    // Reuse the template's trailing icon after rebuilding the member list.
    auto iter = std::find_if(original_groups.begin(), original_groups.end(),
                             [&](const string_multimap::value_type &n) {
                               return trim(n.first) == x.Name;
                             });

    if (iter != original_groups.end()) {
      string_array vArray = split(iter->second, ",");
      if (vArray.size() > 1) {
        if (trim(vArray[vArray.size() - 1]).find("img-url") == 0)
          filtered_nodelist.emplace_back(trim(vArray[vArray.size() - 1]));
      }
    }

    group += ",";
    group += join(filtered_nodelist, ",");
    if (projection.probe) {
      group += ",url=" + x.Url + ",interval=" + std::to_string(x.Interval);
      if (x.Type == ProxyGroupType::LoadBalance) {
        group += ",algorithm=" +
                 std::string(x.Strategy == BalanceStrategy::RoundRobin
                                 ? "round-robin"
                                 : "pcc");
        if (x.Timeout > 0)
          group += ",max-timeout=" + std::to_string(x.Timeout);
      }
      if (x.Type == ProxyGroupType::URLTest) {
        if (x.Tolerance > 0)
          group += ",tolerance=" + std::to_string(x.Tolerance);
      }
      if (x.Type == ProxyGroupType::Fallback)
        group += ",max-timeout=" + std::to_string(x.Timeout);
    }

    ini.set("{NONAME}", x.Name + " = " + group); // insert order
    if (group_plan.tracing())
      group_plan.recordGroup(entry, local_count, selected_remotes.size(),
                             direct ? subscription::GroupFallback::Direct
                                    : subscription::GroupFallback::None);
  }

  if (!ext.loon_remote_proxies.empty()) {
    writeLog(LOG_LEVEL_INFO,
             "LOON_REMOTE_FILTERS_GENERATED resources=" +
                 std::to_string(ext.loon_remote_proxies.size()) +
                 " filters=" + std::to_string(generated_remote_filters) +
                 " references=" +
                 std::to_string(generation_stats.remote_references_emitted));
  }

  if (ext.enable_rule_generator)
    rulesetToSurgePlanned(ini, ruleset_content_array, -4, ext.overwrite_original_rules,
                          ext.managed_config_prefix, ext.rule_stats, max_output_bytes,
                          group_plan.ruleOutcomes());

  return ini.to_string(max_output_bytes);
}
