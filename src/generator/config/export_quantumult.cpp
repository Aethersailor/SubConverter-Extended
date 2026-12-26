#include "subexport_internal.h"

#include <algorithm>
#include <cctype>

#include "generator/config/planned_export.h"
#include "generator/config/planned_rules.h"
#include "utils/bitwise.h"
#include "utils/bounded_output.h"
#include "utils/base64/base64.h"
#include "utils/logger.h"
#include "utils/redact.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/urlencode.h"

using namespace subexport;

static bool quanxProxyScalarIsSafe(const std::string &value) {
  if (value.empty())
    return true;
  if (trim(value) != value)
    return false;
  for (const unsigned char character : value) {
    if (character == ',' || character < 0x20 || character == 0x7f)
      return false;
  }
  return true;
}

static bool quanxPlainXrayTransportIsSafe(const Proxy &proxy) {
  return proxy.Edge.empty() && proxy.GRPCServiceName.empty() &&
         proxy.GRPCMode.empty() && proxy.QUICSecure.empty() &&
         proxy.QUICSecret.empty() && proxy.XrayLinkOptions.empty() &&
         proxy.UnderlyingProxy.empty() && !proxy.V2rayHttpUpgrade;
}

static bool appendQuanXRealityFields(const Proxy &proxy,
                                     std::string &output) {
  if (!realityPublicKeyIsValid(proxy.PublicKey) ||
      !realityShortIdIsValid(proxy.ShortId))
    return false;
  output += ", reality-base64-pubkey=" + proxy.PublicKey;
  if (!proxy.ShortId.empty())
    output += ", reality-hex-shortid=" + proxy.ShortId;
  return true;
}

static bool quanxTlsAlpnHex(const std::vector<String> &alpn_list,
                            std::string &output) {
  static constexpr char hex_digits[] = "0123456789abcdef";
  output.clear();
  size_t encoded_bytes = 0;
  for (const std::string &alpn : alpn_list) {
    if (alpn.empty() || alpn.size() > 255 ||
        encoded_bytes > 65535 - alpn.size() - 1)
      return false;
    const unsigned char length = static_cast<unsigned char>(alpn.size());
    output += hex_digits[length >> 4];
    output += hex_digits[length & 0x0f];
    for (const unsigned char byte : alpn) {
      output += hex_digits[byte >> 4];
      output += hex_digits[byte & 0x0f];
    }
    encoded_bytes += alpn.size() + 1;
  }
  return true;
}

static bool appendQuanXXrayTransport(const Proxy &proxy, bool reality,
                                     bool tls_active, std::string &output) {
  const std::string &transport = proxy.TransferProtocol;
  const bool fake_http = proxy.FakeType == "http";
  if (transport == "tcp") {
    if (fake_http) {
      if (tls_active || !quanxProxyScalarIsSafe(proxy.Host) ||
          !quanxProxyScalarIsSafe(proxy.Path))
        return false;
      output += ", obfs=http";
      if (!proxy.Host.empty())
        output += ", obfs-host=" + proxy.Host;
      if (!proxy.Path.empty())
        output += ", obfs-uri=" + proxy.Path;
      return true;
    }
    if (!proxy.FakeType.empty() && proxy.FakeType != "none")
      return false;
    if (!tls_active)
      return true;
    if (reality && proxy.ServerName.empty())
      return false;
    if (!quanxProxyScalarIsSafe(proxy.ServerName))
      return false;
    output += ", obfs=over-tls";
    if (!proxy.ServerName.empty())
      output += ", obfs-host=" + proxy.ServerName;
    return true;
  }

  if (transport != "ws" ||
      (!proxy.FakeType.empty() && proxy.FakeType != "none") ||
      !quanxProxyScalarIsSafe(proxy.Host) ||
      !quanxProxyScalarIsSafe(proxy.Path))
    return false;

  if (tls_active) {
    const std::string http_host =
        proxy.Host.empty() ? proxy.Hostname : proxy.Host;
    const std::string tls_host =
        proxy.ServerName.empty() ? proxy.Hostname : proxy.ServerName;
    if (!quanxProxyScalarIsSafe(http_host) ||
        !quanxProxyScalarIsSafe(tls_host) ||
        toLower(http_host) != toLower(tls_host))
      return false;
    output += ", obfs=wss";
    if (!http_host.empty())
      output += ", obfs-host=" + http_host;
  } else {
    output += ", obfs=ws";
    if (!proxy.Host.empty())
      output += ", obfs-host=" + proxy.Host;
  }
  if (!proxy.Path.empty())
    output += ", obfs-uri=" + proxy.Path;
  return true;
}

static void recordQuanGroup(const subscription::ExportPlan &group_plan,
                            const subscription::PlannedGroup &entry,
                            size_t local_count, size_t remote_count,
                            const std::string &type) {
  if (!group_plan.tracing())
    return;
  const bool direct = local_count == 0 && remote_count == 0;
  group_plan.recordGroup(entry, local_count, remote_count,
                         direct ? subscription::GroupFallback::Direct
                                : subscription::GroupFallback::None,
                         type == entry.projection.type
                             ? subscription::GroupForm::Planned
                             : subscription::GroupForm::Static);
}

std::string proxyToQuan(std::vector<Proxy> &nodes, const std::string &base_conf,
                        std::vector<RulesetContent> &ruleset_content_array,
                        const ProxyGroupConfigs &extra_proxy_group,
                        extra_settings &ext, size_t max_output_bytes) {
  const subscription::GroupPlan group_plan(extra_proxy_group,
                                           subscription::TargetKind::Quan);
  return generateQuanConfig(nodes, base_conf, ruleset_content_array, group_plan,
                            ext, max_output_bytes);
}

static void populateQuanConfig(
    std::vector<Proxy> &nodes, INIReader &ini,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes);

std::string generateQuanConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes) {
  ext.target_generation_stats = TargetGenerationStats{};
  ext.target_generation_stats.input_nodes = nodes.size();
  INIReader ini;
  ini.store_any_line = true;
  if (!ext.nodelist && ini.parse(base_conf) != 0) {
    writeLog(LOG_LEVEL_ERROR, "QUANTUMULT_BASE_CONFIG_PARSE_FAILED detail=" +
                    summarizeSensitiveTextForLog(ini.get_last_error()));
    return "";
  }

  populateQuanConfig(nodes, ini, ruleset_content_array, group_plan, ext,
                     max_output_bytes);

  if (ext.nodelist) {
    string_array allnodes;
    ini.get_all("SERVER", "{NONAME}", allnodes);
    Base64OutputSink encoded(max_output_bytes);
    for (size_t index = 0; index < allnodes.size(); ++index) {
      if (index != 0)
        encoded.append("\n");
      encoded.append(allnodes[index]);
    }
    return encoded.release();
  }
  return ini.to_string(max_output_bytes);
}

void proxyToQuan(std::vector<Proxy> &nodes, INIReader &ini,
                 std::vector<RulesetContent> &ruleset_content_array,
                 const ProxyGroupConfigs &extra_proxy_group,
                 extra_settings &ext, size_t max_output_bytes) {
  const subscription::GroupPlan group_plan(extra_proxy_group,
                                           subscription::TargetKind::Quan);
  populateQuanConfig(nodes, ini, ruleset_content_array, group_plan, ext,
                     max_output_bytes);
}

static void populateQuanConfig(
    std::vector<Proxy> &nodes, INIReader &ini,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes) {
  TargetGenerationStats &generation_stats = ext.target_generation_stats;
  generation_stats = TargetGenerationStats{};
  generation_stats.input_nodes = nodes.size();
  std::string proxyStr;
  GroupNodes nodelist;
  RemarkSet used_remarks;
  used_remarks.reserve(nodes.size());

  // In list mode SERVER holds individual share links. The caller Base64
  // encodes the entire list after joining them with newlines.
  ini.set_current_section("SERVER");
  ini.erase_section();
  for (Proxy &x : nodes) {
    const auto trace = group_plan.node(nodes, x);
    TracedNodeGenerationTracker generation_tracker(generation_stats, x.Type, trace);
    prepareRemark(x, used_remarks, ext.append_proxy_type);

    std::string &hostname = x.Hostname, &method = x.EncryptMethod,
                &password = x.Password, &id = x.UserId,
                &transproto = x.TransferProtocol, &host = x.Host,
                &path = x.Path, &edge = x.Edge, &protocol = x.Protocol,
                &protoparam = x.ProtocolParam, &obfs = x.OBFS,
                &obfsparam = x.OBFSParam, &plugin = x.Plugin,
                &pluginopts = x.PluginOption, &username = x.Username;
    std::string port = std::to_string(x.Port);
    bool &tlssecure = x.TLSSecure;
    const auto scv = resolveNodeOption(ext.skip_cert_verify, x.AllowInsecure);

    switch (x.Type) {
    case ProxyType::VMess:
      if (method == "auto")
        method = "chacha20-ietf-poly1305";
      proxyStr = x.Remark + " = vmess, " + hostname + ", " + port + ", " +
                 method + ", \"" + id + "\", group=" + x.Group;
      if (tlssecure) {
        proxyStr += ", over-tls=true, tls-host=" + host;
        // Quantumult's certificate flag inverts skip-cert-verify.
        if (!scv.is_undef())
          proxyStr += ", certificate=" + std::string(scv.get() ? "0" : "1");
      }
      if (transproto == "ws") {
        proxyStr += ", obfs=ws, obfs-path=\"" + path +
                    "\", obfs-header=\"Host: " + host;
        if (!edge.empty())
          proxyStr += "[Rr][Nn]Edge: " + edge;
        proxyStr += "\"";
      }

      if (ext.nodelist)
        proxyStr = "vmess://" + urlSafeBase64Encode(proxyStr);
      break;
    case ProxyType::ShadowsocksR:
      if (ext.nodelist) {
        proxyStr = shadowsocksRShareLink(x);
      } else {
        proxyStr = x.Remark + " = shadowsocksr, " + hostname + ", " + port +
                   ", " + method + ", \"" + password + "\", group=" + x.Group +
                   ", protocol=" + protocol + ", obfs=" + obfs;
        if (!protoparam.empty())
          proxyStr += ", protocol_param=" + protoparam;
        if (!obfsparam.empty())
          proxyStr += ", obfs_param=" + obfsparam;
      }
      break;
    case ProxyType::Shadowsocks:
      if (ext.nodelist) {
        proxyStr = shadowsocksShareLink(x, true);
      } else {
        proxyStr = x.Remark + " = shadowsocks, " + hostname + ", " + port +
                   ", " + method + ", \"" + password + "\", group=" + x.Group;
        if (plugin == "obfs-local" && !pluginopts.empty()) {
          proxyStr += ", " + replaceAllDistinct(pluginopts, ";", ", ");
        }
      }
      break;
    case ProxyType::HTTP:
    case ProxyType::HTTPS:
      proxyStr = x.Remark + " = http, upstream-proxy-address=" + hostname +
                 ", upstream-proxy-port=" + port + ", group=" + x.Group;
      if (!username.empty() && !password.empty())
        proxyStr +=
            ", upstream-proxy-auth=true, upstream-proxy-username=" + username +
            ", upstream-proxy-password=" + password;
      else
        proxyStr += ", upstream-proxy-auth=false";

      if (tlssecure) {
        proxyStr += ", over-tls=true";
        if (!host.empty())
          proxyStr += ", tls-host=" + host;
        if (!scv.is_undef())
          proxyStr += ", certificate=" + std::string(scv.get() ? "0" : "1");
      }

      if (ext.nodelist)
        proxyStr = "http://" + urlSafeBase64Encode(proxyStr);
      break;
    case ProxyType::SOCKS5:
      proxyStr = x.Remark + " = socks, upstream-proxy-address=" + hostname +
                 ", upstream-proxy-port=" + port + ", group=" + x.Group;
      if (!username.empty() && !password.empty())
        proxyStr +=
            ", upstream-proxy-auth=true, upstream-proxy-username=" + username +
            ", upstream-proxy-password=" + password;
      else
        proxyStr += ", upstream-proxy-auth=false";

      if (tlssecure) {
        proxyStr += ", over-tls=true";
        if (!host.empty())
          proxyStr += ", tls-host=" + host;
        if (!scv.is_undef())
          proxyStr += ", certificate=" + std::string(scv.get() ? "0" : "1");
      }

      if (ext.nodelist)
        proxyStr = "socks://" + urlSafeBase64Encode(proxyStr);
      break;
    default:
      continue;
    }

    ini.set("{NONAME}", proxyStr);
    used_remarks.emplace(x.Remark);
    if (!ext.nodelist && !group_plan.entries().empty())
      nodelist.emplace_back(x);
    if (trace && !ext.skip_cert_verify.is_undef()) {
      const bool has_certificate = tlssecure &&
          (x.Type == ProxyType::VMess || x.Type == ProxyType::HTTP ||
           x.Type == ProxyType::HTTPS || x.Type == ProxyType::SOCKS5);
      trace.field(NodeField::Scv, has_certificate ? NodeFieldAction::Translated
                                                 : NodeFieldAction::Unsupported);
    }
    if (x.Type == ProxyType::VMess && !transproto.empty() &&
        transproto != "ws" && transproto != "tcp") {
      trace.field(NodeField::Transport, NodeFieldAction::Omitted);
      generation_tracker.markEmitted(NodeDecision::Approximate, NodeReason::TransportOmitted);
    } else if (!ext.nodelist && x.Type == ProxyType::Shadowsocks &&
               !plugin.empty() && (plugin != "obfs-local" || pluginopts.empty())) {
      trace.field(NodeField::Plugin, NodeFieldAction::Omitted);
      generation_tracker.markEmitted(NodeDecision::Approximate, NodeReason::PluginOmitted);
    } else {
      generation_tracker.markEmitted();
    }
  }

  if (ext.nodelist)
    return;

  ini.set_current_section("POLICY");
  ini.erase_section();

  group_plan.validateNodeNames(used_remarks);
  for (const auto &entry : group_plan.entries()) {
    const auto &x = entry.config;
    const auto &projection = entry.projection;
    if (projection.action == subscription::GroupAction::Skip)
      continue;
    string_array filtered_nodelist;
    std::string type = projection.type;
    std::string singlegroup;
    std::string proxies;

    if (projection.action == subscription::GroupAction::SSID) {
      // SSID policies put the default and cellular choices in the header.
      // Wi-Fi mappings follow on separate lines in the same encoded record.
      if (x.Proxies.empty())
        continue;
      singlegroup = x.Name + " : " + type + " = " + x.Proxies[0];
      std::string content, celluar,
          celluar_matcher = R"(^(.*?),?celluar\s?=\s?(.*?)(,.*)$)", rem_a,
          rem_b;
      for (auto iter = x.Proxies.begin() + 1; iter != x.Proxies.end(); iter++) {
        if (!regExtract(*iter, celluar_matcher, {nullptr, &rem_a, &celluar, &rem_b})) {
          content += *iter + "\n";
          continue;
        }
        content += rem_a + rem_b + "\n";
      }
      if (!celluar.empty())
        singlegroup += ", celluar = " + celluar;
      singlegroup += "\n" + replaceAllDistinct(trimOf(content, ','), ",", "\n");
      ini.set("{NONAME}", base64Encode(singlegroup)); // insert order
      continue;
    }

    for (const auto &selector : entry.selectors)
      groupGenerate(selector, nodelist, filtered_nodelist, true, ext);

    const size_t local_count = filtered_nodelist.size();
    if (local_count == 0)
      filtered_nodelist.emplace_back("direct");

    if (filtered_nodelist.size() < 2) // force groups with 1 node to be static
      type = "static";

    proxies = join(filtered_nodelist, "\n");

    // A static policy repeats its first member as the initial selection.
    singlegroup = x.Name + " : " + type;
    if (type == "static")
      singlegroup += ", " + filtered_nodelist[0];
    singlegroup += "\n" + proxies + "\n";
    ini.set("{NONAME}", base64Encode(singlegroup));
    recordQuanGroup(group_plan, entry, local_count, 0, type);
  }

  if (ext.enable_rule_generator)
    rulesetToSurgePlanned(ini, ruleset_content_array, -2, ext.overwrite_original_rules, "",
                          ext.rule_stats, max_output_bytes, group_plan.ruleOutcomes());
}

static std::string escapeQuanXRegexLiteral(const std::string &value) {
  std::string escaped;
  escaped.reserve(value.size() * 2);
  for (char ch : value) {
    switch (ch) {
    case '\\':
    case '.':
    case '^':
    case '$':
    case '|':
    case '(':
    case ')':
    case '[':
    case ']':
    case '{':
    case '}':
    case '*':
    case '+':
    case '?':
      escaped.push_back('\\');
      break;
    default:
      break;
    }
    escaped.push_back(ch);
  }
  return escaped;
}

static std::string quanxResourceTagRegex(
    const std::vector<const QuanXServerRemote *> &resources) {
  string_array alternatives;
  alternatives.reserve(resources.size());
  for (const QuanXServerRemote *resource : resources)
    alternatives.emplace_back(escapeQuanXRegexLiteral(resource->resource_tag));
  if (alternatives.size() == 1)
    return "^" + alternatives.front() + "$";
  return "^(?:" + join(alternatives, "|") + ")$";
}

struct QuanXRemoteSelector {
  std::vector<const QuanXServerRemote *> resources;
  std::string server_pattern;
};

static QuanXRemoteSelector quanxRemoteSelectorForGroup(
    const ProxyGroupConfig &group, const GroupSelectors &selectors,
    const std::vector<QuanXServerRemote> &resources) {
  QuanXRemoteSelector selector;
  if (resources.empty())
    return selector;

  for (const QuanXServerRemote &resource : resources)
    selector.resources.emplace_back(&resource);

  if (!group.UsingProvider.empty()) {
    selector.resources.erase(
        std::remove_if(selector.resources.begin(), selector.resources.end(),
                       [&](const QuanXServerRemote *resource) {
                         return std::find(group.UsingProvider.begin(),
                                          group.UsingProvider.end(),
                                          resource->resource_tag) ==
                                    group.UsingProvider.end() &&
                                std::find(group.UsingProvider.begin(),
                                          group.UsingProvider.end(),
                                          resource->requested_resource_tag) ==
                                    group.UsingProvider.end() &&
                                std::find(group.UsingProvider.begin(),
                                          group.UsingProvider.end(),
                                          resource->selection_resource_tag) ==
                                    group.UsingProvider.end();
                       }),
        selector.resources.end());
    selector.server_pattern = ".*";
  }

  for (const auto &rule : selectors) {
    if (rule.isRemoteLiteral())
      continue;

    if (rule.isSource()) {
      std::erase_if(selector.resources, [&](const QuanXServerRemote *resource) {
        return !matchesRemoteSource(rule, resource->group_id, resource->source_tag);
      });
      selector.server_pattern = rule.pattern.empty() ? ".*" : rule.pattern;
    } else if (rule.kind == SelectorKind::Remark) {
      selector.server_pattern = rule.original;
    }
    break;
  }

  if (selector.server_pattern.empty())
    selector.resources.clear();
  return selector;
}

static std::string quanxRemoteTagFromLine(const std::string &line) {
  std::string trimmed = trimWhitespace(line, true, true);
  if (trimmed.empty() || startsWith(trimmed, ";") ||
      startsWith(trimmed, "#") || startsWith(trimmed, "//"))
    return "";
  for (std::string item : split(trimmed, ",")) {
    item = trimWhitespace(item, true, true);
    std::string lower = toLower(item);
    if (startsWith(lower, "tag="))
      return trimWhitespace(item.substr(4), true, true);
  }
  return "";
}

static void appendQuanXServerRemotes(INIReader &ini, extra_settings &ext) {
  if (ext.quanx_server_remotes.empty())
    return;

  std::unordered_set<std::string> used_tags;
  string_array existing_lines;
  ini.get_all("server_remote", "{NONAME}", existing_lines);
  for (const std::string &line : existing_lines) {
    std::string tag = quanxRemoteTagFromLine(line);
    if (!tag.empty())
      used_tags.emplace(std::move(tag));
  }

  ini.set_current_section("server_remote");
  for (QuanXServerRemote &remote : ext.quanx_server_remotes) {
    std::string base_tag = remote.resource_tag;
    std::string candidate = base_tag;
    int suffix_index = 1;
    while (!used_tags.insert(candidate).second) {
      const std::string suffix = "_" + std::to_string(suffix_index++);
      const size_t max_base = 64 > suffix.size() ? 64 - suffix.size() : 0;
      candidate = truncateUtf8(base_tag, max_base) + suffix;
    }
    if (candidate != remote.resource_tag) {
      remote.resource_tag = candidate;
      writeLog(LOG_LEVEL_INFO,
               "QUANX_REMOTE_TAG_RENAMED group_id=" +
                   std::to_string(remote.group_id));
    }

    std::string safe_url = replaceAllDistinct(remote.url, ",", "%2C");
    std::string line = safe_url + ", tag=" + remote.resource_tag;
    if (remote.has_update_interval) {
      const int interval =
          remote.update_interval == 0 ? -1 : remote.update_interval;
      line += ", update-interval=" + std::to_string(interval);
    }
    line += ", enabled=true";
    ini.set("{NONAME}", std::move(line));
  }
}

std::string proxyToQuanX(std::vector<Proxy> &nodes,
                         const std::string &base_conf,
                         std::vector<RulesetContent> &ruleset_content_array,
                         const ProxyGroupConfigs &extra_proxy_group,
                         extra_settings &ext, size_t max_output_bytes) {
  const subscription::GroupPlan group_plan(extra_proxy_group,
                                           subscription::TargetKind::QuanX);
  return generateQuanXConfig(nodes, base_conf, ruleset_content_array,
                             group_plan, ext, max_output_bytes);
}

static void populateQuanXConfig(
    std::vector<Proxy> &nodes, INIReader &ini,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes);

std::string generateQuanXConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes) {
  ext.target_generation_stats = TargetGenerationStats{};
  ext.target_generation_stats.input_nodes = nodes.size();
  INIReader ini;
  ini.store_any_line = true;
  ini.add_direct_save_section("general");
  ini.add_direct_save_section("dns");
  ini.add_direct_save_section("rewrite_remote");
  ini.add_direct_save_section("rewrite_local");
  ini.add_direct_save_section("task_local");
  ini.add_direct_save_section("mitm");
  ini.add_direct_save_section("server_remote");
  if (!ext.nodelist && ini.parse(base_conf) != 0) {
    writeLog(LOG_LEVEL_ERROR, "QUANTUMULT_X_BASE_CONFIG_PARSE_FAILED detail=" +
                    summarizeSensitiveTextForLog(ini.get_last_error()));
    return "";
  }

  if (!ext.nodelist)
    appendQuanXServerRemotes(ini, ext);
  populateQuanXConfig(nodes, ini, ruleset_content_array, group_plan, ext,
                      max_output_bytes);
  if (!ext.nodelist)
    ext.target_generation_stats.remote_references_emitted =
        ext.quanx_server_remotes.size();

  if (ext.nodelist) {
    string_array allnodes;
    ini.get_all("server_local", "{NONAME}", allnodes);
    BoundedOutputSink all_links(max_output_bytes);
    for (size_t index = 0; index < allnodes.size(); ++index) {
      if (index != 0)
        all_links.append("\n");
      all_links.append(allnodes[index]);
    }
    return all_links.release();
  }
  return ini.to_string(max_output_bytes);
}

static bool quanxSupportsPlainXrayOptions(const Proxy &x) {
  return quanxPlainXrayTransportIsSafe(x) && x.Flow.empty() &&
         x.Encryption.empty() &&
         (x.PacketEncoding.empty() || x.PacketEncoding == "none");
}

static bool quanxSupportsVmessOrVlessTls(const Proxy &x, bool reality) {
  if (!x.TLSStr.empty() && x.TLSStr != "none" && x.TLSStr != "tls" &&
      x.TLSStr != "reality")
    return false;
  if (x.TLSStr == "none" && x.TLSSecure)
    return false;
  return x.ShortId.empty() || reality;
}

static bool appendQuanXV2rayPlugin(Proxy &x, tribool tls13,
                                    std::string &proxyStr) {
  std::string &plugin = x.Plugin, &pluginopts = x.PluginOption,
              &host = x.Host, &path = x.Path;
  pluginopts = replaceAllDistinct(pluginopts, ";", "&");
  plugin = getUrlArg(pluginopts, "mode") == "websocket" ? "ws" : "";
  host = getUrlArg(pluginopts, "host");
  path = getUrlArg(pluginopts, "path");
  x.TLSSecure = pluginopts.find("tls") != std::string::npos;
  if (x.TLSSecure && plugin == "ws") {
    plugin += 's';
    if (!tls13.is_undef())
      proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
  }
  proxyStr += ", obfs=" + plugin;
  if (!host.empty())
    proxyStr += ", obfs-host=" + host;
  if (!path.empty())
    proxyStr += ", obfs-uri=" + path;
  return plugin == "wss" && !tls13.is_undef();
}

static bool appendQuanXTrojanTransport(const Proxy &x, bool reality,
                                       std::string &proxyStr) {
  if (x.TransferProtocol == "tcp") {
    if (reality && x.ServerName.empty())
      return false;
    if (!quanxProxyScalarIsSafe(x.ServerName))
      return false;
    proxyStr += ", over-tls=true";
    if (!x.ServerName.empty())
      proxyStr += ", tls-host=" + x.ServerName;
    return true;
  }

  // Quantumult X uses one obfs-host for both WebSocket Host and TLS SNI.
  const std::string http_host = x.Host.empty() ? x.Hostname : x.Host;
  const std::string tls_host =
      x.ServerName.empty() ? x.Hostname : x.ServerName;
  if (!quanxProxyScalarIsSafe(http_host) ||
      !quanxProxyScalarIsSafe(tls_host) ||
      !quanxProxyScalarIsSafe(x.Path) || toLower(http_host) != toLower(tls_host))
    return false;
  proxyStr += ", obfs=wss";
  if (!http_host.empty())
    proxyStr += ", obfs-host=" + http_host;
  if (!x.Path.empty())
    proxyStr += ", obfs-uri=" + x.Path;
  return true;
}

void proxyToQuanX(std::vector<Proxy> &nodes, INIReader &ini,
                  std::vector<RulesetContent> &ruleset_content_array,
                  const ProxyGroupConfigs &extra_proxy_group,
                  extra_settings &ext, size_t max_output_bytes) {
  const subscription::GroupPlan group_plan(extra_proxy_group,
                                           subscription::TargetKind::QuanX);
  populateQuanXConfig(nodes, ini, ruleset_content_array, group_plan, ext,
                      max_output_bytes);
}

static void populateQuanXConfig(
    std::vector<Proxy> &nodes, INIReader &ini,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes) {
  TargetGenerationStats &generation_stats = ext.target_generation_stats;
  generation_stats = TargetGenerationStats{};
  generation_stats.input_nodes = nodes.size();
  std::string proxyStr;
  GroupNodes nodelist;
  RemarkSet used_remarks;
  used_remarks.reserve(nodes.size());

  ini.set_current_section("server_local");
  ini.erase_section();
  for (Proxy &x : nodes) {
    const auto trace = group_plan.node(nodes, x);
    TracedNodeGenerationTracker generation_tracker(generation_stats, x.Type, trace);
    prepareRemark(x, used_remarks, ext.append_proxy_type);

    // server_local uses the prepared name as an unquoted tag. Validate
    // it after adding any type prefix and disambiguating duplicate names.
    if (x.Port == 0 || x.Hostname.empty() || x.Remark.empty() ||
        !quanxProxyScalarIsSafe(x.Hostname) ||
        !quanxProxyScalarIsSafe(x.Remark)) {
      trace.reject(NodeReason::Endpoint);
      continue;
    }

    std::string &hostname = x.Hostname, &method = x.EncryptMethod,
                &id = x.UserId, &transproto = x.TransferProtocol,
                &host = x.Host, &password = x.Password,
                &plugin = x.Plugin, &pluginopts = x.PluginOption,
                &protocol = x.Protocol, &protoparam = x.ProtocolParam,
                &obfs = x.OBFS, &obfsparam = x.OBFSParam,
                &username = x.Username;
    std::string port = std::to_string(x.Port);
    const std::string endpoint = shareLinkHost(hostname) + ":" + port;
    bool &tlssecure = x.TLSSecure;
    bool emit_tls_verification = false;
    bool wrote_tls13 = false;
    bool force_disable_tfo = false;

    const auto udp = resolveNodeOption(ext.udp, x.UDP);
    const auto tfo = resolveNodeOption(ext.tfo, x.TCPFastOpen);
    auto scv = resolveNodeOption(ext.skip_cert_verify, x.AllowInsecure);
    const auto tls13 = resolveNodeOption(ext.tls13, x.TLS13);

    // REALITY uses its own key fields and disables fast-open. Only ordinary
    // TLS emits ALPN and the certificate verification setting below.
    auto append_xray_security = [&](bool reality, bool tls_active,
                                    bool vision = false) {
      if (reality) {
        if (!appendQuanXRealityFields(x, proxyStr))
          return false;
        if (vision)
          proxyStr += ", vless-flow=xtls-rprx-vision";
        force_disable_tfo = true;
        return true;
      }
      if (!tls_active)
        return x.AlpnList.empty();
      std::string alpn_hex;
      if (!quanxTlsAlpnHex(x.AlpnList, alpn_hex))
        return false;
      if (!alpn_hex.empty())
        proxyStr += ", tls-alpn=" + alpn_hex;
      emit_tls_verification = true;
      return true;
    };

    switch (x.Type) {
    case ProxyType::VMess: {
      const bool reality = x.TLSStr == "reality" || !x.PublicKey.empty();
      const bool tls_active = reality || tlssecure;
      const std::string quanx_method =
          method == "auto" ? "chacha20-ietf-poly1305" : method;
      if (quanx_method.empty() || id.empty() ||
          !quanxProxyScalarIsSafe(quanx_method) ||
          !quanxProxyScalarIsSafe(id) ||
          !quanxSupportsPlainXrayOptions(x) ||
          !quanxSupportsVmessOrVlessTls(x, reality)) {
        trace.reject(NodeReason::Options);
        continue;
      }
      proxyStr = "vmess = " + endpoint + ", method=" + quanx_method +
                 ", password=" + id;
      if (x.AlterId != 0)
        proxyStr += ", aead=false";
      if (!appendQuanXXrayTransport(x, reality, tls_active, proxyStr)) {
        trace.reject(NodeReason::Transport);
        continue;
      }
      if (!append_xray_security(reality, tls_active)) {
        trace.reject(NodeReason::Tls);
        continue;
      }
      break;
    }
    case ProxyType::VLESS: {
      const bool reality = x.TLSStr == "reality" || !x.PublicKey.empty();
      const bool tls_active = reality || tlssecure;
      const bool vision = x.Flow == "xtls-rprx-vision";
      if (id.empty() || !quanxProxyScalarIsSafe(id) ||
          !quanxPlainXrayTransportIsSafe(x)) {
        trace.reject(NodeReason::Options);
        continue;
      }
      if (!x.Encryption.empty() && x.Encryption != "none") {
        trace.reject(NodeReason::Cipher);
        continue;
      }
      if (!x.PacketEncoding.empty() && x.PacketEncoding != "none") {
        trace.reject(NodeReason::Packet);
        continue;
      }
      if (!x.Flow.empty() && !vision) {
        trace.reject(NodeReason::Flow);
        continue;
      }
      if (vision && (!reality || transproto != "tcp" || x.FakeType == "http")) {
        trace.reject(NodeReason::Flow);
        continue;
      }
      if (!quanxSupportsVmessOrVlessTls(x, reality)) {
        trace.reject(NodeReason::Tls);
        continue;
      }
      proxyStr =
          "vless = " + endpoint + ", method=none, password=" + id;
      if (!appendQuanXXrayTransport(x, reality, tls_active, proxyStr)) {
        trace.reject(NodeReason::Transport);
        continue;
      }
      if (!append_xray_security(reality, tls_active, vision)) {
        trace.reject(NodeReason::Tls);
        continue;
      }
      break;
    }
    case ProxyType::Shadowsocks:
      proxyStr = "shadowsocks = " + endpoint +
                  ", method=" + method + ", password=" + password;
      if (!plugin.empty()) {
        switch (hash_(plugin)) {
        case "simple-obfs"_hash:
        case "obfs-local"_hash:
          if (!pluginopts.empty())
            proxyStr += ", " + replaceAllDistinct(pluginopts, ";", ", ");
          break;
        case "v2ray-plugin"_hash:
          wrote_tls13 = appendQuanXV2rayPlugin(x, tls13, proxyStr);
          break;
        default:
          trace.reject(NodeReason::Plugin);
          continue;
        }
      }

      break;
    case ProxyType::ShadowsocksR:
      proxyStr = "shadowsocks = " + endpoint +
                  ", method=" + method + ", password=" + password +
                  ", ssr-protocol=" + protocol;
      if (!protoparam.empty())
        proxyStr += ", ssr-protocol-param=" + protoparam;
      proxyStr += ", obfs=" + obfs;
      if (!obfsparam.empty())
        proxyStr += ", obfs-host=" + obfsparam;
      break;
    case ProxyType::HTTP:
    case ProxyType::HTTPS:
      proxyStr = "http = " + endpoint +
                  ", username=" + (username.empty() ? "none" : username) +
                  ", password=" + (password.empty() ? "none" : password);
      if (tlssecure) {
        proxyStr += ", over-tls=true";
        emit_tls_verification = true;
        if (!tls13.is_undef()) {
          proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
          wrote_tls13 = true;
        }
      } else {
        proxyStr += ", over-tls=false";
      }
      break;
    case ProxyType::Trojan: {
      const bool reality = x.TLSStr == "reality" || !x.PublicKey.empty();
      const bool tls_active = reality || tlssecure;
      if (!tls_active || password.empty() ||
          !quanxProxyScalarIsSafe(password) ||
          !quanxSupportsPlainXrayOptions(x)) {
        trace.reject(NodeReason::Options);
        continue;
      }
      if ((!x.FakeType.empty() && x.FakeType != "none") ||
          (transproto != "tcp" && transproto != "ws")) {
        trace.reject(NodeReason::Transport);
        continue;
      }
      if ((!x.TLSStr.empty() && x.TLSStr != "tls" && x.TLSStr != "reality") ||
          (!x.ShortId.empty() && !reality)) {
        trace.reject(NodeReason::Tls);
        continue;
      }
      proxyStr = "trojan = " + endpoint + ", password=" + password;
      if (!appendQuanXTrojanTransport(x, reality, proxyStr)) {
        trace.reject(NodeReason::Transport);
        continue;
      }
      if (!append_xray_security(reality, tls_active)) {
        trace.reject(NodeReason::Tls);
        continue;
      }
      break;
    }
    case ProxyType::AnyTLS: {
      const bool reality = x.TLSStr == "reality" || !x.PublicKey.empty();
      if (password.empty() || !quanxProxyScalarIsSafe(password) ||
          !quanxSupportsPlainXrayOptions(x)) {
        trace.reject(NodeReason::Options);
        continue;
      }
      if ((!transproto.empty() && transproto != "tcp") ||
          (!x.FakeType.empty() && x.FakeType != "none") || !x.Path.empty()) {
        trace.reject(NodeReason::Transport);
        continue;
      }
      if ((!x.TLSStr.empty() && x.TLSStr != "tls" && x.TLSStr != "reality") ||
          !quanxProxyScalarIsSafe(x.ServerName)) {
        trace.reject(NodeReason::Tls);
        continue;
      }
      if ((!x.ShortId.empty() && !reality) || (reality && x.ServerName.empty())) {
        trace.reject(NodeReason::Tls);
        continue;
      }
      proxyStr =
          "anytls = " + endpoint + ", password=" + password + ", over-tls=true";
      if (!x.ServerName.empty())
        proxyStr += ", tls-host=" + x.ServerName;
      if (!append_xray_security(reality, true)) {
        trace.reject(NodeReason::Tls);
        continue;
      }
      break;
    }
    case ProxyType::SOCKS5:
      proxyStr = "socks5 = " + endpoint;
      if (!username.empty() && !password.empty()) {
        proxyStr += ", username=" + username + ", password=" + password;
        if (tlssecure) {
          proxyStr += ", over-tls=true, tls-host=" + host;
          emit_tls_verification = true;
          if (!tls13.is_undef()) {
            proxyStr += ", tls13=" + std::string(tls13 ? "true" : "false");
            wrote_tls13 = true;
          }
        } else {
          proxyStr += ", over-tls=false";
        }
      }
      break;
    default:
      continue;
    }
    if (force_disable_tfo)
      proxyStr += ", fast-open=false";
    else if (!tfo.is_undef())
      proxyStr += ", fast-open=" + tfo.get_str();
    if (!udp.is_undef())
      proxyStr += ", udp-relay=" + udp.get_str();
    if (emit_tls_verification && !scv.is_undef())
      proxyStr += ", tls-verification=" + scv.reverse().get_str();
    proxyStr += ", tag=" + x.Remark;

    ini.set("{NONAME}", proxyStr);
    used_remarks.emplace(x.Remark);
    if (!ext.nodelist && !group_plan.entries().empty())
      nodelist.emplace_back(x);
    if (wrote_tls13)
      group_plan.recordTls13(trace, ext.tls13, x.TLS13);
    if (trace) {
      if (force_disable_tfo)
        trace.field(NodeField::Tfo, NodeFieldAction::Fixed);
      else
        trace.option(NodeField::Tfo, ext.tfo, x.TCPFastOpen);
      trace.option(NodeField::Udp, ext.udp, x.UDP);
      trace.option(NodeField::Scv, ext.skip_cert_verify, x.AllowInsecure, emit_tls_verification);
    }
    generation_tracker.markEmitted();
  }

  if (ext.nodelist)
    return;

  string_multimap original_groups;
  ini.set_current_section("policy");
  ini.get_items(original_groups);
  ini.erase_section();

  group_plan.validateNodeNames(used_remarks);
  for (const auto &entry : group_plan.entries()) {
    const auto &x = entry.config;
    const auto &projection = entry.projection;
    if (projection.action == subscription::GroupAction::Skip)
      continue;
    std::string type = projection.type;
    string_array filtered_nodelist;
    if (projection.action == subscription::GroupAction::SSID) {
      for (const auto &proxy : x.Proxies)
        filtered_nodelist.emplace_back(replaceAllDistinct(proxy, "=", ":"));
    } else {
      const auto &selectors = entry.selectors;
      for (const auto &selector : selectors)
        groupGenerate(selector, nodelist, filtered_nodelist, true, ext);

      const size_t local_count = filtered_nodelist.size();
      QuanXRemoteSelector remote_selector =
          quanxRemoteSelectorForGroup(x, selectors, ext.quanx_server_remotes);
      const size_t remote_count = remote_selector.resources.size();
      if (remote_count != 0) {
        filtered_nodelist.emplace_back(
            "resource-tag-regex=" +
            quanxResourceTagRegex(remote_selector.resources));
        filtered_nodelist.emplace_back("server-tag-regex=" +
                                       remote_selector.server_pattern);
      }

      // Remote members are resolved by the client. A selector alone keeps
      // the requested policy type even when no local nodes matched.
      if (local_count == 0 && remote_count == 0)
        filtered_nodelist.emplace_back("direct");

      if (filtered_nodelist.size() < 2 && remote_count == 0)
        type = "static";
      recordQuanGroup(group_plan, entry, local_count, remote_count, type);
    }

    // Match the group name in the value because the INI key is the policy type.
    auto iter =
        std::find_if(original_groups.begin(), original_groups.end(),
                     [&](const string_multimap::value_type &n) {
                       std::string groupdata = n.second;
                       std::string::size_type cpos = groupdata.find(',');
                       if (cpos != std::string::npos)
                         return trim(groupdata.substr(0, cpos)) == x.Name;
                       else
                         return false;
                     });
    // A trailing img-url belongs to the template and survives member changes.
    if (iter != original_groups.end()) {
      string_array vArray = split(iter->second, ",");
      if (vArray.size() > 1) {
        if (trim(vArray[vArray.size() - 1]).find("img-url") == 0)
          filtered_nodelist.emplace_back(trim(vArray[vArray.size() - 1]));
      }
    }

    std::string proxies = join(filtered_nodelist, ", ");

    std::string singlegroup = type + "=" + x.Name + ", " + proxies;
    if (projection.probe) {
      singlegroup += ", check-interval=" + std::to_string(x.Interval);
      if (x.Tolerance > 0)
        singlegroup += ", tolerance=" + std::to_string(x.Tolerance);
    }
    ini.set("{NONAME}", singlegroup);
  }

  if (ext.enable_rule_generator)
    rulesetToSurgePlanned(ini, ruleset_content_array, -1, ext.overwrite_original_rules,
                          ext.managed_config_prefix, ext.rule_stats, max_output_bytes,
                          group_plan.ruleOutcomes());
}
