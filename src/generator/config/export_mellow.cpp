#include "subexport_internal.h"

#include <algorithm>

#include "generator/config/planned_export.h"
#include "generator/config/planned_rules.h"
#include "utils/bitwise.h"
#include "utils/bounded_output.h"
#include "utils/logger.h"
#include "utils/redact.h"
#include "utils/stl_extra.h"
#include "utils/urlencode.h"

using namespace subexport;

static void appendMellowVMessTransport(const Proxy &node, std::string &proxy) {
  proxy += "?network=" + node.TransferProtocol;
  switch (hash_(node.TransferProtocol)) {
  case "ws"_hash:
    proxy += "&ws.host=" + urlEncode(node.Host);
    break;
  case "http"_hash:
    if (!node.Host.empty())
      proxy += "&http.host=" + urlEncode(node.Host);
    break;
  case "quic"_hash:
    if (!node.QUICSecure.empty())
      proxy += "&quic.security=" + node.QUICSecure +
               "&quic.key=" + node.QUICSecret;
    break;
  case "kcp"_hash:
  case "tcp"_hash:
    break;
  }
}

std::string proxyToMellow(std::vector<Proxy> &nodes,
                          const std::string &base_conf,
                          std::vector<RulesetContent> &ruleset_content_array,
                          const ProxyGroupConfigs &extra_proxy_group,
                          extra_settings &ext, size_t max_output_bytes) {
  const subscription::GroupPlan group_plan(extra_proxy_group,
                                           subscription::TargetKind::Mellow);
  return generateMellowConfig(nodes, base_conf, ruleset_content_array,
                              group_plan, ext, max_output_bytes);
}

static void populateMellowConfig(
    std::vector<Proxy> &nodes, INIReader &ini,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes);

std::string generateMellowConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes) {
  ext.target_generation_stats = TargetGenerationStats{};
  ext.target_generation_stats.input_nodes = nodes.size();
  INIReader ini;
  ini.store_any_line = true;
  if (ini.parse(base_conf) != 0) {
    writeLog(LOG_LEVEL_ERROR, "MELLOW_BASE_CONFIG_PARSE_FAILED detail=" +
                    summarizeSensitiveTextForLog(ini.get_last_error()));
    return "";
  }

  populateMellowConfig(nodes, ini, ruleset_content_array, group_plan, ext,
                       max_output_bytes);

  return ini.to_string(max_output_bytes);
}

void proxyToMellow(std::vector<Proxy> &nodes, INIReader &ini,
                   std::vector<RulesetContent> &ruleset_content_array,
                   const ProxyGroupConfigs &extra_proxy_group,
                   extra_settings &ext, size_t max_output_bytes) {
  const subscription::GroupPlan group_plan(extra_proxy_group,
                                           subscription::TargetKind::Mellow);
  populateMellowConfig(nodes, ini, ruleset_content_array, group_plan, ext,
                       max_output_bytes);
}

static void populateMellowConfig(
    std::vector<Proxy> &nodes, INIReader &ini,
    std::vector<RulesetContent> &ruleset_content_array,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes) {
  TargetGenerationStats &generation_stats = ext.target_generation_stats;
  generation_stats = TargetGenerationStats{};
  generation_stats.input_nodes = nodes.size();
  std::string proxy;
  std::string url;
  GroupNodes nodelist;
  string_array remarks_list;
  RemarkSet used_remarks;
  used_remarks.reserve(nodes.size());

  ini.set_current_section("Endpoint");

  for (Proxy &x : nodes) {
    const auto trace = group_plan.node(nodes, x);
    TracedNodeGenerationTracker generation_tracker(generation_stats, x.Type, trace);
    prepareRemark(x, used_remarks, ext.append_proxy_type);

    std::string &hostname = x.Hostname, &username = x.Username,
                &password = x.Password, &id = x.UserId, &host = x.Host,
                &path = x.Path;
    std::string port = std::to_string(x.Port);
    const std::string tlssecure = x.TLSSecure ? "true" : "false";

    const auto tfo = resolveNodeOption(ext.tfo, x.TCPFastOpen);
    const auto scv = resolveNodeOption(ext.skip_cert_verify, x.AllowInsecure);

    switch (x.Type) {
    case ProxyType::Shadowsocks:
      if (!x.Plugin.empty()) {
        trace.reject(NodeReason::Plugin);
        continue;
      }
      if (!surgeProxyScalarIsSafe(x.Remark)) {
        trace.reject(NodeReason::Name);
        continue;
      }
      // The endpoint already carries the remark, so omit the URI fragment.
      proxy = x.Remark + ", ss, " + shadowsocksShareLink(x, false, false);
      break;
    case ProxyType::VMess:
      proxy =
          x.Remark + ", vmess1, vmess1://" + id + "@" + hostname + ":" + port;
      if (!path.empty())
        proxy += path;
      appendMellowVMessTransport(x, proxy);
      proxy += "&tls=" + tlssecure;
      if (tlssecure == "true") {
        if (!host.empty())
          proxy += "&tls.servername=" + urlEncode(host);
      }
      if (!scv.is_undef())
        proxy += "&tls.allowinsecure=" + scv.get_str();
      if (!tfo.is_undef())
        proxy += "&sockopt.tcpfastopen=" + tfo.get_str();
      break;
    case ProxyType::SOCKS5:
      if (!surgeProxyScalarIsSafe(x.Remark) ||
          !surgeProxyScalarIsSafe(hostname) ||
          !surgeProxyScalarIsSafe(username) ||
          !surgeProxyScalarIsSafe(password)) {
        trace.reject(NodeReason::Scalar);
        continue;
      }
      proxy = x.Remark + ", builtin, socks, address=" + hostname +
              ", port=" + port + ", user=" + username + ", pass=" + password;
      break;
    case ProxyType::HTTP:
      if (!surgeProxyScalarIsSafe(x.Remark) ||
          !surgeProxyScalarIsSafe(hostname) ||
          !surgeProxyScalarIsSafe(username) ||
          !surgeProxyScalarIsSafe(password)) {
        trace.reject(NodeReason::Scalar);
        continue;
      }
      proxy = x.Remark + ", builtin, http, address=" + hostname +
              ", port=" + port + ", user=" + username + ", pass=" + password;
      break;
    default:
      continue;
    }

    // Only emitted endpoints can be referenced by name in EndpointGroup.
    ini.set("{NONAME}", proxy);
    remarks_list.emplace_back(x.Remark);
    used_remarks.emplace(x.Remark);
    if (!group_plan.entries().empty())
      nodelist.emplace_back(x);
    if (trace) {
      trace.option(NodeField::Tfo, ext.tfo, x.TCPFastOpen, x.Type == ProxyType::VMess);
      trace.option(NodeField::Scv, ext.skip_cert_verify, x.AllowInsecure, x.Type == ProxyType::VMess);
      trace.option(NodeField::Udp, ext.udp, x.UDP, false);
    }
    generation_tracker.markEmitted();
  }

  ini.set_current_section("EndpointGroup");

  group_plan.validateNodeNames(used_remarks);
  for (const auto &entry : group_plan.entries()) {
    const auto &x = entry.config;
    string_array filtered_nodelist;
    url.clear();
    proxy.clear();

    const auto &projection = entry.projection;
    if (projection.action == subscription::GroupAction::Skip)
      continue;

    for (const auto &selector : entry.selectors())
      groupGenerate(selector, nodelist, filtered_nodelist, false, ext);

    // An unmatched group falls back to all endpoints before trying DIRECT.
    const size_t local_count = filtered_nodelist.size();
    if (local_count == 0) {
      if (remarks_list.empty())
        filtered_nodelist.emplace_back("DIRECT");
      else
        filtered_nodelist = remarks_list;
    }


    proxy = x.Name + ", ";
    proxy += join(filtered_nodelist, ":");
    proxy += ", ";
    proxy += projection.type;
    proxy += ", interval=300, timeout=6";

    ini.set("{NONAME}", proxy); // insert order
    if (group_plan.tracing()) {
      auto fallback = subscription::GroupFallback::None;
      if (local_count == 0)
        fallback = remarks_list.empty() ? subscription::GroupFallback::Direct
                                        : subscription::GroupFallback::AllNodes;
      group_plan.recordGroup(entry, local_count, 0, fallback);
    }
  }

  if (ext.enable_rule_generator)
    rulesetToSurgePlanned(ini, ruleset_content_array, 0, ext.overwrite_original_rules, "",
                          ext.rule_stats, max_output_bytes, group_plan.ruleOutcomes());
}
