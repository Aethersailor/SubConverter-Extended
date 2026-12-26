#include "conversion_stages.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <unordered_set>
#include <rapidjson/writer.h>
#include <rapidjson/stringbuffer.h>
#include "parser/config/canonical_proxy.h"
#include "generator/config/ruleconvert.h"
#include "generator/config/clash_export.h"
#include "generator/config/planned_export.h"
#include "handler/multithread.h"
#include "handler/policy_explain.h"
#include "handler/upload.h"
#include "handler/webget.h"
#include "policy/compatibility.h"
#include "policy/document.h"
#include "utils/base64/base64.h"
#include "utils/bounded_output.h"
#include "utils/file.h"
#include "utils/logger.h"
#include "utils/redact.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/urlencode.h"

namespace subscription {

static std::string previewExplainValue(const std::string &value,
                                       bool sensitive) {
  if (value.empty())
    return "";
  if (sensitive)
    return "[redacted]";

  static constexpr size_t kMaxPreview = 180;
  std::string safe = sanitizeLogLine(value);
  if (safe.size() <= kMaxPreview)
    return safe;
  return safe.substr(0, kMaxPreview) + "...";
}

static std::string summarizeExplainSourceList(const std::string &value) {
  if (value.empty())
    return "not provided";

  static constexpr size_t kMaxSummarizedSources = 8;
  const string_array sources = split(value, "|");
  string_array summaries;
  summaries.reserve(std::min(sources.size(), kMaxSummarizedSources) + 1);
  for (size_t index = 0;
       index < sources.size() && index < kMaxSummarizedSources; ++index) {
    const TaggedLink tagged = parseTaggedLink(sources[index]);
    summaries.emplace_back(summarizeUrlForLog(tagged.link));
  }
  if (sources.size() > kMaxSummarizedSources) {
    summaries.emplace_back("... " +
                           std::to_string(sources.size() -
                                          kMaxSummarizedSources) +
                           " more source(s)");
  }
  return join(summaries, "; ");
}

static std::string explainParameterName(const std::string &name) {
  static constexpr size_t kMaxParameterName = 64;
  if (!name.empty() && name.size() <= kMaxParameterName &&
      std::all_of(name.begin(), name.end(), [](unsigned char ch) {
        return std::isalnum(ch) || ch == '_' || ch == '-' || ch == '.';
      }))
    return name;
  return "[redacted-name]";
}

template <typename Writer>
static void writeJsonString(Writer &writer, const char *key,
                            const std::string &value) {
  writer.Key(key);
  writer.String(value.c_str());
}

template <typename Writer>
static void writeExplainParameter(Writer &writer,
                                  const SubExplainParameter &parameter) {
  writer.StartObject();
  writeJsonString(writer, "name", parameter.name);
  writer.Key("present");
  writer.Bool(parameter.present);
  writeJsonString(writer, "source", parameter.source);
  writeJsonString(writer, "status", parameter.status);
  writeJsonString(writer, "value_preview", parameter.value_preview);
  writeJsonString(writer, "value_hash", parameter.value_hash);
  writer.Key("raw_length");
  writer.Uint64(parameter.raw_length);
  writer.Key("value_length");
  writer.Uint64(parameter.value_length);
  writeJsonString(writer, "effective_value", parameter.effective_value);
  writeJsonString(writer, "note", parameter.note);
  writer.Key("sensitive");
  writer.Bool(parameter.sensitive);
  writer.EndObject();
}

template <typename Writer>
static void writeExplainConfigSection(
    Writer &writer,
    const SubExplainConfigSection &section) {
  writer.StartObject();
  writeJsonString(writer, "name", section.name);
  writeJsonString(writer, "source", section.source);
  writeJsonString(writer, "status", section.status);
  writeJsonString(writer, "detail", section.detail);
  writer.EndObject();
}

static std::string serializeSubExplainReport(const SubExplainReport &report,
                                             const Response &response,
                                             const TargetPlan &target,
                                             size_t max_output_bytes) {
  // Stream into the bounded sink so the diagnostic response obeys the
  // same output limit as a generated subscription.
  BoundedOutputSink buffer(max_output_bytes);
  rapidjson::Writer<BoundedOutputSink> writer(buffer);

  writer.StartObject();
  writer.Key("ok");
  writer.Bool(response.status_code >= 200 && response.status_code < 300);
  writer.Key("status_code");
  writer.Int(response.status_code);
  writeJsonString(writer, "requested_target", report.requested_target);
  writeJsonString(writer, "target", report.target);

  writer.Key("mode");
  writer.StartObject();
  writer.Key("simple_subscription");
  writer.Bool(report.simple_subscription);
  writer.Key("proxy_provider");
  writer.Bool(report.proxy_provider_mode);
  writeJsonString(writer, "remote_subscription_backend",
                  report.remote_subscription_backend);
  writeJsonString(writer, "remote_subscription_reason",
                  report.remote_subscription_reason);
  writer.Key("nodelist");
  writer.Bool(report.nodelist);
  writer.Key("expand_rulesets");
  writer.Bool(report.expand_rulesets);
  writer.Key("rule_generator");
  writer.Bool(report.rule_generator_enabled);
  writer.Key("managed_config");
  writer.Bool(report.managed_config);
  writer.Key("upload_requested");
  writer.Bool(report.upload_requested);
  writer.Key("upload_suppressed");
  writer.Bool(report.upload_suppressed);
  writer.EndObject();

  writer.Key("inputs");
  writer.StartObject();
  writer.Key("raw_url_count");
  writer.Uint64(report.raw_url_count);
  writer.Key("insert_url_count");
  writer.Uint64(report.insert_url_count);
  writer.Key("subscription_url_count");
  writer.Uint64(report.subscription_url_count);
  writer.Key("node_link_count");
  writer.Uint64(report.node_link_count);
  writer.Key("unknown_node_link_count");
  writer.Uint64(report.unknown_node_link_count);
  writer.EndObject();

  writer.Key("external_config");
  writer.StartObject();
  writer.Key("provided");
  writer.Bool(report.external_config_provided);
  writer.Key("loaded");
  writer.Bool(report.external_config_loaded);
  writer.Key("fallback_used");
  writer.Bool(report.fallback_config_used);
  writer.EndObject();

  writer.Key("parameters");
  writer.StartObject();
  writer.Key("recognized");
  writer.StartArray();
  for (const SubExplainParameter &parameter : report.recognized_parameters)
    writeExplainParameter(writer, parameter);
  writer.EndArray();
  writer.Key("unrecognized");
  writer.StartArray();
  for (const SubExplainParameter &parameter : report.unrecognized_parameters)
    writeExplainParameter(writer, parameter);
  writer.EndArray();
  writer.EndObject();

  writer.Key("effective_config");
  writer.StartObject();
  writeJsonString(writer, "source", report.effective_config_source);
  writer.Key("sections");
  writer.StartArray();
  for (const SubExplainConfigSection &section :
       report.effective_config_sections)
    writeExplainConfigSection(writer, section);
  writer.EndArray();
  writer.EndObject();

  writer.Key("outbound_proxy");
  writer.StartObject();
  writeJsonString(writer, "config", report.proxy_config);
  writeJsonString(writer, "ruleset", report.proxy_ruleset);
  writeJsonString(writer, "subscription", report.proxy_subscription);
  writeJsonString(writer, "bypass", report.proxy_bypass);
  writer.EndObject();

  writer.Key("resources");
  writer.StartObject();
  writeJsonString(writer, "base_fetch_context", report.base_fetch_context);
  writeJsonString(writer, "ruleset_fetch_context", report.ruleset_fetch_context);
  writer.Key("ruleset_count");
  writer.Uint64(report.ruleset_count);
  writer.Key("rule_provider_count");
  writer.Uint64(report.rule_provider_count);
  writer.Key("inline_rule_source_count");
  writer.Uint64(report.inline_rule_source_count);
  writer.Key("expanded_rule_source_count");
  writer.Uint64(report.expanded_rule_source_count);
  writer.Key("unsupported_ruleset_count");
  writer.Uint64(report.unsupported_ruleset_count);
  writer.Key("custom_group_count");
  writer.Uint64(report.custom_group_count);
  writer.Key("remote_subscription_count");
  writer.Uint64(report.remote_subscription_count);
  writer.EndObject();

  writer.Key("nodes");
  writer.StartObject();
  writer.Key("insert");
  writer.Uint64(report.insert_node_count);
  writer.Key("direct");
  writer.Uint64(report.direct_node_count);
  writer.Key("total");
  writer.Uint64(report.total_node_count);
  writer.Key("generated");
  writer.Uint64(report.generated_node_count);
  writer.Key("unsupported");
  writer.Uint64(report.unsupported_node_count);
  writer.Key("unsupported_protocols");
  writer.StartArray();
  for (const std::string &protocol : report.unsupported_protocols)
    writer.String(protocol.c_str());
  writer.EndArray();
  writer.EndObject();

  writer.Key("providers");
  writer.StartArray();
  for (const SubExplainProvider &provider : report.providers) {
    writer.StartObject();
    writeJsonString(writer, "backend", provider.backend);
    writeJsonString(writer, "name", provider.name);
    writeJsonString(writer, "tag", provider.tag);
    writeJsonString(writer, "source_hash", provider.source_hash);
    writeJsonString(writer, "source_summary", provider.source_summary);
    writeJsonString(writer, "path", provider.path);
    writeJsonString(writer, "filter", provider.filter);
    writeJsonString(writer, "exclude_filter", provider.exclude_filter);
    writer.Key("filter_present");
    writer.Bool(provider.filter_present);
    writer.Key("exclude_filter_present");
    writer.Bool(provider.exclude_filter_present);
    writer.Key("name_generated");
    writer.Bool(provider.name_generated);
    writer.Key("group_id");
    writer.Int(provider.group_id);
    writer.Key("interval");
    writer.Uint(provider.interval);
    writer.Key("proxy_direct");
    writer.Bool(provider.proxy_direct);
    writer.Key("proxy_field_emitted");
    writer.Bool(provider.proxy_direct);
    // Report the presence and length of an explicit UA without copying
    // the caller's header value into the response.
    if (provider.explicit_user_agent_length) {
      writeJsonString(writer, "user_agent_source", "explicit");
      writer.Key("user_agent_length");
      writer.Uint64(provider.explicit_user_agent_length);
    }
    writer.EndObject();
  }
  writer.EndArray();

  if (report.policy_outcomes) {
    writer.Key("policy_plan");
    writePolicyPlan(writer, target, *report.policy_outcomes);
  }

  writer.Key("output");
  writer.StartObject();
  writer.Key("bytes");
  writer.Uint64(report.output_bytes);
  writer.Key("provider_count");
  writer.Uint64(report.provider_count);
  writer.Key("remote_subscription_count");
  writer.Uint64(report.remote_subscription_count);
  writer.EndObject();

  writer.EndObject();
  return buffer.release();
}

uint64_t forceMaxGenerationWorkingEstimate(
    const std::vector<Proxy> &nodes,
    const GroupPlan &group_plan,
    const std::vector<RulesetContent> &rulesets,
    const std::string *base_content, bool nodelist,
    uint64_t &included_group_bytes) noexcept {
  included_group_bytes = 0;
  // Saturate on overflow. Wrapping would make an oversized conversion
  // appear cheap enough to admit under the force_max memory budget.
  uint64_t total = UINT64_C(64) * 1024;
  auto add = [&](uint64_t value) {
    if (value > UINT64_MAX - total) {
      total = UINT64_MAX;
      return false;
    }
    total += value;
    return true;
  };
  auto scaled = [&](uint64_t value, uint64_t factor) {
    if (value != 0 && factor > UINT64_MAX / value)
      return UINT64_MAX;
    return value * factor;
  };
  auto string_bytes = [](const std::string &value) {
    return static_cast<uint64_t>(value.capacity());
  };
  auto add_to = [](uint64_t &target, uint64_t value) {
    if (value > UINT64_MAX - target) {
      target = UINT64_MAX;
      return false;
    }
    target += value;
    return true;
  };
  auto add_string_array = [&](uint64_t &bytes,
                              const std::vector<std::string> &values) {
    const uint64_t storage = scaled(values.capacity(),
                                    sizeof(std::string));
    if (storage == UINT64_MAX || bytes > UINT64_MAX - storage) {
      bytes = UINT64_MAX;
      return;
    }
    bytes += storage;
    for (const std::string &value : values) {
      const uint64_t retained = string_bytes(value);
      if (bytes > UINT64_MAX - retained) {
        bytes = UINT64_MAX;
        return;
      }
      bytes += retained;
    }
  };

  uint64_t maximum_remark = 0;
  for (const Proxy &proxy : nodes) {
    uint64_t bytes = sizeof(Proxy);
    const std::string *fields[] = {
        &proxy.Group, &proxy.Remark, &proxy.Hostname,
        &proxy.CongestionControl, &proxy.Username, &proxy.Password,
        &proxy.EncryptMethod, &proxy.Plugin, &proxy.PluginOption,
        &proxy.Protocol, &proxy.ProtocolParam, &proxy.OBFS,
        &proxy.OBFSParam, &proxy.UserId, &proxy.TransferProtocol,
        &proxy.FakeType, &proxy.AuthStr, &proxy.TLSStr, &proxy.Host,
        &proxy.Path, &proxy.Edge, &proxy.QUICSecure, &proxy.QUICSecret,
        &proxy.SnellUserKey, &proxy.SnellNetwork, &proxy.SnellMode,
        &proxy.ShadowTLSPassword, &proxy.ShadowTLSSNI,
        &proxy.ServerName, &proxy.SelfIP, &proxy.SelfIPv6,
        &proxy.PublicKey, &proxy.PrivateKey, &proxy.PreSharedKey,
        &proxy.AllowedIPs, &proxy.TestUrl, &proxy.ClientId,
        &proxy.WireGuardInterfaceName, &proxy.Ports, &proxy.Auth,
        &proxy.Alpn, &proxy.UpMbps, &proxy.DownMbps,
        &proxy.HysteriaHopInterval, &proxy.Insecure, &proxy.Fingerprint,
        &proxy.OBFSPassword, &proxy.Hysteria2RealmUrl,
        &proxy.Hysteria2GeckoMinPacketSize,
        &proxy.Hysteria2GeckoMaxPacketSize, &proxy.Hysteria2ECH,
        &proxy.GRPCServiceName, &proxy.GRPCMode, &proxy.ShortId,
        &proxy.Flow, &proxy.Encryption, &proxy.SNI, &proxy.UdpRelayMode,
        &proxy.token, &proxy.UnderlyingProxy, &proxy.PacketEncoding,
        &proxy.Multiplexing, &proxy.MieruProfile, &proxy.MieruSourceId,
        &proxy.MieruSourceRemark, &proxy.MieruHandshakeMode,
        &proxy.MieruTrafficPattern};
    if (proxy.Canonical)
      (void)add_to(bytes, proxy.Canonical->retainedBytes());
    for (const std::string *field : fields) {
      const uint64_t retained = string_bytes(*field);
      if (bytes > UINT64_MAX - retained) {
        bytes = UINT64_MAX;
        break;
      }
      bytes += retained;
    }
    add_string_array(bytes, proxy.DnsServers);
    add_string_array(bytes, proxy.WireGuardLocalAddresses);
    add_string_array(bytes, proxy.AlpnList);
    add_string_array(bytes, proxy.VlessTransportHeaders);
    const uint64_t peer_storage = scaled(proxy.WireGuardPeers.capacity(),
                                         sizeof(WireGuardPeer));
    if (peer_storage == UINT64_MAX || bytes > UINT64_MAX - peer_storage)
      bytes = UINT64_MAX;
    else
      bytes += peer_storage;
    for (const WireGuardPeer &peer : proxy.WireGuardPeers) {
      const std::string *peer_fields[] = {
          &peer.Hostname, &peer.PublicKey, &peer.PreSharedKey,
          &peer.AllowedIPs, &peer.Reserved};
      for (const std::string *field : peer_fields) {
        const uint64_t retained = string_bytes(*field);
        if (bytes > UINT64_MAX - retained) {
          bytes = UINT64_MAX;
          break;
        }
        bytes += retained;
      }
    }
    const uint64_t option_storage = scaled(
        proxy.XrayLinkOptions.capacity(),
        sizeof(std::pair<std::string, std::string>));
    if (option_storage == UINT64_MAX || bytes > UINT64_MAX - option_storage)
      bytes = UINT64_MAX;
    else
      bytes += option_storage;
    for (const auto &[name, value] : proxy.XrayLinkOptions) {
      if (!add_to(bytes, string_bytes(name)) ||
          !add_to(bytes, string_bytes(value)))
        break;
    }
    maximum_remark = std::max(maximum_remark,
                              string_bytes(proxy.Remark));
    if (!add(scaled(bytes, 8)) || !add(4096))
      return UINT64_MAX;
  }

  const uint64_t before_groups = total;
  const auto &groups = group_plan.configs();
  for (const ProxyGroupConfig &group : groups) {
    uint64_t bytes = sizeof(ProxyGroupConfig);
    (void)add_to(bytes, string_bytes(group.Name));
    (void)add_to(bytes, string_bytes(group.Url));
    add_string_array(bytes, group.Proxies);
    add_string_array(bytes, group.UsingProvider);
    if (!add(scaled(bytes, 8)) || !add(2048))
      return UINT64_MAX;
  }

  // The legacy 8x allowance covers both group input and generation. Count
  // the immutable copy and parsed selectors within it, leaving at least
  // half the allowance for rendering. Larger plans pay the excess in full.
  if (!group_plan.structured())
    included_group_bytes = std::min(group_plan.retainedBytes(), (total - before_groups) / 2);

  // Structured members bypass Proxies. Budget their generated references
  // separately from the immutable input retained across suspensions.
  if (group_plan.structured()) {
    for (const auto &entry : group_plan.entries()) {
      uint64_t bytes = scaled(entry.selectors.size(), sizeof(std::string));
      for (const auto &selector : entry.selectors) {
        if (!add_to(bytes, string_bytes(selector.original)) ||
            !add_to(bytes, string_bytes(selector.target)))
          return UINT64_MAX;
      }
      if (!add(scaled(bytes, 8)))
        return UINT64_MAX;
    }
  }

  // A node name may be repeated in every group. List output omits these
  // references, so charging for the cross product there would overcount.
  if (!nodelist && !nodes.empty() && !groups.empty()) {
    uint64_t references = scaled(nodes.size(), groups.size());
    const uint64_t per_reference =
        maximum_remark > (UINT64_MAX - 512) / 4
            ? UINT64_MAX
            : maximum_remark * 4 + 512;
    references = scaled(references, per_reference);
    if (!add(references))
      return UINT64_MAX;
  }

  for (const RulesetContent &ruleset : rulesets) {
    uint64_t bytes = sizeof(RulesetContent);
    (void)add_to(bytes, string_bytes(ruleset.rule_group));
    (void)add_to(bytes, string_bytes(ruleset.rule_path));
    (void)add_to(bytes, string_bytes(ruleset.rule_path_typed));
    if (ruleset.resolved_content) {
      const uint64_t retained = ruleset.resolved_content->capacity();
      if (bytes > UINT64_MAX - retained)
        bytes = UINT64_MAX;
      else
        bytes += retained;
    }
    if (!add(scaled(bytes, 4)) || !add(2048))
      return UINT64_MAX;
  }
  if (base_content && !add(scaled(base_content->capacity(), 4)))
    return UINT64_MAX;
  return total;
}

static void recordGenerationStats(SubExplainReport &report,
                                  const TargetGenerationStats &stats,
                                  const std::string &event) {
  string_array unsupported_protocols;
  unsupported_protocols.reserve(stats.unsupported_by_type.size());
  for (const auto &[type, count] : stats.unsupported_by_type) {
    unsupported_protocols.emplace_back(toLower(getProxyTypeName(type)) +
                                       ":" + std::to_string(count));
  }
  const size_t unsupported_count = stats.unsupported_nodes();
  writeLog(unsupported_count ? LOG_LEVEL_WARNING : LOG_LEVEL_INFO,
           event + " input=" + std::to_string(stats.input_nodes) +
               " emitted=" + std::to_string(stats.emitted_nodes) +
               " unsupported=" + std::to_string(unsupported_count) +
               " protocols=" + (unsupported_protocols.empty()
                                    ? std::string("none")
                                    : join(unsupported_protocols, ";")) +
               " remote_references=" +
               std::to_string(stats.remote_references_emitted));
  report.generated_node_count = stats.emitted_nodes;
  report.unsupported_node_count = unsupported_count;
  report.unsupported_protocols = std::move(unsupported_protocols);
}

static PendingUpload planUpload(const ParsedSubRequest &parsed, bool list) {
  const auto &client = *parsed.target_descriptor;
  if (client.kind == TargetKind::Surge)
    return {"surge" + parsed.surge_version_text + (list ? "list" : ""),
            parsed.upload_path, true};
  // Auto-detected Shadowrocket historically updated the mixed subscription.
  if (client.single_link_types == SingleLinkType::Mixed ||
      (client.kind == TargetKind::Shadowrocket && parsed.target_was_auto))
    return {"sub", parsed.upload_path, false};
  return {client.name, parsed.upload_path,
          client.kind == TargetKind::Surfboard || client.kind == TargetKind::Mellow};
}

SubStageResponse dispatchTargetGenerator(
    Request &request, Response &response, const Settings &settings,
    ParsedSubRequest &parsed, EffectiveSubPolicy &policy,
    ExecutionState &fetch_plan,
    SubscriptionNodeState &subscription, TargetGenerationState &generation,
    const std::string *resolved_base_content,
    std::vector<PendingUpload> *deferred_uploads,
    size_t max_output_bytes) try {
  auto &argument = request.argument;
  int *status_code = &response.status_code;
  auto &target = parsed.target;
  const auto &compiled = *fetch_plan.target;
  const auto &client = compiled.client;
  auto &group_name = parsed.group_name;
  auto &ext = fetch_plan.exporter;
  auto &template_arguments = policy.template_arguments;
  auto &proxy = policy.subscription_proxy;
  auto &nodes = subscription.nodes;
  auto &subscription_info = subscription.subscription_info;
  auto &ruleset_content = fetch_plan.ruleset_content;
  const FetchContext base_context = compiled.base.context;
  std::string base_content;
  std::string &output = generation.output;
  const bool structured = parsed.dialect == ConfigDialect::Policy;
  const bool verify_rules = structured && settings.generatorMode && !ruleset_content.empty();
  const bool verify_groups = compiled.fullConfig() &&
      (compiled.compatibility.reject_empty_groups || compiled.compatibility.reject_approximate);
  auto &outcomes = parsed.explain.policy_outcomes;
  if ((verify_rules || verify_groups) && !outcomes)
    outcomes = std::make_unique<PolicyOutcomes>();
  if (outcomes) {
    const size_t groups = policy.groups->structured() ? policy.document->groups.size() : 0;
    reserveBoundedOutputBytes(groups * sizeof(GroupOutcome) +
                              ruleset_content.size() * sizeof(RuleOutcome));
    if (structured && parsed.explain_mode) {
      outcomes->node_count = nodes.size();
      const size_t count = std::min(nodes.size(), kNodeDetailLimit);
      reserveBoundedOutputBytes(count * sizeof(NodeOutcome));
      outcomes->nodes.resize(count);
    }
    outcomes->groups.resize(groups);
    outcomes->rules.resize(ruleset_content.size());
    if (structured && compiled.rules) {
      for (size_t i = 0; i < outcomes->rules.size(); ++i)
        outcomes->rules[i].option_omitted =
            omitsNoResolve(client.kind, compiled.rules->entries.at(i));
    }
  }
  const ExportPlan groups(compiled.groups, outcomes.get());
  static const GroupPlan list_groups;
  std::vector<RulesetContent> dummy_ruleset;
  // The async flow supplies an already rendered base. Rendering it twice
  // could reinterpret template syntax introduced by a substitution.
  auto renderBase = [&]() {
    if (structured && ext.nodelist && !client.ssSub())
      return 0;
    const bool explicit_base = structured && base_context == FetchContext::PublicRequest;
    bool failed = false;
    int status = 0;
    if (resolved_base_content) {
      base_content = *resolved_base_content;
    } else {
      auto source = fetchFile(compiled.base.path, proxy, settings.cacheConfig,
                              true, base_context);
      if (explicit_base && source.empty())
        failed = true;
      else
        status = render_template(source, template_arguments, base_content,
                                 settings.templatePath, base_context,
                                 structured ? &failed : nullptr);
    }
    if (structured && client.kind == TargetKind::SingBox &&
        !ext.nodelist) {
      const auto first = base_content.find_first_not_of(" \t\r\n");
      if (first == std::string::npos || base_content[first] != '{')
        failed = true;
    }
    if (structured && (failed || status || (explicit_base && base_content.empty()))) {
      base_content = "Invalid policy base template.\n策略基础模板无效。";
      return 1;
    }
    return status;
  };

  std::string &managed_url = generation.managed_url;
  // Preserve a profile URL across refreshes. Reconstruct the conversion
  // URL only for requests without a usable profile override.
  managed_url = base64Decode(getUrlArg(argument, "profile_data"));
  generation.managed_url_from_profile_data = !managed_url.empty();
  if (managed_url.empty())
    managed_url = settings.managedConfigPrefix +
                  subscriptionRoute(parsed.dialect) + "?" + joinArguments(argument);

  auto prependManagedConfig = [&](bool include_interval) {
    if (ext.nodelist)
      return;
    if (settings.writeManagedConfig && !settings.managedConfigPrefix.empty())
      generation.managed_url_used = true;
    if (!generation.managed_url_used || (structured && output.empty()))
      return;
    // The prefix and the joined string coexist with the retained body.
    // Reserve headroom for both allocations before building the header.
    if (output.capacity() > max_output_bytes)
      throw BoundedOutputExceeded();
    BoundedOutputSink prefix((max_output_bytes - output.capacity()) / 2);
    prefix.append("#!MANAGED-CONFIG ");
    prefix.append(managed_url);
    if (include_interval) {
      prefix.append(" interval=");
      prefix.append(std::to_string(policy.update_interval));
    }
    prefix.append(" strict=");
    prefix.append(policy.update_strict ? "true" : "false");
    prefix.append("\n\n");
    output = boundedConcatWithRetained(prefix.release(), output,
                                       max_output_bytes);
  };

  proxy = parseProxy(settings.proxyConfig, settings.proxyBypass);
  // The asynchronous flow already rendered its base. Synchronous requests
  // must bind template variables before lending input storage to the exporter.
  if (!resolved_base_content)
    prepareTargetTemplateArguments(parsed, policy);
  ExportBinding binding(policy.output, ext);
  ClashExport clash_output{policy.provider_health_interval};
  std::string log_target = std::string("生成目标：") + client.label;
  if (client.kind == TargetKind::Surge)
    log_target += " " + std::to_string(parsed.surge_version);
  writeLog(LOG_LEVEL_INFO, log_target);
  switch (client.kind) {
  case TargetKind::Clash:
  case TargetKind::ClashR:
    response.headers["profile-update-interval"] =
        std::to_string(policy.update_interval / 3600);
    if (!ext.nodelist && renderBase() != 0) {
      *status_code = 400;
      return {true, base_content};
    }
    output = generateClashConfig(nodes, base_content, ruleset_content,
                                 groups, client.kind == TargetKind::ClashR,
                                 ext, max_output_bytes, clash_output);
    if (structured) {
      parsed.explain.generated_node_count = clash_output.emitted_nodes;
      parsed.explain.unsupported_node_count = nodes.size() - clash_output.emitted_nodes;
    }
    if (!ext.nodelist) {
      if (parsed.explain_mode) {
        for (size_t i = 0; i < ext.providers.size(); ++i)
          if (!parsed.explain.providers[i].name_generated)
            parsed.explain.providers[i].path = ext.providers[i].path;
      }
      if (!ext.external_rule_error.empty()) {
        *status_code = 400;
        return {true, ext.external_rule_error};
      }
    }
    break;

  case TargetKind::Surge:
    if (!ext.nodelist && renderBase() != 0) {
      *status_code = 400;
      return {true, base_content};
    }
    output = generateSurgeConfig(nodes, base_content,
                          ext.nodelist ? dummy_ruleset : ruleset_content,
                          ext.nodelist ? ExportPlan(list_groups, outcomes.get()) : groups,
                          parsed.surge_version, ext, max_output_bytes);
    recordGenerationStats(parsed.explain, ext.surge_generation_stats,
                          "SURGE_NODE_GENERATION");
    if (!ext.surge_policy_paths.empty() &&
        ext.surge_generation_stats.remote_references_emitted == 0) {
      *status_code = 400;
      return {true,
              "Invalid request: the Surge policy-path subscription was not "
              "selected by any compatible proxy group.\n"
              "无效请求：没有兼容的策略组选择该 Surge policy-path 订阅。"};
    }
    prependManagedConfig(policy.update_interval != 0);
    break;

  case TargetKind::Surfboard:
    if (renderBase() != 0) {
      *status_code = 400;
      return {true, base_content};
    }
    output = generateSurgeConfig(nodes, base_content, ruleset_content,
                          groups, -3, ext,
                          max_output_bytes);
    recordGenerationStats(parsed.explain, ext.surfboard_generation_stats,
                          "SURFBOARD_NODE_GENERATION");
    if (!ext.surfboard_policy_paths.empty() &&
        ext.surfboard_generation_stats.remote_references_emitted == 0) {
      *status_code = 400;
      return {true,
              "Invalid request: the Surfboard policy-path subscription was "
              "not selected by any compatible proxy group.\n"
              "无效请求：没有兼容的策略组选择该 Surfboard policy-path "
              "订阅。"};
    }
    prependManagedConfig(policy.update_interval > 0);
    break;

  case TargetKind::Stash: {
    if (renderBase() != 0) {
      *status_code = 400;
      return {true, base_content};
    }
    output = generateStashConfig(nodes, base_content, ruleset_content,
                          groups, ext, max_output_bytes);
    const auto &rules = ext.stash_rule_stats;
    parsed.explain.rule_provider_count = rules.final_provider_count;
    parsed.explain.inline_rule_source_count = rules.inline_sources;
    parsed.explain.expanded_rule_source_count = rules.expanded_sources;
    parsed.explain.unsupported_ruleset_count = rules.unsupported_sources;
    if (!ext.external_rule_error.empty()) {
      *status_code = 400;
      return {true, ext.external_rule_error};
    }
    if (ext.stash_proxy_providers.size() !=
        ext.target_generation_stats.remote_references_emitted) {
      *status_code = 400;
      return {true,
              "Invalid request: every Stash proxy-provider must be selected "
              "by a compatible proxy group.\n"
              "无效请求：每个 Stash proxy-provider 都必须被兼容的策略组"
              "选中。"};
    }
    break;
  }

  case TargetKind::Mellow:
    if (renderBase() != 0) {
      *status_code = 400;
      return {true, base_content};
    }
    output = generateMellowConfig(nodes, base_content, ruleset_content,
                           groups, ext, max_output_bytes);
    break;

  case TargetKind::SSSub:
    if (renderBase() != 0) {
      *status_code = 400;
      return {true, base_content};
    }
    output = generateSSSub(base_content, nodes, ext, max_output_bytes, groups);
    break;

  case TargetKind::SingleLink:
    output = generateSingle(nodes, client.single_link_types, ext, max_output_bytes, groups);
    break;

  case TargetKind::V2RayN:
  case TargetKind::V2RayNG:
    output = generateV2RayClient(nodes,
                                client.kind == TargetKind::V2RayN
                                    ? V2RayClientTarget::V2RayN
                                    : V2RayClientTarget::V2RayNG,
                                ext, max_output_bytes, groups);
    break;

  case TargetKind::Shadowrocket:
    output = generateShadowrocket(nodes, ext, max_output_bytes, groups);
    break;

  case TargetKind::Quan:
    if (!ext.nodelist) {
      if (renderBase() != 0) {
        *status_code = 400;
        return {true, base_content};
      }
    }
    output = generateQuanConfig(nodes, base_content, ruleset_content,
                         groups, ext, max_output_bytes);
    break;

  case TargetKind::QuanX:
    if (!ext.nodelist) {
      if (renderBase() != 0) {
        *status_code = 400;
        return {true, base_content};
      }
    }
    output = generateQuanXConfig(nodes, base_content, ruleset_content,
                          groups, ext, max_output_bytes);
    break;

  case TargetKind::Loon:
    if (!ext.nodelist) {
      if (renderBase() != 0) {
        *status_code = 400;
        return {true, base_content};
      }
    }
    output = generateLoonConfig(nodes, base_content, ruleset_content,
                         groups, ext, max_output_bytes);
    recordGenerationStats(parsed.explain, ext.loon_generation_stats,
                          "LOON_NODE_GENERATION");
    if (!ext.loon_remote_proxies.empty() &&
        ext.loon_generation_stats.remote_references_emitted == 0) {
      *status_code = 400;
      return {true,
              "Invalid request: no compatible Loon proxy group selected "
              "the Remote Proxy subscription.\n"
              "无效请求：没有兼容的 Loon 策略组选择 Remote Proxy 订阅。"};
    }
    break;

  case TargetKind::SSD:
    output = generateSSD(nodes, group_name, subscription_info, ext,
                        max_output_bytes, groups);
    break;

  case TargetKind::SingBox:
    if (!ext.nodelist) {
      if (renderBase() != 0) {
        *status_code = 400;
        return {true, base_content};
      }
    }
    output = generateSingBoxConfig(nodes, base_content, ruleset_content,
                            groups, ext,
                            max_output_bytes);
    break;

  default:
    *status_code = 500;
    return {true,
            "Internal error: target passed validation but no generator handled "
            "it.\n"
            "内部错误：target 已通过校验，但没有对应的生成器处理它。\n"
            "Please report this request to the service maintainer.\n"
            "请将该请求反馈给服务维护者。"};
  }

  // A native remote reference is usable output even when no individual
  // nodes could be serialized for this target.
  if (client.parserMode() == NodeParserMode::LegacyOnly) {
    const TargetGenerationStats &stats = ext.target_generation_stats;
    recordGenerationStats(parsed.explain, stats,
                          "TARGET_NODE_GENERATION target=" + target);
    if (stats.input_nodes > 0 && stats.emitted_nodes == 0 &&
        stats.remote_references_emitted == 0) {
      *status_code = 400;
      return {true,
              "Invalid request: none of the parsed proxy nodes can be "
              "represented by the selected output target.\n"
              "无效请求：解析到的代理节点均无法由所选输出目标表示。"};
    }
  }

  if (structured && parsed.explain_mode && !parsed.tls13.is_undef()) {
    // An accepted request switch does not imply every exporter serialized
    // it. Only actual writes above count toward the whole-request status.
    for (auto &node : outcomes->nodes) {
      auto &field = node.fields[static_cast<size_t>(NodeField::Tls13)];
      if (node.decision != Decision::Unsupported && field == NodeFieldAction::Absent) {
        field = NodeFieldAction::Unsupported;
        if (node.decision == Decision::Native) {
          node.decision = Decision::Approximate;
          node.reason = NodeReason::Tls13;
        }
      }
    }
  }

  // Compare the actual members before fallback. A client-managed resource
  // counts even when its nodes will only be available on the client.
  if (verify_groups) {
    for (const auto &entry : groups.entries()) {
      const auto &group = outcomes->groups.at(entry.input_index);
      if (compiled.compatibility.reject_empty_groups &&
          (!group.emitted || (!group.local_members && !group.remote_references))) {
        response.status_code = 400;
        response.headers["Cache-Control"] = "private, no-store";
        return {true, "Empty policy group / 策略组为空 (group_index=" +
                          std::to_string(entry.input_index) + ").\n"};
      }
      if (compiled.compatibility.reject_approximate &&
          probeSettingsLost(entry.projection, group)) {
        response.status_code = 400;
        response.headers["Cache-Control"] = "private, no-store";
        return {true, "Policy forbids losing probe settings / 策略不允许丢失探测设置 (group_index=" +
                          std::to_string(entry.input_index) + ").\n"};
      }
    }
  }

  // A partial result must not replace a working local artifact. Count
  // actual output paths, including client-managed rules with no local data.
  if (verify_rules &&
      std::any_of(outcomes->rules.begin(), outcomes->rules.end(), [](const auto &rule) {
        return rule.limited;
      })) {
    response.status_code = 400;
    return {true, "Policy generation would truncate rules.\n规则数量上限会截断生成结果。"};
  }
  if (verify_rules &&
      std::any_of(outcomes->rules.begin(), outcomes->rules.end(), [](const auto &rule) {
        return !rule.emitted();
      })) {
    response.status_code = 400;
    return {true, "A policy rule source produced no output.\n策略规则来源未产生输出。"};
  }
  if (structured && output.empty()) {
    response.status_code = 400;
    return {true, "Policy generation produced no configuration.\n策略生成结果为空。"};
  }
  if (compiled.compatibility.reject_unsupported_nodes &&
      (client.mihomo()
           ? clash_output.emitted_nodes != nodes.size()
           : ext.target_generation_stats.unsupported_nodes() != 0)) {
    response.status_code = 400;
    return {true, "This policy disallows dropping unsupported nodes.\n"
                  "此策略不允许跳过目标客户端不支持的节点。"};
  }

  // The asynchronous caller owns upload scheduling. Defer only the
  // destination metadata and keep a single copy of the generated output.
  if (deferred_uploads)
    deferred_uploads->clear();
  if (parsed.upload) {
    auto pending = planUpload(parsed, ext.nodelist);
    if (deferred_uploads)
      deferred_uploads->push_back(std::move(pending));
    else if (uploadGist(pending.name, pending.path, output,
                        pending.write_manage_url) != 0)
      writeLog(LOG_LEVEL_WARNING,
               "GIST_OPTIONAL_UPLOAD_FAILED action=return-conversion-result");
  }
  writeLog(LOG_LEVEL_INFO, "生成完成。");
  return {};
} catch (const PolicyNameConflict &) {
  response.status_code = 400;
  response.content_type = "text/plain; charset=utf-8";
  response.headers["Cache-Control"] = "private, no-store";
  return {true, "An emitted node name conflicts with a policy group or built-in action.\n"
                "生成的节点名与策略组或内置动作冲突。"};
} catch (const RulesetConversionError &error) {
  response.status_code = 400;
  response.content_type = "text/plain; charset=utf-8";
  return {true, std::string("Cannot convert ruleset / 无法转换规则集：") +
                    error.what()};
}

std::string assembleSubResponse(
    Request &request, Response &response, const Settings &settings,
    ParsedSubRequest &parsed, EffectiveSubPolicy &policy,
    ExecutionState &fetch_plan, TargetGenerationState &generation,
    size_t max_output_bytes) {
  auto &argument = request.argument;
  std::string &argTarget = parsed.target;
  bool explainMode = parsed.explain_mode;
  SubExplainReport &explain = parsed.explain;
  if (explain.mapped_groups || explain.skipped_groups ||
      explain.adjusted_probes)
    writeLog(LOG_LEVEL_WARNING,
             "POLICY_GROUP_PROJECTION mapped=" +
                 std::to_string(explain.mapped_groups) +
                 " skipped=" + std::to_string(explain.skipped_groups) +
                 " adjusted_probes=" + std::to_string(explain.adjusted_probes));
  tribool &argClashNewField = parsed.clash_new_field;
  int intSurgeVer = parsed.surge_version;
  std::string &argGroupName = parsed.group_name;
  std::string &argUploadPath = parsed.upload_path;
  std::string &argIncludeRemark = parsed.include_remark;
  std::string &argExcludeRemark = parsed.exclude_remark;
  std::string &argFilename = parsed.filename;
  std::string &argRenames = parsed.renames;
  tribool &argUpload = parsed.upload;
  tribool &argAddEmoji = parsed.add_emoji;
  tribool &argRemoveEmoji = parsed.remove_emoji;
  tribool &argAppendType = parsed.append_type;
  tribool &argSort = parsed.sort;
  tribool &argUseSortScript = parsed.use_sort_script;
  tribool &argGenClashScript = parsed.generate_clash_script;
  tribool &argEnableInsert = parsed.enable_insert;
  tribool &argFilterDeprecated = parsed.filter_deprecated;
  tribool &argExpandRulesets = parsed.expand_rulesets;
  tribool &argAppendUserinfo = parsed.append_userinfo;
  tribool &argPrependInsert = parsed.prepend_insert;
  tribool &argGenClassicalRuleProvider =
      parsed.generate_classical_rule_provider;
  tribool &argProviderProxyDirect = parsed.provider_proxy_direct;
  string_array &lIncludeRemarks = policy.include_remarks;
  string_array &lExcludeRemarks = policy.exclude_remarks;
  const TargetOptions &ext = policy.view().target;
  const auto &execution = fetch_plan.exporter;
  int interval = policy.update_interval;
  bool strict = policy.update_strict;
  std::map<std::string, std::string> &provider_headers =
      policy.provider_headers;
  bool userProvidedExternalConfig =
      fetch_plan.user_provided_external_config;
  std::string &output_content = generation.output;
  std::string &managed_url = generation.managed_url;

  // Selected request headers can change provider output for the same URL.
  // Vary on the names without echoing header values.
  for (const auto &[name, value] : provider_headers) {
    (void)value;
    appendVaryHeader(response, name);
  }

  if (explainMode) {
    auto hasArg = [&](const std::string &name) {
      return argument.find(name) != argument.end();
    };
    auto rawArg = [&](const std::string &name) {
      return getUrlArg(argument, name);
    };
    // The sensitive flag redacts the raw argument only. Callers must supply
    // a safe summary for the effective value, which remains visible.
    auto addParameter = [&](const std::string &name,
                            const std::string &effective_value,
                            const std::string &status,
                            const std::string &note,
                            bool sensitive = false,
                            const std::string &source = "request") {
      if (!hasArg(name))
        return;
      std::string raw_value = rawArg(name);
      SubExplainParameter parameter;
      parameter.name = name;
      parameter.present = true;
      parameter.source = source;
      parameter.status = status;
      parameter.value_preview = previewExplainValue(raw_value, sensitive);
      parameter.value_hash.clear();
      parameter.raw_length = raw_value.size();
      parameter.value_length = raw_value.size();
      parameter.effective_value = previewExplainValue(effective_value, false);
      parameter.note = note;
      parameter.sensitive = sensitive;
      explain.recognized_parameters.push_back(std::move(parameter));
    };
    auto addSwitchParameter = [&](const std::string &name, bool effective_value,
                                  const tribool &arg_value,
                                  const std::string &note = "") {
      addParameter(name, boolString(effective_value),
                   arg_value.is_undef() ? "defaulted" : "applied", note);
    };
    auto addConfigSection = [&](const std::string &name,
                                const std::string &source,
                                const std::string &status,
                                const std::string &detail) {
      SubExplainConfigSection section;
      section.name = name;
      section.source = source;
      section.status = status;
      section.detail = detail;
      explain.effective_config_sections.push_back(std::move(section));
    };

    addParameter("target", argTarget,
                 explain.requested_target != argTarget ? "resolved" : "applied",
                 explain.requested_target != argTarget
                     ? "target=auto was resolved from the User-Agent"
                     : "");
    addParameter("url",
                 std::to_string(explain.raw_url_count) +
                     " source item(s), " +
                     std::to_string(explain.subscription_url_count) +
                     " subscription(s), " +
                     std::to_string(explain.node_link_count) +
                     " node link(s); sources: " +
                     summarizeExplainSourceList(rawArg("url")),
                 "applied",
                 "Sensitive values are redacted; use lengths and structural "
                 "summaries to compare inputs.",
                 true);
    addParameter("explain", "true", "applied",
                 "The request returned a JSON diagnostic report.");
    addParameter("ver", std::to_string(intSurgeVer), "applied",
                 "Surge-compatible target version.");
    addParameter("new_name", boolString(ext.clash_new_field_name),
                 argClashNewField.is_undef() ||
                         argClashNewField.get(false) == ext.clash_new_field_name
                     ? "applied"
                     : "overridden",
                 "Mihomo-compatible field names are forced for Clash output.");
    addParameter("group", argGroupName,
                 argGroupName.empty() ? "ignored" : "applied",
                 "Overrides the group name on direct nodes.");
    addParameter("upload_path",
                 argUploadPath.empty() ? "not provided" : "provided",
                  argUpload ? "applied" : "ignored",
                  "Only used when upload is effective.", true);
    addParameter("include", argIncludeRemark,
                 !argIncludeRemark.empty() && regValid(argIncludeRemark)
                     ? "applied"
                     : "ignored",
                 "Used as node/provider include filter when valid.");
    addParameter("exclude", argExcludeRemark,
                 !argExcludeRemark.empty() && regValid(argExcludeRemark)
                     ? "applied"
                     : "ignored",
                 "Used as node/provider exclude filter when valid.");
    const std::string route = subscriptionRoute(parsed.dialect);
    const auto ignored = "This compatibility parameter is not consumed by " + route + ".";
    addParameter("groups", "not consumed", "ignored", ignored, true);
    addParameter("ruleset", "not consumed", "ignored", ignored, true);
    const bool request_config_provided = !parsed.external_config.empty();
    std::string config_effective = explain.external_config_loaded
                                       ? "loaded"
                                       : "not loaded";
    if (explain.fallback_config_used)
      config_effective = "fallback loaded";
    if (!rawArg("config").empty())
      config_effective +=
          "; requested source: " + summarizeUrlForLog(rawArg("config"));
    const std::string config_status =
        explain.fallback_config_used
            ? "overridden"
            : (request_config_provided
                   ? (explain.external_config_loaded ? "applied" : "ignored")
                   : (explain.external_config_loaded ? "defaulted"
                                                     : "ignored"));
    const std::string config_source =
        explain.fallback_config_used
            ? "fallback"
            : (request_config_provided
                   ? "request"
                   : (explain.external_config_loaded ? "default" : "request"));
    addParameter("config", config_effective, config_status,
                 explain.fallback_config_used
                     ? "User config failed and a fallback config was loaded."
                     : "External config URL or data source.",
                 true, config_source);
    const bool request_device_id_applied = !parsed.device_id.empty();
    const bool effective_device_id_configured = !ext.quanx_dev_id.empty();
    addParameter(
        "dev_id",
        effective_device_id_configured ? "configured" : "not configured",
        request_device_id_applied
            ? "applied"
            : (effective_device_id_configured ? "defaulted" : "ignored"),
        request_device_id_applied
            ? "Quantumult X device ID."
            : (effective_device_id_configured
                   ? "Empty request value; the configured device ID remained "
                     "effective."
                   : "No effective Quantumult X device ID is configured."),
        true, request_device_id_applied
                  ? "request"
                  : (effective_device_id_configured ? "default" : "request"));
    addParameter("filename", argFilename, "ignored",
                 "Content-Disposition is not emitted for explain JSON.");
    addParameter("interval", std::to_string(interval), "applied",
                 "Effective update interval in seconds.");
    addParameter("strict", boolString(strict), "applied",
                 "Managed config strict flag.");
    addParameter("rename", std::to_string(ext.nodes.rename_array.size()) +
                               " rename rule(s)",
                  argRenames.empty() ? "ignored" : "applied",
                  "Request rename rules override configured rename rules.",
                  true);
    addParameter("filter_script", "not used", "ignored",
                 "Public requests cannot provide executable filter scripts.",
                 true);
    addParameter("provider_headers",
                 std::to_string(provider_headers.size()) +
                     " explicitly selected header(s)",
                 provider_headers.empty() ? "ignored" : "applied",
                 "Only named, present, non-reserved request headers are "
                 "copied into generated Clash or Stash proxy-providers.");
    addParameter("upload", boolString(argUpload), explain.upload_suppressed
                                                    ? "suppressed"
                                                    : "applied",
                 explain.upload_suppressed
                     ? "Uploads are disabled in explain mode."
                     : "");
    // A provider-only response has no local node names to transform.
    // Report the provider switch separately from the node defaults.
    const bool only_clash_providers =
        !execution.providers.empty() && explain.total_node_count == 0;
    if (!settings.emojiEnabled) {
      for (const char *name : {"emoji", "add_emoji", "remove_emoji"})
        addParameter(name, "false", "ignored",
                     "Emoji addition and removal are disabled by "
                     "emojis.enabled in the backend configuration.");
    } else {
      addParameter(
          "emoji", boolString(only_clash_providers ? ext.provider_emoji_enabled
                                                  : ext.nodes.add_emoji),
          "applied",
          execution.providers.empty()
              ? "Sets add_emoji and remove_emoji together."
              : "Clash providers require explicit emoji=true; server-parsed "
                "nodes keep the original emoji behavior.");
      if (only_clash_providers) {
        for (const char *name : {"add_emoji", "remove_emoji"})
          addParameter(name, boolString(ext.provider_emoji_enabled), "ignored",
                       "Clash provider emoji processing is controlled by emoji, "
                       "not the independent switches.");
      } else {
        addSwitchParameter("add_emoji", ext.nodes.add_emoji, argAddEmoji);
        addSwitchParameter("remove_emoji", ext.nodes.remove_emoji, argRemoveEmoji);
      }
    }
    addSwitchParameter("append_type", ext.nodes.append_proxy_type, argAppendType);
    addSwitchParameter("tfo", ext.nodes.tfo.get(false), ext.nodes.tfo);
    addSwitchParameter("udp", ext.nodes.udp.get(false), ext.nodes.udp);
    addParameter("list", boolString(ext.nodelist), "applied",
                  ext.nodelist
                      ? "Explicit node-list mode expands subscription sources."
                      : (parsed.target_descriptor->kind == TargetKind::QuanX
                             ? "Quantumult X full-config output uses client-managed "
                               "server_remote resources when the request can be "
                               "represented without losing advanced semantics."
                             : (parsed.target_descriptor->kind == TargetKind::Stash
                                    ? "Stash full-config output uses named client-managed "
                                      "proxy-providers when the request can be represented "
                                      "without losing advanced semantics."
                                    : "Clash-compatible output defaults to provider mode.")));
    addSwitchParameter("sort", ext.nodes.sort_flag, argSort);
    addParameter("sort_script",
                 argUseSortScript ? "enabled" : "disabled",
                 argUseSortScript ? "applied" : "ignored",
                 "Uses configured sort script when sorting is enabled.");
    addSwitchParameter("script", ext.clash_script, argGenClashScript);
    addSwitchParameter("insert", argEnableInsert.get(settings.enableInsert),
                       argEnableInsert);
    addSwitchParameter("scv", ext.nodes.skip_cert_verify.get(false),
                       ext.nodes.skip_cert_verify);
    addSwitchParameter("fdn", ext.nodes.filter_deprecated, argFilterDeprecated);
    addSwitchParameter("expand", explain.expand_rulesets, argExpandRulesets);
    addSwitchParameter("append_info",
                       argAppendUserinfo.get(settings.appendUserinfo),
                       argAppendUserinfo);
    addSwitchParameter("prepend", argPrependInsert.get(settings.prependInsert),
                       argPrependInsert);
    addSwitchParameter("classic", ext.clash_classical_ruleset,
                       argGenClassicalRuleProvider);
    if (explain.policy_outcomes && !parsed.tls13.is_undef()) {
      const auto written = explain.policy_outcomes->tls13_written;
      const char *status = !written ? "ignored" :
          written < explain.generated_node_count ? "partial" : "applied";
      addParameter("tls13", boolString(ext.nodes.tls13.get(false)), status,
                   "Exported tls13 on " + std::to_string(written) + " of " +
                       std::to_string(explain.generated_node_count) + " emitted nodes.");
    } else {
      addSwitchParameter("tls13", ext.nodes.tls13.get(false), ext.nodes.tls13);
    }
    addSwitchParameter("provider_proxy_direct", ext.provider_proxy_direct,
                       argProviderProxyDirect);
    std::string profile_effective = "not used";
    std::string profile_status = "ignored";
    std::string profile_source = "request";
    std::string profile_note =
        "This target did not emit a managed configuration URL.";
    if (generation.managed_url_used) {
      profile_effective = generation.managed_url_from_profile_data
                              ? "provided"
                              : "generated";
      profile_effective += "; source: " + summarizeUrlForLog(managed_url);
      profile_status = generation.managed_url_from_profile_data
                           ? "applied"
                           : "defaulted";
      profile_source = generation.managed_url_from_profile_data ? "request"
                                                                 : "global";
      profile_note = generation.managed_url_from_profile_data
                         ? "Managed configuration URL override."
                         : "A managed configuration URL was generated.";
    }
    addParameter("profile_data", profile_effective, profile_status,
                 profile_note, true, profile_source);
    addParameter("token", "not used", "ignored",
                 "Token authentication is disabled.", true);

    // Recognized options can be ignored for a specific target. Keep them
    // out of the unknown list even when no effective value was recorded.
    const std::unordered_set<std::string> known_parameters = {
        "target", "url", "ver", "new_name", "group", "upload_path",
        "include", "exclude", "groups", "ruleset", "config", "dev_id",
        "filename", "interval", "strict", "rename", "filter_script",
        "upload", "emoji", "add_emoji", "remove_emoji", "append_type",
        "tfo", "udp", "list", "sort", "sort_script", "script", "insert",
        "scv", "fdn", "expand", "append_info", "prepend", "classic",
        "tls13", "provider_proxy_direct", "provider_headers", "explain",
        "profile_data", "token"};
    for (const auto &arg : argument) {
      if (known_parameters.find(arg.first) != known_parameters.end())
        continue;
      SubExplainParameter parameter;
      parameter.name = explainParameterName(arg.first);
      parameter.present = true;
      parameter.source = "request";
      parameter.status = "ignored";
      parameter.value_preview = previewExplainValue(arg.second, true);
      parameter.value_hash.clear();
      parameter.raw_length = arg.second.size();
      parameter.value_length = arg.second.size();
      parameter.effective_value = "";
      parameter.note = parameter.name == "[redacted-name]"
                           ? "The parameter name and value were redacted."
                           : "This parameter is not recognized by " + route +
                                 "; its value was redacted.";
      parameter.sensitive = true;
      explain.unrecognized_parameters.push_back(std::move(parameter));
    }

    if (explain.fallback_config_used)
      explain.effective_config_source = "fallback";
    else if (explain.external_config_loaded && userProvidedExternalConfig)
      explain.effective_config_source = "request";
    else if (explain.external_config_loaded && !settings.defaultExtConfig.empty())
      explain.effective_config_source = "default";
    else if (userProvidedExternalConfig)
      explain.effective_config_source = "request_failed";
    else
      explain.effective_config_source = "none";

    if (explain.external_config_provided || explain.external_config_loaded) {
      addConfigSection("external_config", explain.effective_config_source,
                       explain.external_config_loaded ? "loaded" : "not_loaded",
                       explain.fallback_config_used
                           ? "Fallback config was used."
                           : (userProvidedExternalConfig
                                  ? "User-provided config was evaluated."
                                  : "Default external config was evaluated."));
    }
    addConfigSection("base_template", explain.base_fetch_context, "selected",
                     "Base template fetch context for target " + argTarget +
                         ".");
    if (explain.rule_generator_enabled)
      addConfigSection("rulesets", explain.ruleset_fetch_context, "loaded",
                       std::to_string(explain.ruleset_count) +
                           " ruleset(s).");
    if (explain.custom_group_count)
      addConfigSection("custom_groups", "effective", "loaded",
                       std::to_string(explain.custom_group_count) +
                           " custom group(s).");
    if (!ext.nodes.rename_array.empty())
      addConfigSection("rename", argRenames.empty() ? "configured" : "request",
                       "loaded",
                       std::to_string(ext.nodes.rename_array.size()) +
                           " rename rule(s).");
    if (!ext.nodes.emoji_array.empty())
      addConfigSection("emoji", "configured", "loaded",
                       std::to_string(ext.nodes.emoji_array.size()) +
                           " emoji rule(s).");
    if (!lIncludeRemarks.empty() || !lExcludeRemarks.empty())
      addConfigSection("filters", "effective", "loaded",
                       std::to_string(lIncludeRemarks.size()) +
                           " include filter(s), " +
                           std::to_string(lExcludeRemarks.size()) +
                           " exclude filter(s).");
    if (explain.provider_count)
      addConfigSection("proxy_providers", "request", "generated",
                       std::to_string(explain.provider_count) +
                           " provider(s).");
    if (explain.remote_subscription_count) {
      std::string remote_section = "quanx_server_remote";
      if (explain.remote_subscription_backend == "surge-policy-path")
        remote_section = "surge_policy_path";
      else if (explain.remote_subscription_backend ==
               "surfboard-policy-path")
        remote_section = "surfboard_policy_path";
      else if (explain.remote_subscription_backend == "loon-remote-proxy")
        remote_section = "loon_remote_proxy";
      else if (explain.remote_subscription_backend ==
               "stash-proxy-provider")
        remote_section = "stash_proxy_provider";
      addConfigSection(remote_section, "request", "generated",
                       std::to_string(explain.remote_subscription_count) +
                           " remote resource(s); node-name transformations run "
                           "only in the client or its configured resource parser.");
    }
    if (explain.managed_config)
      addConfigSection("managed_config", "global", "enabled",
                       "Managed config prefix is available.");

    if (parsed.dialect == ConfigDialect::Policy) {
      addConfigSection("policy", "sce/v1", "applied",
                       "mapped_groups=" + std::to_string(explain.mapped_groups) +
                       " skipped_groups=" + std::to_string(explain.skipped_groups) +
                       " adjusted_probes=" + std::to_string(explain.adjusted_probes));
    }
    explain.output_bytes = output_content.size();
    writeLog(LOG_LEVEL_INFO,
             "已生成 " + route + " explain JSON 诊断结果：target=" + argTarget +
                 ", status=" + std::to_string(response.status_code) +
                 ", providers=" + std::to_string(explain.provider_count) +
                 ", remote_resources=" +
                 std::to_string(explain.remote_subscription_count) +
                 ", nodes=" + std::to_string(explain.total_node_count) +
                 ", recognized_params=" +
                 std::to_string(explain.recognized_parameters.size()) +
                 ", unrecognized_params=" +
                 std::to_string(explain.unrecognized_parameters.size()) + "。");
    // Explain returns a diagnostic document, not the generated target body.
    // Release that potentially large body before allocating the bounded JSON
    // staging/result pair so the force_max owner envelope is not triple-held.
    std::string().swap(output_content);
    response.content_type = "application/json; charset=utf-8";
    return serializeSubExplainReport(explain, response, *fetch_plan.target,
                                     max_output_bytes);
  }
  if (!argFilename.empty())
    response.headers.emplace("Content-Disposition",
                             "attachment; filename=\"" + argFilename +
                                 "\"; filename*=utf-8''" +
                                 urlEncode(argFilename));
  return std::move(output_content);
}

} // namespace subscription
