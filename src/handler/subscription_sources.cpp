#include "conversion_stages.h"

#include <algorithm>
#include <iterator>
#include <utility>

#include "handler/import_lines.h"
#include "handler/settings_view.h"
#include "handler/webget.h"
#include "parser/subparser.h"
#include "parser/subscription_userinfo.h"
#include "script/script_quickjs.h"
#include "utils/bounded_output.h"
#include "utils/file.h"
#include "utils/logger.h"
#include "utils/md5/md5_interface.h"
#include "utils/network.h"
#include "utils/redact.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/string.h"

namespace subscription {

static string_icase_map buildSubscriptionRequestHeaders() {
  string_icase_map headers;
  headers.emplace("User-Agent", "clash.meta");
  return headers;
}

static std::string buildProviderRemarkFilter(const string_array &rules) {
  string_array valid_rules;
  for (const std::string &rule : rules) {
    if (!rule.empty() && regValid(rule))
      valid_rules.emplace_back(rule);
  }

  if (valid_rules.empty())
    return "";
  if (valid_rules.size() == 1)
    return valid_rules.front();

  return "(" + join(valid_rules, ")|(") + ")";
}

static std::string providerIntervalScopeError(size_t item_index) {
  const std::string item = std::to_string(item_index + 1);
  return "Invalid request: interval: for URL item #" + item +
         " is only valid for subscription links that generate Clash/ClashR "
         "proxy-providers, Quantumult X server_remote resources, Surge "
         "policy-path resources, or Stash proxy-providers.\n"
         "无效请求：第 " + item +
         " 个 url 项的 interval: 仅适用于会生成 Clash/ClashR "
         "proxy-provider、Quantumult X server_remote、Surge policy-path "
         "或 Stash proxy-provider 资源的订阅链接。";
}

static std::string providerDirectScopeError(size_t item_index) {
  const std::string item = std::to_string(item_index + 1);
  return "Invalid request: proxy_direct: for URL item #" + item +
         " is only valid for subscription links that generate Clash/ClashR "
         "proxy-providers.\n"
         "无效请求：第 " + item +
         " 个 url 项的 proxy_direct: 仅适用于会生成 Clash/ClashR "
         "proxy-provider 的订阅链接。";
}

static const char *remoteResourceLabel(RemoteSubscriptionMode mode) {
  switch (mode) {
  case RemoteSubscriptionMode::QuanXServerRemote:
    return "Quantumult X";
  case RemoteSubscriptionMode::SurgePolicyPath:
    return "Surge policy-path";
  case RemoteSubscriptionMode::SurfboardPolicyPath:
    return "Surfboard policy-path";
  case RemoteSubscriptionMode::LoonRemoteProxy:
    return "Loon Remote Proxy";
  case RemoteSubscriptionMode::StashProxyProvider:
    return "Stash proxy-provider";
  default:
    return "";
  }
}

static std::string remoteSourceError(size_t item_index,
                                     RemoteSubscriptionMode mode) {
  const std::string item = std::to_string(item_index + 1);
  const std::string resource = remoteResourceLabel(mode);
  const bool quanx = mode == RemoteSubscriptionMode::QuanXServerRemote;
  return "Invalid request: " + resource +
         (quanx ? " remote subscription item #" : " subscription item #") + item +
         " contains an unescaped space or control character.\n"
         "无效请求：第 " + item + " 个 " + resource +
         (quanx ? " 远程订阅项" : " 订阅项") + "包含未转义空格或控制字符。";
}

static std::string surgePolicyPathIntervalError(size_t item_index) {
  const std::string item = std::to_string(item_index + 1);
  return "Invalid request: interval: for Surge policy-path item #" + item +
         " must be greater than zero. Omit it to use the client default.\n"
         "无效请求：第 " + item +
         " 个 Surge policy-path 项的 interval: 必须大于 0；省略该前缀可使用客户端默认值。";
}

// Scope and syntax errors here follow configured inserts. The special UA,
// dialer-proxy and node checks in prepareConversionRequest remain earlier.
static std::string sourceErrorMessage(SourceError error, const SourceSpec &source,
                                      size_t index, RemoteSubscriptionMode mode) {
  switch (error) {
  case SourceError::Prefix:
    return providerLinkPrefixError(index, source.options().error);
  case SourceError::IntervalScope:
    return providerIntervalScopeError(index);
  case SourceError::ProxyDirectScope:
    return providerDirectScopeError(index);
  case SourceError::PolicyPathInterval:
    return surgePolicyPathIntervalError(index);
  case SourceError::UnsafeRemoteUrl:
    return remoteSourceError(index, mode);
  case SourceError::None:
    return {};
  }
  return {};
}

struct RemoteNodeLinkItem {
  std::string url;
  int group_id;
  bool force_direct_link = false;
};

static void appendClashProviders(
    const SourceDeliveryPlan &plan, const std::string &selected_user_agent,
    const Settings &settings,
    ParsedSubRequest &parsed, PolicyView view, ExecutionState &ext) {
  const auto &policy = view.spec;
  if (plan.remotes.empty()) {
    writeLog(LOG_LEVEL_INFO, "未检测到订阅 URL，禁用 proxy-provider 模式。");
    ext.use_proxy_provider = false;
    return;
  }

  writeLog(LOG_LEVEL_INFO, "检测到订阅 URL，启用 proxy-provider 模式。");
  ext.use_proxy_provider = true;
  const std::string filter = buildProviderRemarkFilter(policy.include_remarks);
  const std::string exclude_filter =
      buildProviderRemarkFilter(policy.exclude_remarks);
  const bool inherit_user_agent = parsed.target_descriptor->providerUserAgent();

  size_t generated_explain_provider_index = 0;
  ext.providers.reserve(ext.providers.size() + plan.remotes.size());
  for (const auto &remote : plan.remotes) {
    const auto &source = plan.sources[remote.index];
    const auto &item = source.options();
    const int group_id = static_cast<int>(remote.index);
    ProxyProvider &provider = ext.providers.emplace_back();
    provider.name = remote.selection.value;
    provider.tag = item.tag;
    provider.dialer_proxy = item.dialer_proxy;
    // Transport and prefix decoding is complete; preserve URL escapes.
    provider.url = source.link();
    provider.interval = static_cast<uint32_t>(
        item.has_interval ? item.interval : settings.proxyProviderInterval);
    provider.proxy_direct =
        item.has_proxy_direct ? item.proxy_direct
                              : view.target.provider_proxy_direct;
    provider.groupId = group_id;
    provider.user_agent_explicit = item.has_user_agent;
    if (item.has_user_agent) {
      provider.user_agent = item.user_agent;
      // A URL may return different nodes for each explicit User-Agent.
      // Length prefixes keep both parts of the cache identity unambiguous.
      const std::string identity =
          std::to_string(provider.url.size()) + ":" + provider.url +
          std::to_string(provider.user_agent.size()) + ":" +
          provider.user_agent;
      provider.path = "./providers/" + provider.name + "_ua_" +
                      getMD5(identity) + ".yaml";
    } else {
      if (inherit_user_agent)
        provider.user_agent = selected_user_agent;
      provider.path = "./providers/" + provider.name + ".yaml";
    }
    provider.headers = policy.provider_headers;
    provider.filter = filter;
    provider.exclude_filter = exclude_filter;
    writeLog(LOG_LEVEL_INFO,
             "PROXY_PROVIDER_CREATED group_id=" +
                 std::to_string(provider.groupId) + " interval=" +
                 std::to_string(provider.interval) + " proxy_direct=" +
                 boolString(provider.proxy_direct) + " source=" +
                 summarizeUrlForLog(provider.url));

    if (parsed.explain_mode) {
      SubExplainProvider explain_provider;
      explain_provider.name_generated = remote.selection.generated;
      if (explain_provider.name_generated) {
        // Generated names can contain URL details that explain mode redacts.
        const std::string safe_name =
            "Provider_Auto_" +
            std::to_string(++generated_explain_provider_index);
        explain_provider.name = safe_name;
        explain_provider.path = "./providers/" + safe_name + ".yaml";
      } else {
        explain_provider.name = provider.name;
        explain_provider.path = provider.path;
      }
      explain_provider.tag = provider.tag;
      explain_provider.source_summary = summarizeUrlForLog(provider.url);
      explain_provider.filter_present = !provider.filter.empty();
      explain_provider.exclude_filter_present =
          !provider.exclude_filter.empty();
      explain_provider.group_id = provider.groupId;
      explain_provider.interval = provider.interval;
      explain_provider.proxy_direct = provider.proxy_direct;
      if (item.has_user_agent)
        explain_provider.explicit_user_agent_length = provider.user_agent.size();
      parsed.explain.providers.push_back(std::move(explain_provider));
    }
  }
}

static void appendNativeRemotes(const SourceDeliveryPlan &plan,
                                ParsedSubRequest &parsed,
                                const PolicySpec &policy, ExecutionState &ext) {
  const auto mode = plan.mode;
  for (const auto &[index, selection] : plan.remotes) {
    const auto &source = plan.sources[index];
    const auto &item = source.options();
    const int group_id = static_cast<int>(index);
    if (mode == RemoteSubscriptionMode::QuanXServerRemote) {
      auto &remote = ext.quanx_server_remotes.emplace_back();
      remote.resource_tag = selection.value;
      remote.requested_resource_tag = item.provider;
      remote.selection_resource_tag = remote.resource_tag;
      remote.source_tag = item.tag;
      remote.url = source.link();
      remote.update_interval = item.interval;
      remote.has_update_interval = item.has_interval;
      remote.group_id = group_id;
      writeLog(LOG_LEVEL_INFO,
               "QUANX_REMOTE_RESOURCE_CREATED group_id=" +
                   std::to_string(remote.group_id) + " interval=" +
                   (remote.has_update_interval
                        ? std::to_string(remote.update_interval)
                        : std::string("client-default")) +
                   " source=" + summarizeUrlForLog(remote.url));
    } else if (mode == RemoteSubscriptionMode::StashProxyProvider) {
      auto &provider = ext.stash_proxy_providers.emplace_back();
      provider.name = selection.value;
      provider.requested_name = item.provider;
      provider.selection_name = provider.name;
      provider.source_tag = item.tag;
      provider.url = source.link();
      provider.path = "./providers/" + provider.name + ".yaml";
      if (item.has_interval)
        provider.interval = item.interval;
      provider.group_id = group_id;
      provider.headers = policy.provider_headers;
      writeLog(LOG_LEVEL_INFO,
               "STASH_PROXY_PROVIDER_CREATED group_id=" +
                   std::to_string(provider.group_id) + " interval=" +
                   std::to_string(provider.interval) + " source=" +
                   summarizeUrlForLog(provider.url));
      if (parsed.explain_mode) {
        SubExplainProvider explain_provider;
        explain_provider.backend = "stash-client";
        explain_provider.name = provider.name;
        explain_provider.tag = provider.source_tag;
        explain_provider.source_summary = summarizeUrlForLog(provider.url);
        explain_provider.path = provider.path;
        explain_provider.name_generated = provider.requested_name.empty();
        explain_provider.group_id = provider.group_id;
        explain_provider.interval = provider.interval;
        explain_provider.proxy_direct = false;
        parsed.explain.providers.push_back(std::move(explain_provider));
      }
    } else if (mode == RemoteSubscriptionMode::LoonRemoteProxy) {
      auto &remote = ext.loon_remote_proxies.emplace_back();
      remote.resource_name = selection.value;
      remote.requested_name = item.provider;
      remote.selection_name = remote.resource_name;
      remote.source_tag = item.tag;
      remote.url = source.link();
      remote.group_id = group_id;
      writeLog(LOG_LEVEL_INFO,
               "LOON_REMOTE_PROXY_CREATED group_id=" +
                   std::to_string(remote.group_id) + " source=" +
                   summarizeUrlForLog(remote.url));
    } else if (mode == RemoteSubscriptionMode::SurgePolicyPath) {
      auto &resource = ext.surge_policy_paths.emplace_back();
      resource.url = source.link();
      resource.source_tag = item.tag;
      resource.requested_name = item.provider;
      resource.update_interval = item.interval;
      resource.has_update_interval = item.has_interval;
      resource.group_id = group_id;
      writeLog(LOG_LEVEL_INFO,
               "SURGE_POLICY_PATH_CREATED group_id=" +
                   std::to_string(resource.group_id) + " interval=" +
                   (resource.has_update_interval
                        ? std::to_string(resource.update_interval)
                        : std::string("client-default")) +
                   " source=" + summarizeUrlForLog(resource.url));
    } else {
      auto &resource = ext.surfboard_policy_paths.emplace_back();
      resource.url = source.link();
      resource.source_tag = item.tag;
      resource.requested_name = item.provider;
      resource.group_id = group_id;
      writeLog(LOG_LEVEL_INFO,
               "SURFBOARD_POLICY_PATH_CREATED group_id=" +
                   std::to_string(resource.group_id) +
                   " interval=client-default source=" +
                   summarizeUrlForLog(resource.url));
    }
  }
}

static size_t nativeRemoteCount(const ExecutionState &ext) {
  return ext.quanx_server_remotes.size() + ext.surge_policy_paths.size() +
         ext.surfboard_policy_paths.size() + ext.loon_remote_proxies.size() +
         ext.stash_proxy_providers.size();
}

SubStageResponse processSubscriptionNodes(
    Request &request, Response &response, const Settings &settings,
    ParsedSubRequest &parsed, EffectiveSubPolicy &policy,
    SubscriptionNodeState &state,
    const SubscriptionResolutionView *resolution) {
  std::optional<ScopedResolvedImportView> import_resolution;
  if (resolution)
    import_resolution.emplace(resolution->resolved_imports,
                              resolution->missing_imports);
  int *status_code = &response.status_code;
  std::string &argGroupName = parsed.group_name;
  std::string &argProviderHeaders = parsed.provider_headers;
  tribool &argUpload = parsed.upload;
  tribool &argEnableInsert = parsed.enable_insert;
  tribool &argAppendUserinfo = parsed.append_userinfo;
  tribool &argPrependInsert = parsed.prepend_insert;
  SubExplainReport &explain = parsed.explain;
  string_array &lIncludeRemarks = policy.include_remarks;
  string_array &lExcludeRemarks = policy.exclude_remarks;
  std::map<std::string, std::string> &provider_headers =
      policy.provider_headers;
  ProxyPolicy &proxy = policy.subscription_proxy;
  const TargetPlan target = policy.planFor(parsed);
  const auto &view = target.policy;
  ExecutionState &ext = policy.execution();

  string_array urls;
  std::vector<Proxy> &nodes = state.nodes;
  std::vector<Proxy> insert_nodes;
  std::string &subInfo = state.subscription_info;
  int groupID = 0;
  size_t source_calls = 0;
  size_t source_failures = 0;
  NodeParserStats parser_stats;

  // A replay replaces nodes, providers and parser state. Its validated
  // source indexes, spelling and remote resource names remain request-local.
  auto resumed = std::move(state.pending_sources);
  SourceDeliveryPlan fresh;
  if (!resumed)
    fresh = planSources(target, *policy.groups,
                        {.surge_policy_path = settings.surgePolicyPath,
                         .surfboard_policy_path = settings.surfboardPolicyPath,
                         .loon_remote_proxy = settings.loonRemoteProxy,
                         .has_filter_script = !settings.filterScript.empty()});
  const auto &plan = resumed ? *resumed : fresh;
  const bool native_remote_target = plan.native_target;
  auto remote_mode = plan.mode;
  auto remote_reason = plan.reason;
  explain.remote_subscription_backend = remoteSubscriptionModeName(remote_mode);
  explain.remote_subscription_reason = remote_reason;

  if (remote_mode == RemoteSubscriptionMode::SurgePolicyPath ||
      remote_mode == RemoteSubscriptionMode::SurfboardPolicyPath ||
      remote_mode == RemoteSubscriptionMode::LoonRemoteProxy ||
      remote_mode == RemoteSubscriptionMode::StashProxyProvider) {
    const size_t configured_filter_count =
        policy.include_remarks.size() + policy.exclude_remarks.size();
    const size_t configured_node_transform_count =
        static_cast<size_t>(view.target.add_emoji) +
        static_cast<size_t>(view.target.remove_emoji) +
        static_cast<size_t>(view.target.append_proxy_type) +
        static_cast<size_t>(view.target.sort_flag) +
        static_cast<size_t>(view.target.filter_deprecated) +
        static_cast<size_t>(!settings.filterScript.empty());
    const size_t configured_node_option_count =
        static_cast<size_t>(!view.target.udp.is_undef()) +
        static_cast<size_t>(!view.target.tfo.is_undef()) +
        static_cast<size_t>(
            !view.target.skip_cert_verify.is_undef()) +
        static_cast<size_t>(!view.target.tls13.is_undef());
    if (configured_filter_count || !view.target.rename_array.empty() ||
        configured_node_transform_count || configured_node_option_count) {
      writeLog(
          LOG_LEVEL_INFO,
          std::string(remote_mode == RemoteSubscriptionMode::SurgePolicyPath
                          ? "SURGE_POLICY_PATH"
                          : remote_mode ==
                                    RemoteSubscriptionMode::SurfboardPolicyPath
                                ? "SURFBOARD_POLICY_PATH"
                                : remote_mode ==
                                          RemoteSubscriptionMode::LoonRemoteProxy
                                      ? "LOON_REMOTE"
                                      : "STASH_PROXY_PROVIDER") +
              "_TRANSFORM_SCOPE remote_nodes=client "
          "direct_nodes=server configured_filters=" +
              std::to_string(configured_filter_count) +
              " configured_rename_rules=" +
              std::to_string(view.target.rename_array.size()) +
              " configured_node_transforms=" +
              std::to_string(configured_node_transform_count) +
              " configured_node_option_overrides=" +
              std::to_string(configured_node_option_count));
    }
  }

  parse_settings parse_set;
  parse_set.proxy = &proxy;
  parse_set.exclude_remarks = &lExcludeRemarks;
  parse_set.include_remarks = &lIncludeRemarks;
  parse_set.stream_rules = &settings.streamNodeRules;
  parse_set.time_rules = &settings.timeNodeRules;
  parse_set.sub_info = &subInfo;
  parse_set.parser_mode = target.client.parserMode();
  parse_set.surge_vless = target.client.parseSurgeVless(target.version);
  parse_set.explicit_http_skip_cert_verify =
      view.target.skip_cert_verify.get(false);
  parse_set.parser_stats = &parser_stats;
  string_icase_map subscription_headers = buildSubscriptionRequestHeaders();
  const std::string selected_user_agent = providerUserAgentFromRequest(request);
  if (!selected_user_agent.empty())
    subscription_headers["User-Agent"] = selected_user_agent;
  for (const auto &[name, value] : provider_headers)
    subscription_headers[name] = value;
  parse_set.request_header = &subscription_headers;
  parse_set.fetch_context = FetchContext::TrustedConfig;
  parse_set.js_runtime = ext.js_runtime;
  parse_set.js_context = ext.js_context;
  if (resolution) {
    parse_set.resolved_subscription_lookup = resolution->lookup;
    parse_set.missing_subscription_sources = resolution->missing;
    parse_set.require_resolved_subscription =
        resolution->require_resolved;
  }

  const auto access = policy.deny_subscription_fetch
                          ? SubscriptionFetch::InlineOnly : SubscriptionFetch::Allow;
  bool denied_fetch = false;
  auto loadSource = [&](const std::string &url, std::vector<Proxy> &destination,
                        int id, parse_settings &options) {
    const int status = addPolicyNodes(url, destination, id, options, access);
    if (status == kAddNodesFetchDenied)
      denied_fetch = true;
    return status;
  };

  auto logSourceFetch = [](const std::string &url) {
    if (shouldLog(LOG_LEVEL_INFO))
      writeLog(LOG_LEVEL_INFO, "正在从 URL 获取节点数据：" + summarizeUrlForLog(url) + "。");
  };
  auto logRouteSelection = [&]() {
    if (!shouldLog(LOG_LEVEL_INFO)) return;
    const size_t provider_count = ext.providers.size();
    const size_t remote_count = nativeRemoteCount(ext);
    std::string route = "none";
    if ((provider_count || remote_count) && source_calls)
      route = "hybrid";
    else if (provider_count)
      route = "proxy-provider";
    else if (remote_count)
      route = remoteSubscriptionModeName(remote_mode);
    else if (parser_stats.invocations)
      route = "node-parser";
    else if (source_calls)
      route = "node-source";
    std::string event =
        "SUB_ROUTE_RESULT target=" + parsed.target +
        " source=" +
        std::string(parsed.target_was_auto ? "auto" : "explicit") +
        " route=" + route + " parser_policy=" +
        nodeParserModeName(parse_set.parser_mode) + " parser=" +
        (parser_stats.invocations
             ? std::string(nodeParserModeName(parse_set.parser_mode))
             : std::string("none")) +
        " provider_count=" + std::to_string(provider_count) +
        " source_calls=" + std::to_string(source_calls) +
        " source_failures=" + std::to_string(source_failures) +
        " parser_calls=" + std::to_string(parser_stats.invocations) +
        " parser_failures=" + std::to_string(parser_stats.failures);
    if (native_remote_target) {
      event += " remote_backend=" +
               std::string(remoteSubscriptionModeName(remote_mode)) +
               " remote_reason=" + remote_reason +
               " remote_count=" + std::to_string(remote_count);
    }
    writeLog(LOG_LEVEL_INFO, event);
  };
  auto failedSourceResponse = [&]() -> SubStageResponse {
    *status_code = 400;
    if (denied_fetch)
      return {true, "This policy disallows server-side subscription downloads.\n"
                    "此策略禁止由后端下载订阅。"};
    return {true, "Invalid request: a source does not contain supported proxy nodes.\n"
                  "无效请求：某个来源未能提供受支持的节点。请检查订阅链接、节点格式和过滤条件。"};
  };

  // Configured inserts use the trusted fetch context and negative group
  // IDs. Request sources start again at zero under the public policy.
  if (!settings.insertUrls.empty() && argEnableInsert) {
    groupID = -1;
    urls = split(settings.insertUrls, "|");
    explain.insert_url_count = urls.size();
    importItems(urls, true);
    for (std::string &x : urls) {
      x = regTrim(x);
      logSourceFetch(x);
      source_calls++;
      if (loadSource(x, insert_nodes, groupID, parse_set) == -1) {
        source_failures++;
        if (settings.skipFailedLinks)
          writeLog(LOG_LEVEL_WARNING,
                   "以下链接不包含任何有效节点信息：" +
                       summarizeUrlForLog(x));
        else {
          logRouteSelection();
          return failedSourceResponse();
        }
      }
      groupID--;
    }
  }
  explain.raw_url_count = plan.sources.size();
  parse_set.fetch_context = FetchContext::PublicRequest;
  groupID = 0;
  for (size_t index = 0; index < plan.sources.size(); ++index) {
    const auto &source = plan.sources[index];
    // Decoding a tagged prefix can reveal an import marker that was not
    // present in the raw request during asynchronous import discovery.
    if (policy.deny_subscription_fetch &&
        (import_lines::hasMarker(source.link()) ||
         import_lines::hasMarker(source.options().tag))) {
      denied_fetch = true;
      return failedSourceResponse();
    }
    if (!policy.prefer_native &&
        (source.options().has_user_agent || !source.options().dialer_proxy.empty() ||
         !argProviderHeaders.empty())) {
      *status_code = 400;
      return {true, "Provider options require native subscription delivery.\n"
                    "指定的 Provider 选项需要启用客户端原生订阅。"};
    }
    const auto error = validateSource(source, remote_mode);
    if (error != SourceError::None) {
      *status_code = 400;
      return {true, sourceErrorMessage(error, source, index, remote_mode)};
    }
  }

  if (!resumed)
    assignRemoteNames(fresh);

  // Only retain immutable inputs for a real wait within this request.
  auto suspendSources = [&]() {
    if (!resolution || !resolution->require_resolved ||
        ((!resolution->missing || resolution->missing->empty()) &&
         (!resolution->missing_imports || resolution->missing_imports->empty())))
      return false;
    state.pending_sources = resumed ? std::move(resumed)
        : std::make_unique<const SourceDeliveryPlan>(std::move(fresh));
    return true;
  };

  // Only the structured inspector needs per-input detail. Record the path
  // actually taken, before import expansion can renumber the input list.
  PolicyOutcomes *outcomes = nullptr;
  if (parsed.explain_mode && policy.document) {
    if (!explain.policy_outcomes) {
      outcomes = &explain.policy_outcomes.emplace();
      reserveBoundedOutputBytes(plan.sources.size() * sizeof(SourceOutcome));
      outcomes->sources.reserve(plan.sources.size());
    } else {
      outcomes = &*explain.policy_outcomes;
      outcomes->sources.clear();
    }
  }
  auto recordSource = [outcomes](const SourceSpec &source, SourceAction action) {
    if (outcomes) {
      const auto kind = action == SourceAction::Import ? SourceKind::Import : source.kind;
      outcomes->sources.push_back({kind, action});
    }
  };

  auto parseDirectLinks = [&](const std::vector<RemoteNodeLinkItem> &links) {
    const bool clash = remote_mode == RemoteSubscriptionMode::ClashProxyProvider;
    if (clash && !links.empty())
      writeLog(LOG_LEVEL_INFO,
               "正在直接解析 " + std::to_string(links.size()) + " 个节点链接。");
    for (const RemoteNodeLinkItem &item : links) {
      auto parse_node = [&](const std::string &url) {
        if (clash)
          logSourceFetch(url);
        source_calls++;
        parse_set.force_direct_link = item.force_direct_link;
        if (loadSource(url, nodes, item.group_id, parse_set) == -1) {
          source_failures++;
          writeLog(LOG_LEVEL_WARNING,
                   "已跳过无效节点链接：" + summarizeUrlForLog(url) +
                       "，继续处理其他节点。");
        }
      };
      if (!import_lines::hasMarker(item.url)) {
        parse_node(item.url);
        continue;
      }
      string_array imported{item.url};
      if (importItems(imported, true, FetchContext::PublicRequest) != 0) {
        if (!clash)
          source_calls++;
        source_failures++;
        continue;
      }
      for (const std::string &url : imported)
        parse_node(url);
    }
  };

  if (remote_mode == RemoteSubscriptionMode::ServerSideParse) {
    if (!policy.prefer_native)
      ext.use_proxy_provider = false;
    const bool rewrite_providers = native_remote_target || !policy.prefer_native;
    const bool expand = std::any_of(
        plan.sources.begin(), plan.sources.end(), [&](const SourceSpec &source) {
          return (rewrite_providers && source.options().has_provider) ||
                 import_lines::hasMarker(source.original);
        });
    bool has_imports = false;
    if (expand) {
      urls.clear();
      urls.reserve(plan.sources.size());
      for (const auto &source : plan.sources) {
        const auto &tagged = source.options();
        if (rewrite_providers && tagged.has_provider)
          urls.push_back(tagged.has_tag ? "tag:" + tagged.tag + "," + tagged.link
                                        : tagged.link);
        else
          urls.push_back(source.original);
        const bool imported = import_lines::hasMarker(urls.back());
        has_imports = has_imports || imported;
        recordSource(source, imported ? SourceAction::Import : SourceAction::Parse);
      }
      if (importItems(urls, true, FetchContext::PublicRequest) != 0 &&
          !settings.skipFailedLinks) {
        if (suspendSources())
          return {};
        return failedSourceResponse();
      }
    }
    const auto count = expand ? urls.size() : plan.sources.size();
    for (size_t i = 0; i < count; ++i) {
      if (!expand)
        recordSource(plan.sources[i], SourceAction::Parse);
      const auto x = regTrim(expand ? urls[i] : plan.sources[i].original);
      logSourceFetch(x);
      source_calls++;
      parse_settings item_parse_set = parse_set;
      if (native_remote_target) {
        // Whole-list expansion changes positions. Prefix removal can also
        // expose a different link, so only reuse unchanged classifications.
        if (has_imports || plan.sources[groupID].options().has_provider) {
          const TaggedLink tagged = parseTaggedLink(x);
          item_parse_set.force_direct_link =
              isLegacyHttpProxyUri(tagged.link.empty() ? x : tagged.link);
        } else {
          item_parse_set.force_direct_link =
              plan.sources[groupID].kind == SourceKind::LegacyHttpNode;
        }
      }
      if (loadSource(x, nodes, groupID, item_parse_set) == -1) {
        source_failures++;
        writeLog(LOG_LEVEL_WARNING,
                 "已跳过无效节点链接：" + summarizeUrlForLog(x) +
                     "，继续处理其他节点。");
      }
      groupID++;
    }
  } else {
    const bool clash = remote_mode == RemoteSubscriptionMode::ClashProxyProvider;
    std::vector<RemoteNodeLinkItem> node_urls;
    node_urls.reserve(plan.sources.size() - plan.remotes.size());
    for (size_t index = 0; index < plan.sources.size(); ++index) {
      const auto &source = plan.sources[index];
      if (source.kind == SourceKind::RemoteSubscription) {
        recordSource(source, SourceAction::Client);
        if (clash)
          writeLog(LOG_LEVEL_INFO, "检测到订阅链接：" +
                      summarizeUrlForLog(source.link()) + "，将创建 provider。");
        else
          writeLog(LOG_LEVEL_INFO,
                   std::string("检测到 ") + remoteResourceLabel(remote_mode) +
                       " 远程订阅：" + summarizeUrlForLog(source.link()) +
                       "，将由客户端更新。");
        ++explain.subscription_url_count;
        continue;
      }
      const auto &tagged = source.options();
      std::string link = source.link().empty() ? regTrim(source.original) : source.link();
      if (clash) {
        if (source.kind == SourceKind::Unknown) {
          writeLog(LOG_LEVEL_WARNING, "未知 URL 类型：" +
                      summarizeUrlForLog(link) + "，按节点链接处理。");
          ++explain.unknown_node_link_count;
        } else {
          writeLog(LOG_LEVEL_INFO, "检测到节点链接：" +
                      summarizeUrlForLog(link) + "，将直接解析。");
        }
        if (tagged.has_node)
          link = "node:" + link;
      }
      if (source.kind == SourceKind::InlineSubscription)
        ++explain.subscription_url_count;
      else
        ++explain.node_link_count;
      if (tagged.has_tag)
        link = "tag:" + tagged.tag + "," + link;
      if (outcomes)
        recordSource(source, import_lines::hasMarker(link) ? SourceAction::Import
                                                          : SourceAction::Parse);
      node_urls.push_back({std::move(link), static_cast<int>(index),
                           source.kind == SourceKind::LegacyHttpNode});
    }

    if (clash)
      appendClashProviders(plan, selected_user_agent, settings, parsed, view, ext);
    else
      appendNativeRemotes(plan, parsed, view.spec, ext);
    parseDirectLinks(node_urls);
    if (remote_mode == RemoteSubscriptionMode::QuanXServerRemote &&
        plan.remotes.empty()) {
      remote_mode = RemoteSubscriptionMode::ServerSideParse;
      remote_reason = "no-remote-subscription";
      explain.remote_subscription_backend =
          remoteSubscriptionModeName(remote_mode);
      explain.remote_subscription_reason = remote_reason;
    }
  }

  if (denied_fetch)
    return failedSourceResponse();

  if (suspendSources())
    return {};

  explain.provider_count =
      ext.providers.size() + ext.stash_proxy_providers.size();
  explain.remote_subscription_count = nativeRemoteCount(ext);
  explain.proxy_provider_mode =
      (ext.use_proxy_provider && !ext.providers.empty()) ||
      !ext.stash_proxy_providers.empty();
  explain.insert_node_count = insert_nodes.size();
  explain.direct_node_count = nodes.size();
  logRouteSelection();
  if ((!settings.skipFailedLinks || policy.reject_unsupported_nodes) &&
      source_failures != 0)
    return failedSourceResponse();
  if (!argProviderHeaders.empty() && !view.target.nodelist && ext.providers.empty() &&
      ext.stash_proxy_providers.empty()) {
    *status_code = 400;
    return {true,
            "Invalid request: provider_headers was selected, but no "
            "proxy-provider was generated.\n"
            "无效请求：已选择 provider_headers，但没有生成 proxy-provider。"};
  }
  if (nodes.empty() && insert_nodes.empty() && ext.providers.empty() &&
      explain.remote_subscription_count == 0) {
    *status_code = 400;
    return {true,
            "Invalid request: no valid proxy nodes or remote resources were "
            "found.\n"
            "无效请求：未找到有效的代理节点或远程资源。\n"
            "Please check whether the subscription URL or node URI format is "
            "supported, and whether filters excluded all nodes.\n"
            "请检查订阅链接或节点 URI 格式是否受支持，以及过滤规则是否排除了所有节点。"};
  }
  if (!subInfo.empty() && argAppendUserinfo.get(settings.appendUserinfo))
    response.headers.emplace("Subscription-UserInfo", subInfo);

  // HEAD needs subscription metadata from the sources, but no output
  // transforms or upload. Stop only after populating the response headers.
  if (request.method == "HEAD")
    return {true, ""};

  if (argUpload && !isPublicUploadAllowed()) {
    *status_code = 403;
    return {true,
            "Upload is disabled for the current security profile.\n"
            "当前安全档位已禁用公开请求上传。\n"
            "Use security.profile=lan for private deployments, or explicitly "
            "enable security.allow_public_upload in public profile.\n"
            "内网私有部署请使用 security.profile=lan；公网档位如确需上传，"
            "请显式开启 security.allow_public_upload。"};
  }

  argPrependInsert.define(settings.prependInsert);
  if (!insert_nodes.empty()) {
    if (nodes.empty() || argPrependInsert)
      nodes.swap(insert_nodes);
    nodes.insert(nodes.end(), std::make_move_iterator(insert_nodes.begin()),
                 std::make_move_iterator(insert_nodes.end()));
  }

  std::string filterScript = settings.filterScript;
  if (!filterScript.empty()) {
    if (startsWith(filterScript, "path:"))
      filterScript = fileGet(filterScript.substr(5), false);
    script_safe_runner(
        ext.js_runtime, ext.js_context,
        [&](qjs::Context &ctx) {
          try {
            ctx.eval(filterScript);
            auto filter =
                (std::function<bool(const Proxy &)>)ctx.eval("filter");
            nodes.erase(std::remove_if(nodes.begin(), nodes.end(), filter),
                        nodes.end());
          } catch (const qjs::exception &) {
            script_print_stack(ctx);
          }
        },
        settings.scriptCleanContext);
  }

  if (!argGroupName.empty())
    for (Proxy &node : nodes)
      node.Group = argGroupName;

  preprocessNodes(nodes, policy.generator);
  explain.total_node_count = nodes.size();
  return {};
}

} // namespace subscription
