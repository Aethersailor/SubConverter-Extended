#include "conversion_stages.h"

#include <algorithm>
#include <iterator>
#include <unordered_set>
#include "generator/config/node_matcher.h"
#include "handler/import_lines.h"
#include "handler/settings_view.h"
#include "handler/webget.h"
#include "parser/mihomo_scheme_utils.h"
#include "parser/subparser.h"
#include "parser/subscription_userinfo.h"
#include "script/script_quickjs.h"
#include "utils/file.h"
#include "utils/logger.h"
#include "utils/md5/md5_interface.h"
#include "utils/network.h"
#include "utils/redact.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/string_hash.h"
#include "utils/urlencode.h"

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

static std::string defaultProviderName(const std::string &decoded_url) {
  return "Provider_" + toUpper(getMD5(decoded_url).substr(0, 6));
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

static constexpr size_t kProviderNameMaxLen = 64;

static bool isWindowsReservedName(const std::string &name) {
  if (name.empty())
    return false;
  std::string trimmed = trimWhitespace(name, true, true);
  trimmed = trimOf(trimmed, '.', true, true);
  if (trimmed.empty())
    return false;
  std::string upper = toUpper(trimmed);
  string_size dot_pos = upper.find('.');
  std::string base =
      dot_pos == std::string::npos ? upper : upper.substr(0, dot_pos);
  static const std::unordered_set<std::string> reserved = {
      "CON",  "PRN",  "AUX",  "NUL",  "COM1", "COM2", "COM3", "COM4",
      "COM5", "COM6", "COM7", "COM8", "COM9", "LPT1", "LPT2", "LPT3",
      "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"};
  return reserved.find(base) != reserved.end();
}

static std::string sanitizeProviderName(const std::string &input) {
  std::string name = trimWhitespace(input, true, true);
  if (name.empty())
    return "";

  std::string cleaned;
  cleaned.reserve(name.size());
  bool last_was_underscore = false;
  char last_out = '\0';

  for (unsigned char c : name) {
    bool invalid = false;
    if (c < 0x20 || c == 0x7F)
      invalid = true;
    if (!invalid) {
      switch (c) {
      case '<':
      case '>':
      case ':':
      case '"':
      case '/':
      case '\\':
      case '|':
      case '?':
      case '*':
        invalid = true;
        break;
      default:
        break;
      }
    }
    if (!invalid && c == '.' && last_out == '.')
      invalid = true;
    if (!invalid && c == '_')
      invalid = true;

    if (invalid) {
      if (!last_was_underscore) {
        cleaned.push_back('_');
        last_was_underscore = true;
        last_out = '_';
      }
      continue;
    }

    cleaned.push_back(static_cast<char>(c));
    last_was_underscore = false;
    last_out = static_cast<char>(c);
  }

  cleaned = trimWhitespace(cleaned, true, true);
  cleaned = trimOf(cleaned, '.', true, true);
  if (cleaned.empty() || isWindowsReservedName(cleaned))
    return "";

  cleaned = truncateUtf8(cleaned, kProviderNameMaxLen);
  cleaned = trimOf(cleaned, '.', true, true);
  if (cleaned.empty() || isWindowsReservedName(cleaned))
    return "";

  return cleaned;
}

static std::string sanitizeRemoteResourceName(const std::string &input) {
  std::string tag = sanitizeProviderName(input);
  std::replace(tag.begin(), tag.end(), ',', '_');
  std::replace(tag.begin(), tag.end(), '=', '_');
  tag = trimWhitespace(tag, true, true);
  return tag;
}

struct RemoteResourceNames {
  std::unordered_set<std::string> reserved;
  size_t generated_index = 0;

  struct Name {
    std::string value;
    bool suffixed;
  };

  Name reserve(const TaggedLink &item, RemoteSubscriptionMode mode) {
    const bool stash = mode == RemoteSubscriptionMode::StashProxyProvider;
    std::string base = sanitizeRemoteResourceName(item.provider);
    if (base.empty()) {
      if (mode == RemoteSubscriptionMode::QuanXServerRemote)
        base = defaultProviderName(item.link);
      else
        base = std::string(stash ? "SubConverter_Provider_"
                                 : "SubConverter_Remote_") +
               std::to_string(++generated_index);
    }

    const auto try_reserve = [&](const std::string &name) {
      return stash ? reserved.insert(toLower(name)).second
                   : reserved.insert(name).second;
    };
    if (try_reserve(base))
      return {std::move(base), false};
    for (size_t index = 1;; ++index) {
      const std::string suffix = "_" + std::to_string(index);
      std::string candidate =
          truncateUtf8(base, kProviderNameMaxLen - suffix.size()) + suffix;
      if (try_reserve(candidate))
        return {std::move(candidate), true};
    }
  }
};

static bool hasUnsafeRemoteUrlChar(const std::string &url) {
  return std::any_of(url.begin(), url.end(), [](unsigned char ch) {
    return ch <= 0x20 || ch == 0x7f;
  });
}

static bool isHttpSubscriptionLink(const std::string &link,
                                   bool explicitly_remote) {
  if (!mihomo::isHttpSchemeLink(link))
    return false;
  const std::string lower_link = toLower(link);
  if (startsWith(lower_link, "https://t.me/socks") ||
      startsWith(lower_link, "https://t.me/http"))
    return false;
  if (isLegacyHttpProxyUri(link))
    return false;
  return explicitly_remote || mihomo::httpHasSubscriptionPath(link);
}

static bool remotePolicyRegexIsSafe(const std::string &pattern) {
  return pattern.find(',') == std::string::npos &&
         std::none_of(pattern.begin(), pattern.end(), [](unsigned char ch) {
           return ch < 0x20 || ch == 0x7f;
         });
}

static bool policyPathRegexIsSafe(const std::string &pattern) {
  return pattern.find('"') == std::string::npos &&
         std::none_of(pattern.begin(), pattern.end(), [](unsigned char ch) {
           return ch < 0x20 || ch == 0x7f;
         });
}

static std::string quanxRemoteCapabilityReason(
    const ParsedSubRequest &parsed, const EffectiveSubPolicy &policy,
    const Settings &settings) {
  const extra_settings &ext = policy.generator;
  if (ext.nodelist)
    return "list-mode";
  for (const std::string &raw_item : split(parsed.url, "|")) {
    const TaggedLink tagged = parseTaggedLink(regTrim(raw_item));
    const std::string &link = tagged.link.empty() ? raw_item : tagged.link;
    if (startsWith(regTrim(link), "!!import:"))
      return "imported-source-list";
  }
  if (!policy.include_remarks.empty() || !policy.exclude_remarks.empty())
    return "node-filters";
  if (!ext.rename_array.empty())
    return "provider-rename";
  if (!parsed.group_name.empty())
    return "group-override";
  if (ext.add_emoji || ext.remove_emoji || ext.append_proxy_type ||
      ext.sort_flag || ext.filter_deprecated || !settings.filterScript.empty())
    return "node-transform";
  if (!ext.udp.is_undef() || !ext.tfo.is_undef() ||
      !ext.skip_cert_verify.is_undef() || !ext.tls13.is_undef())
    return "node-option-override";

  for (const ProxyGroupConfig &group : policy.custom_proxy_groups) {
    if (group.Type == ProxyGroupType::SSID ||
        group.Type == ProxyGroupType::Relay ||
        group.Type == ProxyGroupType::Smart)
      continue;

    size_t dynamic_rule_count = 0;
    for (const std::string &rule : group.Proxies) {
      if (startsWith(rule, "[]") || rule == "DIRECT" || rule == "REJECT")
        continue;
      if (startsWith(rule, "script:") || startsWith(rule, "!!INSERT=") ||
          startsWith(rule, "!!TYPE=") || startsWith(rule, "!!PORT=") ||
          startsWith(rule, "!!SERVER="))
        return "unsupported-group-selector";

      std::string selector, server_pattern;
      if (subexport::parseProviderGroupIdMatcher(rule, selector, server_pattern) ||
          subexport::parseSourceGroupRule(rule, selector, server_pattern)) {
        if (startsWith(rule, "!!GROUP=") && !regValid(selector))
          return "invalid-group-regex";
        if (!server_pattern.empty() &&
            (!remotePolicyRegexIsSafe(server_pattern) ||
             !regValid(server_pattern)))
          return "unsafe-group-regex";
      } else if (startsWith(rule, "!!")) {
        return "unsupported-group-selector";
      } else if (!remotePolicyRegexIsSafe(rule) || !regValid(rule)) {
        return "unsafe-group-regex";
      }

      if (++dynamic_rule_count > 1)
        return "multiple-group-selectors";
    }
    if (!group.UsingProvider.empty() && dynamic_rule_count)
      return "provider-and-rule-selectors";
  }
  return "native-capable";
}

static const char *remoteNodeFallbackReason(const ParsedSubRequest &parsed,
                                            const EffectiveSubPolicy &policy) {
  if (policy.requested_remote_node_filter)
    return "node-filters";
  if (policy.requested_remote_node_rename)
    return "provider-rename";
  if (!parsed.group_name.empty())
    return "group-override";
  if (policy.requested_remote_node_transform)
    return "node-transform";
  if (policy.requested_remote_node_option_override)
    return "node-option-override";
  return nullptr;
}

static std::string policyPathCapabilityReason(
    const ParsedSubRequest &parsed, const EffectiveSubPolicy &policy,
    const Settings &settings, RemoteSubscriptionMode mode) {
  const extra_settings &ext = policy.generator;
  const bool surfboard = mode == RemoteSubscriptionMode::SurfboardPolicyPath;
  if ((surfboard && !settings.surfboardPolicyPath) ||
      (!surfboard && !settings.surgePolicyPath))
    return "disabled-by-config";
  if (ext.nodelist)
    return "list-mode";
  if (!surfboard && parsed.surge_version < 3)
    return "unsupported-target-version";

  size_t remote_subscription_count = 0;
  // A policy-path represents a single subscription. Its group index still
  // counts the direct links that precede it in the original request.
  int remote_group_id = -1;
  std::string remote_source_tag;
  std::string remote_requested_name;
  int item_group_id = 0;
  for (const std::string &raw_item : split(parsed.url, "|")) {
    const TaggedLink tagged = parseTaggedLink(regTrim(raw_item));
    const std::string &link = tagged.link.empty() ? raw_item : tagged.link;
    if (startsWith(regTrim(link), "!!import:"))
      return "imported-source-list";
    if (surfboard && tagged.has_interval)
      return "unsupported-update-interval";
    if (tagged.error == TaggedLink::Error::None &&
        isHttpSubscriptionLink(
            link, tagged.has_provider || (!surfboard && tagged.has_interval))) {
      remote_subscription_count++;
      remote_group_id = item_group_id;
      remote_source_tag = tagged.tag;
      remote_requested_name = tagged.provider;
    }
    item_group_id++;
  }
  if (remote_subscription_count == 0)
    return "no-remote-subscription";
  if (remote_subscription_count > 1)
    return "multiple-remote-subscriptions";

  if (const char *reason = remoteNodeFallbackReason(parsed, policy))
    return reason;

  bool selects_remote_subscription = false;
  for (const ProxyGroupConfig &group : policy.custom_proxy_groups) {
    size_t dynamic_rule_count = 0;
    for (const std::string &rule : group.Proxies) {
      if (startsWith(rule, "[]") || rule == "DIRECT" || rule == "REJECT")
        continue;
      if (startsWith(rule, "script:") || startsWith(rule, "!!INSERT=") ||
          startsWith(rule, "!!TYPE=") || startsWith(rule, "!!PORT=") ||
          startsWith(rule, "!!SERVER="))
        return "unsupported-group-selector";

      std::string selector, server_pattern;
      const bool group_id_selector =
          subexport::parseProviderGroupIdMatcher(rule, selector, server_pattern);
      const bool source_selector =
          !group_id_selector &&
          subexport::parseSourceGroupRule(rule, selector, server_pattern);
      if (group_id_selector || source_selector) {
        if (startsWith(rule, "!!GROUP=") && !regValid(selector))
          return "invalid-group-regex";
        if (!server_pattern.empty() &&
            (!policyPathRegexIsSafe(server_pattern) ||
             !regValid(server_pattern)))
          return "unsafe-group-regex";
      } else if (startsWith(rule, "!!")) {
        return "unsupported-group-selector";
      } else if (!policyPathRegexIsSafe(rule) || !regValid(rule)) {
        return "unsafe-group-regex";
      }

      if (group_id_selector && matchRange(selector, remote_group_id))
        selects_remote_subscription = true;
      else if (source_selector && !remote_source_tag.empty() &&
               regFind(remote_source_tag, selector))
        selects_remote_subscription = true;
      else if (!group_id_selector && !source_selector)
        selects_remote_subscription = true;
      // A second dynamic selector cannot share the same policy-path filter.
      if (++dynamic_rule_count > 1)
        return "multiple-group-selectors";
    }

    if (!group.UsingProvider.empty()) {
      if (dynamic_rule_count)
        return "provider-and-rule-selectors";
      if (!remote_requested_name.empty() &&
          std::find(group.UsingProvider.begin(), group.UsingProvider.end(),
                    remote_requested_name) != group.UsingProvider.end())
        selects_remote_subscription = true;
    }
    if ((group.Type == ProxyGroupType::SSID ||
         group.Type == ProxyGroupType::Relay ||
         group.Type == ProxyGroupType::Smart) &&
        (dynamic_rule_count || !group.UsingProvider.empty()))
      return "unsupported-group-type";
  }

  return selects_remote_subscription ? "native-capable"
                                     : "no-remote-policy-group";
}

struct ProspectiveRemote {
  int group_id;
  std::string source_tag;
  std::string requested_name;
  RemoteResourceNames::Name selection;
};

static std::string namedRemoteCapabilityReason(
    const ParsedSubRequest &parsed, const EffectiveSubPolicy &policy,
    const Settings &settings, RemoteSubscriptionMode mode) {
  const bool stash = mode == RemoteSubscriptionMode::StashProxyProvider;
  if (!stash && !settings.loonRemoteProxy)
    return "disabled-by-config";
  if (stash && parsed.provider_proxy_direct.get(false))
    return "unsupported-provider-proxy";

  std::vector<ProspectiveRemote> remotes;
  RemoteResourceNames names;
  int item_group_id = 0;
  for (const std::string &raw_item : split(parsed.url, "|")) {
    TaggedLink tagged = parseTaggedLink(regTrim(raw_item));
    const std::string &link = tagged.link.empty() ? raw_item : tagged.link;
    if (startsWith(regTrim(link), "!!import:"))
      return "imported-source-list";
    if (stash && tagged.has_proxy_direct)
      return "unsupported-provider-proxy";
    if (tagged.has_interval && !stash)
      return "unsupported-update-interval";
    if (tagged.has_interval && tagged.interval <= 0)
      return "invalid-update-interval";
    if (tagged.error == TaggedLink::Error::None &&
        isHttpSubscriptionLink(
            link, tagged.has_provider || tagged.has_interval)) {
      auto selection_name = names.reserve(tagged, mode);
      remotes.push_back({item_group_id, std::move(tagged.tag),
                         std::move(tagged.provider), std::move(selection_name)});
    }
    ++item_group_id;
  }
  if (remotes.empty())
    return "no-remote-subscription";

  if (const char *reason = remoteNodeFallbackReason(parsed, policy))
    return reason;

  // The built-in Stash base attaches all providers to its Proxy selector.
  if (stash && policy.custom_proxy_groups.empty())
    return "native-capable";

  bool selects_remote = false;
  for (const ProxyGroupConfig &group : policy.custom_proxy_groups) {
    const bool unsupported_type = group.Type == ProxyGroupType::Smart ||
                                  group.Type == ProxyGroupType::SSID;
    if (stash && unsupported_type)
      return "unsupported-group-type";
    size_t dynamic_selector_count = 0;
    for (const std::string &rule : group.Proxies) {
      if (startsWith(rule, "[]") || rule == "DIRECT" || rule == "REJECT" ||
          mihomo::isHttpSchemeLink(rule))
        continue;
      if (startsWith(rule, "script:") || startsWith(rule, "!!INSERT=") ||
          startsWith(rule, "!!TYPE=") || startsWith(rule, "!!PORT=") ||
          startsWith(rule, "!!SERVER="))
        return "unsupported-group-selector";

      std::string selector, server_pattern;
      const bool by_id =
          subexport::parseProviderGroupIdMatcher(rule, selector, server_pattern);
      const bool by_tag =
          !by_id &&
          subexport::parseSourceGroupRule(rule, selector, server_pattern);
      const auto safe = stash ? remotePolicyRegexIsSafe : policyPathRegexIsSafe;
      if (by_id || by_tag) {
        if (by_tag && !regValid(selector))
          return "invalid-group-regex";
        if (!server_pattern.empty() &&
            (!safe(server_pattern) || !regValid(server_pattern)))
          return "unsafe-group-regex";
      } else if (startsWith(rule, "!!")) {
        return "unsupported-group-selector";
      } else if (!safe(rule) || !regValid(rule)) {
        return "unsafe-group-regex";
      }
      if (++dynamic_selector_count > 1 && stash)
        return "multiple-group-selectors";
      if (std::any_of(remotes.begin(), remotes.end(), [&](const auto &remote) {
            if (by_id)
              return matchRange(selector, remote.group_id);
            if (by_tag)
              return !remote.source_tag.empty() &&
                     regFind(remote.source_tag, selector);
            return true;
          }))
        selects_remote = true;
    }

    if (stash && !group.UsingProvider.empty() && dynamic_selector_count)
      return "provider-and-rule-selectors";
    for (const std::string &provider : group.UsingProvider) {
      const std::string sanitized = sanitizeRemoteResourceName(provider);
      if (std::any_of(remotes.begin(), remotes.end(), [&](const auto &remote) {
            // A generated Loon suffix is addressable only by its exact
            // spelling. Sanitizing a different selector can create a false hit.
            return provider == remote.requested_name ||
                   provider == remote.selection.value ||
                   ((stash || !remote.selection.suffixed) &&
                    sanitized == remote.selection.value);
          }))
        selects_remote = true;
    }

    if ((unsupported_type || group.Type == ProxyGroupType::Relay) &&
        (dynamic_selector_count || !group.UsingProvider.empty()))
      return "unsupported-group-type";
  }

  return selects_remote ? "native-capable" : "no-remote-policy-group";
}

struct SubscriptionLinkItem {
  TaggedLink link;
  int group_id;
};

struct RemoteNodeLinkItem {
  std::string url;
  int group_id;
  bool force_direct_link = false;
};

static void appendClashProviders(
    std::vector<SubscriptionLinkItem> &subscription_urls,
    const std::string &selected_user_agent, const Settings &settings,
    ParsedSubRequest &parsed, EffectiveSubPolicy &policy) {
  extra_settings &ext = policy.generator;
  if (subscription_urls.empty()) {
    writeLog(LOG_LEVEL_INFO, "未检测到订阅 URL，禁用 proxy-provider 模式。");
    ext.use_proxy_provider = false;
    return;
  }

  writeLog(LOG_LEVEL_INFO, "检测到订阅 URL，启用 proxy-provider 模式。");
  ext.use_proxy_provider = true;
  const std::string filter = buildProviderRemarkFilter(policy.include_remarks);
  const std::string exclude_filter =
      buildProviderRemarkFilter(policy.exclude_remarks);
  const bool inherit_user_agent = parsed.target == "clash";
  std::unordered_set<std::string> provider_names;
  auto reserve_provider_name = [&](const std::string &base) {
    std::string base_name = truncateUtf8(base, kProviderNameMaxLen);
    base_name = trimOf(base_name, '.', true, true);
    if (base_name.empty())
      base_name = "Provider";
    if (provider_names.insert(base_name).second)
      return base_name;
    int index = 1;
    while (true) {
      std::string suffix = "_" + std::to_string(index);
      size_t max_base = kProviderNameMaxLen > suffix.size()
                            ? kProviderNameMaxLen - suffix.size()
                            : 0;
      std::string prefix = truncateUtf8(base_name, max_base);
      prefix = trimOf(prefix, '.', true, true);
      if (prefix.empty())
        prefix = truncateUtf8("Provider", max_base);
      std::string candidate = prefix + suffix;
      if (provider_names.insert(candidate).second)
        return candidate;
      index++;
    }
  };

  size_t generated_explain_provider_index = 0;
  ext.providers.reserve(ext.providers.size() + subscription_urls.size());
  for (auto &[item, group_id] : subscription_urls) {
    ProxyProvider &provider = ext.providers.emplace_back();
    std::string base_name = sanitizeProviderName(item.provider);
    const bool generated_provider_name = base_name.empty();
    // Trimming dots can expose whitespace. Preserve the second normalization.
    if (!generated_provider_name && base_name != item.provider)
      base_name = sanitizeProviderName(base_name);
    if (base_name.empty())
      base_name = item.link_decoded ? defaultProviderName(item.link)
                                    : defaultProviderName(urlDecode(item.link));
    provider.name = reserve_provider_name(base_name);
    provider.tag = std::move(item.tag);
    provider.dialer_proxy = std::move(item.dialer_proxy);
    // Transport and prefix decoding is complete; preserve URL escapes.
    provider.url = std::move(item.link);
    provider.interval = static_cast<uint32_t>(
        item.has_interval ? item.interval : settings.proxyProviderInterval);
    provider.proxy_direct =
        item.has_proxy_direct ? item.proxy_direct
                              : ext.provider_proxy_direct;
    provider.groupId = group_id;
    provider.user_agent_explicit = item.has_user_agent;
    if (item.has_user_agent) {
      provider.user_agent = std::move(item.user_agent);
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
      explain_provider.name_generated = generated_provider_name;
      if (generated_provider_name) {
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

static void appendNativeRemotes(std::vector<SubscriptionLinkItem> &subscriptions,
                                RemoteSubscriptionMode mode,
                                ParsedSubRequest &parsed,
                                EffectiveSubPolicy &policy) {
  extra_settings &ext = policy.generator;
  RemoteResourceNames names;
  for (auto &[item, group_id] : subscriptions) {
    if (mode == RemoteSubscriptionMode::QuanXServerRemote) {
      auto &remote = ext.quanx_server_remotes.emplace_back();
      remote.resource_tag = names.reserve(item, mode).value;
      remote.requested_resource_tag = std::move(item.provider);
      remote.selection_resource_tag = remote.resource_tag;
      remote.source_tag = std::move(item.tag);
      remote.url = std::move(item.link);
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
      provider.name = names.reserve(item, mode).value;
      provider.requested_name = std::move(item.provider);
      provider.selection_name = provider.name;
      provider.source_tag = std::move(item.tag);
      provider.url = std::move(item.link);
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
      remote.resource_name = names.reserve(item, mode).value;
      remote.requested_name = std::move(item.provider);
      remote.selection_name = remote.resource_name;
      remote.source_tag = std::move(item.tag);
      remote.url = std::move(item.link);
      remote.group_id = group_id;
      writeLog(LOG_LEVEL_INFO,
               "LOON_REMOTE_PROXY_CREATED group_id=" +
                   std::to_string(remote.group_id) + " source=" +
                   summarizeUrlForLog(remote.url));
    } else if (mode == RemoteSubscriptionMode::SurgePolicyPath) {
      auto &resource = ext.surge_policy_paths.emplace_back();
      resource.url = std::move(item.link);
      resource.source_tag = std::move(item.tag);
      resource.requested_name = std::move(item.provider);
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
      resource.url = std::move(item.link);
      resource.source_tag = std::move(item.tag);
      resource.requested_name = std::move(item.provider);
      resource.group_id = group_id;
      writeLog(LOG_LEVEL_INFO,
               "SURFBOARD_POLICY_PATH_CREATED group_id=" +
                   std::to_string(resource.group_id) +
                   " interval=client-default source=" +
                   summarizeUrlForLog(resource.url));
    }
  }
}

static size_t nativeRemoteCount(const extra_settings &ext) {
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
  std::string &argUrl = parsed.url;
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
  extra_settings &ext = policy.generator;

  string_array urls;
  std::vector<Proxy> &nodes = state.nodes;
  std::vector<Proxy> insert_nodes;
  std::string &subInfo = state.subscription_info;
  int groupID = 0;
  size_t source_calls = 0;
  size_t source_failures = 0;
  NodeParserStats parser_stats;

  // Selecting a backend precedes parsing. List output and per-node
  // transforms may need the nodes themselves even for a client that
  // can normally resolve remote subscriptions.
  const auto target_mode = parsed.target_descriptor->remote_subscription_mode;
  const bool native_remote_target =
      target_mode != RemoteSubscriptionMode::ServerSideParse &&
      target_mode != RemoteSubscriptionMode::ClashProxyProvider;
  RemoteSubscriptionMode remote_mode = target_mode;
  std::string remote_reason = "target-default";
  if (ext.nodelist) {
    remote_mode = RemoteSubscriptionMode::ServerSideParse;
    remote_reason = "list-mode";
  } else if (native_remote_target) {
    if (target_mode == RemoteSubscriptionMode::QuanXServerRemote)
      remote_reason = quanxRemoteCapabilityReason(parsed, policy, settings);
    else if (target_mode == RemoteSubscriptionMode::SurgePolicyPath ||
             target_mode == RemoteSubscriptionMode::SurfboardPolicyPath)
      remote_reason =
          policyPathCapabilityReason(parsed, policy, settings, target_mode);
    else
      remote_reason =
          namedRemoteCapabilityReason(parsed, policy, settings, target_mode);
    if (remote_reason != "native-capable")
      remote_mode = RemoteSubscriptionMode::ServerSideParse;
  }
  explain.remote_subscription_backend = remoteSubscriptionModeName(remote_mode);
  explain.remote_subscription_reason = remote_reason;

  if (remote_mode == RemoteSubscriptionMode::SurgePolicyPath ||
      remote_mode == RemoteSubscriptionMode::SurfboardPolicyPath ||
      remote_mode == RemoteSubscriptionMode::LoonRemoteProxy ||
      remote_mode == RemoteSubscriptionMode::StashProxyProvider) {
    const size_t configured_filter_count =
        policy.include_remarks.size() + policy.exclude_remarks.size();
    const size_t configured_node_transform_count =
        static_cast<size_t>(policy.generator.add_emoji) +
        static_cast<size_t>(policy.generator.remove_emoji) +
        static_cast<size_t>(policy.generator.append_proxy_type) +
        static_cast<size_t>(policy.generator.sort_flag) +
        static_cast<size_t>(policy.generator.filter_deprecated) +
        static_cast<size_t>(!settings.filterScript.empty());
    const size_t configured_node_option_count =
        static_cast<size_t>(!policy.generator.udp.is_undef()) +
        static_cast<size_t>(!policy.generator.tfo.is_undef()) +
        static_cast<size_t>(
            !policy.generator.skip_cert_verify.is_undef()) +
        static_cast<size_t>(!policy.generator.tls13.is_undef());
    if (configured_filter_count || !policy.generator.rename_array.empty() ||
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
              std::to_string(policy.generator.rename_array.size()) +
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
  parse_set.parser_mode = parsed.target_descriptor->parser_mode;
  parse_set.surge_vless = parsed.target == "surge" && parsed.surge_version >= 6;
  parse_set.explicit_http_skip_cert_verify =
      ext.skip_cert_verify.get(false);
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
      if (addNodes(x, insert_nodes, groupID, parse_set) == -1) {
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
  urls = split(argUrl, "|");
  explain.raw_url_count = urls.size();
  parse_set.fetch_context = FetchContext::PublicRequest;
  groupID = 0;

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
        if (addNodes(url, nodes, item.group_id, parse_set) == -1) {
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
    for (size_t index = 0; index < urls.size(); ++index) {
      TaggedLink tagged = parseTaggedLink(regTrim(urls[index]));
      if (tagged.error != TaggedLink::Error::None) {
        *status_code = 400;
        return {true, providerLinkPrefixError(index, tagged.error)};
      }
      if (tagged.has_interval) {
        *status_code = 400;
        return {true, providerIntervalScopeError(index)};
      }
      if (tagged.has_proxy_direct) {
        *status_code = 400;
        return {true, providerDirectScopeError(index)};
      }
      if (native_remote_target && tagged.has_provider) {
        std::string normalized = tagged.link;
        if (tagged.has_tag)
          normalized = "tag:" + tagged.tag + "," + normalized;
        urls[index] = std::move(normalized);
      }
    }
    if (importItems(urls, true, FetchContext::PublicRequest) != 0 &&
        !settings.skipFailedLinks)
      return failedSourceResponse();
    for (std::string &x : urls) {
      x = regTrim(x);
      logSourceFetch(x);
      source_calls++;
      parse_settings item_parse_set = parse_set;
      if (native_remote_target) {
        const TaggedLink tagged = parseTaggedLink(x);
        item_parse_set.force_direct_link =
            isLegacyHttpProxyUri(tagged.link.empty() ? x : tagged.link);
      }
      if (addNodes(x, nodes, groupID, item_parse_set) == -1) {
        source_failures++;
        writeLog(LOG_LEVEL_WARNING,
                 "已跳过无效节点链接：" + summarizeUrlForLog(x) +
                     "，继续处理其他节点。");
      }
      groupID++;
    }
  } else if (remote_mode == RemoteSubscriptionMode::ClashProxyProvider) {
    std::vector<SubscriptionLinkItem> subscription_urls;
    std::vector<RemoteNodeLinkItem> node_urls;

    for (size_t index = 0; index < urls.size(); ++index) {
      std::string &x = urls[index];
      x = regTrim(x);
      TaggedLink tagged = parseTaggedLink(x);
      if (tagged.error != TaggedLink::Error::None) {
        *status_code = 400;
        return {true, providerLinkPrefixError(index, tagged.error)};
      }
      if (tagged.link.empty())
        tagged.link = std::move(x);
      // Assign the ID before splitting providers from direct nodes. Group
      // selectors refer to the original order, including mixed inputs.
      const int source_group_id = groupID++;
      if (!tagged.has_node && mihomo::isHttpSchemeLink(tagged.link)) {
        writeLog(LOG_LEVEL_INFO,
                 "检测到订阅链接：" + summarizeUrlForLog(tagged.link) +
                     "，将创建 provider。");
        subscription_urls.push_back({std::move(tagged), source_group_id});
        explain.subscription_url_count++;
        continue;
      }

      if (tagged.has_interval) {
        *status_code = 400;
        return {true, providerIntervalScopeError(index)};
      }
      if (tagged.has_proxy_direct) {
        *status_code = 400;
        return {true, providerDirectScopeError(index)};
      }
      // An inline subscription contributes to the subscription count but
      // its payload must be parsed locally, never emitted as a provider URL.
      const bool inline_subscription = startsWith(tagged.link, "data:");
      if (inline_subscription || tagged.has_node ||
          mihomo::isSupportedNonHttpSchemeLink(tagged.link)) {
        writeLog(LOG_LEVEL_INFO,
                 "检测到节点链接：" + summarizeUrlForLog(tagged.link) +
                     "，将直接解析。");
      } else {
        writeLog(LOG_LEVEL_WARNING,
                 "未知 URL 类型：" + summarizeUrlForLog(tagged.link) +
                     "，按节点链接处理。");
        explain.unknown_node_link_count++;
      }
      if (inline_subscription)
        explain.subscription_url_count++;
      else
        explain.node_link_count++;
      if (tagged.has_node)
        tagged.link = "node:" + tagged.link;
      if (tagged.has_tag)
        tagged.link = "tag:" + tagged.tag + "," + tagged.link;
      node_urls.push_back({std::move(tagged.link), source_group_id});
    }

    appendClashProviders(subscription_urls, selected_user_agent, settings,
                         parsed, policy);
    parseDirectLinks(node_urls);
  } else {
    std::vector<SubscriptionLinkItem> subscription_urls;
    std::vector<RemoteNodeLinkItem> node_urls;
    const bool loon = remote_mode == RemoteSubscriptionMode::LoonRemoteProxy;
    const bool surfboard =
        remote_mode == RemoteSubscriptionMode::SurfboardPolicyPath;
    const bool quanx = remote_mode == RemoteSubscriptionMode::QuanXServerRemote;
    for (size_t index = 0; index < urls.size(); ++index) {
      std::string trimmed = regTrim(urls[index]);
      TaggedLink tagged = parseTaggedLink(trimmed);
      if (tagged.error != TaggedLink::Error::None) {
        *status_code = 400;
        return {true, providerLinkPrefixError(index, tagged.error)};
      }
      if (tagged.link.empty())
        tagged.link = std::move(trimmed);
      const int item_group_id = groupID++;
      const bool remote = isHttpSubscriptionLink(
          tagged.link, tagged.has_provider ||
                           (!loon && !surfboard && tagged.has_interval));
      if (tagged.has_interval && (!remote || loon)) {
        *status_code = 400;
        return {true, providerIntervalScopeError(index)};
      }
      if (tagged.has_proxy_direct) {
        *status_code = 400;
        return {true, providerDirectScopeError(index)};
      }
      if (!remote) {
        const bool direct = isLegacyHttpProxyUri(tagged.link);
        if (tagged.has_tag)
          tagged.link = "tag:" + tagged.tag + "," + tagged.link;
        node_urls.push_back({std::move(tagged.link), item_group_id, direct});
        explain.node_link_count++;
        continue;
      }

      if (surfboard && tagged.has_interval) {
        *status_code = 400;
        return {true, providerIntervalScopeError(index)};
      }
      if (!quanx && tagged.has_interval && tagged.interval <= 0) {
        *status_code = 400;
        return {true, surgePolicyPathIntervalError(index)};
      }
      if (hasUnsafeRemoteUrlChar(tagged.link)) {
        *status_code = 400;
        return {true, remoteSourceError(index, remote_mode)};
      }
      writeLog(LOG_LEVEL_INFO,
               std::string("检测到 ") + remoteResourceLabel(remote_mode) +
                   " 远程订阅：" + summarizeUrlForLog(tagged.link) +
                   "，将由客户端更新。");
      subscription_urls.push_back({std::move(tagged), item_group_id});
      explain.subscription_url_count++;
    }

    appendNativeRemotes(subscription_urls, remote_mode, parsed, policy);
    parseDirectLinks(node_urls);
    if (quanx && subscription_urls.empty()) {
      remote_mode = RemoteSubscriptionMode::ServerSideParse;
      remote_reason = "no-remote-subscription";
      explain.remote_subscription_backend =
          remoteSubscriptionModeName(remote_mode);
      explain.remote_subscription_reason = remote_reason;
    }
  }

  // A suspended planning pass is discarded and rebuilt after its fetches.
  if (resolution && resolution->require_resolved &&
      ((resolution->missing && !resolution->missing->empty()) ||
       (resolution->missing_imports && !resolution->missing_imports->empty())))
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
  if (!settings.skipFailedLinks && source_failures != 0)
    return failedSourceResponse();
  if (!argProviderHeaders.empty() && !ext.nodelist && ext.providers.empty() &&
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

  preprocessNodes(nodes, ext);
  explain.total_node_count = nodes.size();
  return {};
}

} // namespace subscription
