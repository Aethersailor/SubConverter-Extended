#include "conversion_stages.h"

#include <algorithm>
#include <cctype>
#include <unordered_set>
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

/**
 * 根据订阅链接生成唯一特征码（MD5 前 6 位，大写）
 * @param url 订阅链接（会自动解码后计算哈希）
 * @return 6 位大写 hex 特征码字符串
 */
inline std::string generateProviderHash(const std::string &url) {
  std::string decodedUrl = urlDecode(url);
  std::string fullHash = getMD5(decodedUrl);
  std::string shortHash = fullHash.substr(0, 6);
  // 转换为大写
  std::transform(shortHash.begin(), shortHash.end(), shortHash.begin(),
                 ::toupper);
  return shortHash;
}

inline std::string generateProviderHashFromDecodedUrl(
    const std::string &decoded_url) {
  std::string fullHash = getMD5(decoded_url);
  std::string shortHash = fullHash.substr(0, 6);
  std::transform(shortHash.begin(), shortHash.end(), shortHash.begin(),
                 ::toupper);
  return shortHash;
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

static std::string quanxRemoteSourceError(size_t item_index) {
  const std::string item = std::to_string(item_index + 1);
  return "Invalid request: Quantumult X remote subscription item #" + item +
         " contains an unescaped space or control character.\n"
         "无效请求：第 " + item +
         " 个 Quantumult X 远程订阅项包含未转义空格或控制字符。";
}

static std::string surgePolicyPathSourceError(size_t item_index) {
  const std::string item = std::to_string(item_index + 1);
  return "Invalid request: Surge policy-path subscription item #" + item +
         " contains an unescaped space or control character.\n"
         "无效请求：第 " + item +
         " 个 Surge policy-path 订阅项包含未转义空格或控制字符。";
}

static std::string surfboardPolicyPathSourceError(size_t item_index) {
  const std::string item = std::to_string(item_index + 1);
  return "Invalid request: Surfboard policy-path subscription item #" + item +
         " contains an unescaped space or control character.\n"
         "无效请求：第 " + item +
         " 个 Surfboard policy-path 订阅项包含未转义空格或控制字符。";
}

static std::string loonRemoteProxySourceError(size_t item_index) {
  const std::string item = std::to_string(item_index + 1);
  return "Invalid request: Loon Remote Proxy subscription item #" + item +
         " contains an unescaped space or control character.\n"
         "无效请求：第 " + item +
         " 个 Loon Remote Proxy 订阅项包含未转义空格或控制字符。";
}

static std::string stashProxyProviderSourceError(size_t item_index) {
  const std::string item = std::to_string(item_index + 1);
  return "Invalid request: Stash proxy-provider subscription item #" + item +
         " contains an unescaped space or control character.\n"
         "无效请求：第 " + item +
         " 个 Stash proxy-provider 订阅项包含未转义空格或控制字符。";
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

static std::string clampProviderNameLength(const std::string &name,
                                           size_t max_len) {
  if (name.size() <= max_len)
    return name;
  std::string truncated = name.substr(0, max_len);
  while (!truncated.empty() && !isStrUTF8(truncated))
    truncated.pop_back();
  return truncated;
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

  cleaned = clampProviderNameLength(cleaned, kProviderNameMaxLen);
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

static std::string reserveStashProviderName(
    const std::string &base, std::unordered_set<std::string> &reserved_keys) {
  std::string base_name = clampProviderNameLength(base, 64);
  if (base_name.empty())
    base_name = "SubConverter_Provider";
  if (reserved_keys.insert(toLower(base_name)).second)
    return base_name;
  int suffix_index = 1;
  while (true) {
    const std::string suffix = "_" + std::to_string(suffix_index++);
    const size_t max_base = 64 > suffix.size() ? 64 - suffix.size() : 0;
    const std::string candidate =
        clampProviderNameLength(base_name, max_base) + suffix;
    if (reserved_keys.insert(toLower(candidate)).second)
      return candidate;
  }
}

static bool hasUnsafeQuanXRemoteUrlChar(const std::string &url) {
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
  if (explicitly_remote)
    return true;
  const size_t protocol_end = link.find("://") + 3;
  const size_t query_start = link.find('?', protocol_end);
  if (query_start != std::string::npos)
    return true;
  const size_t path_start = link.find('/', protocol_end);
  return path_start != std::string::npos &&
         link.size() - path_start > 1;
}

static bool parseSourceGroupRule(const std::string &rule,
                                 std::string &source_pattern,
                                 std::string &server_pattern) {
  static const std::string group_regex =
      R"(^!!GROUP=(.+?)(?:!!(.*))?$)";
  if (!startsWith(rule, "!!GROUP="))
    return false;
  source_pattern.clear();
  server_pattern.clear();
  return regGetMatch(rule, group_regex, 3,
                     static_cast<std::string *>(nullptr), &source_pattern,
                     &server_pattern) == 0 &&
         !source_pattern.empty();
}

static bool parseGroupIdRule(const std::string &rule,
                             std::string &group_id_pattern,
                             std::string &server_pattern) {
  static const std::string group_id_regex =
      R"(^!!GROUPID=([\d\-+!,]+)(?:!!(.*))?$)";
  if (!startsWith(rule, "!!GROUPID="))
    return false;
  group_id_pattern.clear();
  server_pattern.clear();
  return regGetMatch(rule, group_id_regex, 3,
                     static_cast<std::string *>(nullptr), &group_id_pattern,
                     &server_pattern) == 0 &&
         !group_id_pattern.empty();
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
    const std::string link = tagged.link.empty() ? raw_item : tagged.link;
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
      if (parseGroupIdRule(rule, selector, server_pattern) ||
          parseSourceGroupRule(rule, selector, server_pattern)) {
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
  int remote_group_id = -1;
  std::string remote_source_tag;
  std::string remote_requested_name;
  int item_group_id = 0;
  for (const std::string &raw_item : split(parsed.url, "|")) {
    const TaggedLink tagged = parseTaggedLink(regTrim(raw_item));
    const std::string link = tagged.link.empty() ? raw_item : tagged.link;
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
          parseGroupIdRule(rule, selector, server_pattern);
      const bool source_selector =
          !group_id_selector &&
          parseSourceGroupRule(rule, selector, server_pattern);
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

struct LoonProspectiveRemote {
  int group_id = 0;
  std::string source_tag;
  std::string requested_name;
  std::string selection_name;
};

static bool loonGroupRuleSelectsRemote(
    const std::string &rule,
    const std::vector<LoonProspectiveRemote> &remotes) {
  std::string selector, server_pattern;
  if (parseGroupIdRule(rule, selector, server_pattern)) {
    return std::any_of(remotes.begin(), remotes.end(), [&](const auto &remote) {
      return matchRange(selector, remote.group_id);
    });
  }
  if (parseSourceGroupRule(rule, selector, server_pattern)) {
    return std::any_of(remotes.begin(), remotes.end(), [&](const auto &remote) {
      return !remote.source_tag.empty() && regFind(remote.source_tag, selector);
    });
  }
  return !startsWith(rule, "!!") && !startsWith(rule, "script:");
}

static std::string loonRemoteCapabilityReason(
    const ParsedSubRequest &parsed, const EffectiveSubPolicy &policy,
    const Settings &settings) {
  if (!settings.loonRemoteProxy)
    return "disabled-by-config";
  if (policy.generator.nodelist)
    return "list-mode";
  std::vector<LoonProspectiveRemote> remotes;
  int item_group_id = 0;
  size_t generated_index = 0;
  for (const std::string &raw_item : split(parsed.url, "|")) {
    const TaggedLink tagged = parseTaggedLink(regTrim(raw_item));
    const std::string link = tagged.link.empty() ? raw_item : tagged.link;
    if (startsWith(regTrim(link), "!!import:"))
      return "imported-source-list";
    if (tagged.has_interval)
      return "unsupported-update-interval";
    if (tagged.error == TaggedLink::Error::None &&
        isHttpSubscriptionLink(link, tagged.has_provider)) {
      std::string selection_name = sanitizeRemoteResourceName(tagged.provider);
      if (selection_name.empty())
        selection_name =
            "SubConverter_Remote_" + std::to_string(++generated_index);
      remotes.push_back({item_group_id, tagged.tag, tagged.provider,
                         std::move(selection_name)});
    }
    item_group_id++;
  }
  if (remotes.empty())
    return "no-remote-subscription";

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

  bool selects_remote_subscription = false;
  for (const ProxyGroupConfig &group : policy.custom_proxy_groups) {
    bool group_has_dynamic_selector = false;
    for (const std::string &rule : group.Proxies) {
      if (startsWith(rule, "[]") || rule == "DIRECT" || rule == "REJECT")
        continue;
      {
        const std::string normalized_rule = toLower(rule);
        if (startsWith(normalized_rule, "http://") ||
            startsWith(normalized_rule, "https://"))
          continue;
      }
      group_has_dynamic_selector = true;
      if (startsWith(rule, "script:") || startsWith(rule, "!!INSERT=") ||
          startsWith(rule, "!!TYPE=") || startsWith(rule, "!!PORT=") ||
          startsWith(rule, "!!SERVER="))
        return "unsupported-group-selector";

      std::string selector, server_pattern;
      if (parseGroupIdRule(rule, selector, server_pattern) ||
          parseSourceGroupRule(rule, selector, server_pattern)) {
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
      if (loonGroupRuleSelectsRemote(rule, remotes))
        selects_remote_subscription = true;
    }

    for (const std::string &provider : group.UsingProvider) {
      const std::string sanitized = sanitizeRemoteResourceName(provider);
      if (std::any_of(remotes.begin(), remotes.end(), [&](const auto &remote) {
            return provider == remote.requested_name ||
                   provider == remote.selection_name ||
                   sanitized == remote.selection_name;
          }))
        selects_remote_subscription = true;
    }

    if ((group.Type == ProxyGroupType::SSID ||
         group.Type == ProxyGroupType::Relay ||
         group.Type == ProxyGroupType::Smart) &&
        (group_has_dynamic_selector || !group.UsingProvider.empty()))
      return "unsupported-group-type";
  }

  return selects_remote_subscription ? "native-capable"
                                     : "no-remote-policy-group";
}

struct StashProspectiveProvider {
  int group_id = 0;
  std::string source_tag;
  std::string requested_name;
  std::string selection_name;
};

static bool stashGroupRuleSelectsProvider(
    const std::string &rule,
    const std::vector<StashProspectiveProvider> &providers) {
  std::string selector, server_pattern;
  if (parseGroupIdRule(rule, selector, server_pattern)) {
    return std::any_of(providers.begin(), providers.end(),
                       [&](const auto &provider) {
                         return matchRange(selector, provider.group_id);
                       });
  }
  if (parseSourceGroupRule(rule, selector, server_pattern)) {
    return std::any_of(providers.begin(), providers.end(),
                       [&](const auto &provider) {
                         return !provider.source_tag.empty() &&
                                regFind(provider.source_tag, selector);
                       });
  }
  return !startsWith(rule, "!!") && !startsWith(rule, "script:");
}

static std::string stashProxyProviderCapabilityReason(
    const ParsedSubRequest &parsed, const EffectiveSubPolicy &policy) {
  if (policy.generator.nodelist)
    return "list-mode";
  if (parsed.provider_proxy_direct.get(false))
    return "unsupported-provider-proxy";

  std::vector<StashProspectiveProvider> providers;
  std::unordered_set<std::string> reserved_provider_keys;
  int item_group_id = 0;
  size_t generated_index = 0;
  for (const std::string &raw_item : split(parsed.url, "|")) {
    const TaggedLink tagged = parseTaggedLink(regTrim(raw_item));
    const std::string link = tagged.link.empty() ? raw_item : tagged.link;
    if (startsWith(regTrim(link), "!!import:"))
      return "imported-source-list";
    if (tagged.has_proxy_direct)
      return "unsupported-provider-proxy";
    if (tagged.has_interval && tagged.interval <= 0)
      return "invalid-update-interval";
    if (tagged.error == TaggedLink::Error::None &&
        isHttpSubscriptionLink(
            link, tagged.has_provider || tagged.has_interval)) {
      std::string selection_name = sanitizeRemoteResourceName(tagged.provider);
      if (selection_name.empty())
        selection_name =
            "SubConverter_Provider_" + std::to_string(++generated_index);
      selection_name = reserveStashProviderName(selection_name,
                                                reserved_provider_keys);
      providers.push_back({item_group_id, tagged.tag, tagged.provider,
                           std::move(selection_name)});
    }
    item_group_id++;
  }
  if (providers.empty())
    return "no-remote-subscription";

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

  // The built-in Stash base contains a safe `Proxy` selector. When no custom
  // groups are configured, the generator attaches every provider to that
  // selector so legacy preference files need no migration.
  if (policy.custom_proxy_groups.empty())
    return "native-capable";

  bool selects_remote_provider = false;
  for (const ProxyGroupConfig &group : policy.custom_proxy_groups) {
    if (group.Type == ProxyGroupType::Smart ||
        group.Type == ProxyGroupType::SSID)
      return "unsupported-group-type";
    size_t dynamic_selector_count = 0;
    for (const std::string &rule : group.Proxies) {
      if (startsWith(rule, "[]") || rule == "DIRECT" || rule == "REJECT")
        continue;
      {
        const std::string normalized_rule = toLower(rule);
        if (startsWith(normalized_rule, "http://") ||
            startsWith(normalized_rule, "https://"))
          continue;
      }
      if (startsWith(rule, "script:") || startsWith(rule, "!!INSERT=") ||
          startsWith(rule, "!!TYPE=") || startsWith(rule, "!!PORT=") ||
          startsWith(rule, "!!SERVER="))
        return "unsupported-group-selector";

      std::string selector, server_pattern;
      if (parseGroupIdRule(rule, selector, server_pattern) ||
          parseSourceGroupRule(rule, selector, server_pattern)) {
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
      if (++dynamic_selector_count > 1)
        return "multiple-group-selectors";
      if (stashGroupRuleSelectsProvider(rule, providers))
        selects_remote_provider = true;
    }

    if (!group.UsingProvider.empty() && dynamic_selector_count)
      return "provider-and-rule-selectors";
    for (const std::string &requested : group.UsingProvider) {
      const std::string sanitized = sanitizeRemoteResourceName(requested);
      if (std::any_of(providers.begin(), providers.end(),
                      [&](const auto &provider) {
                        return requested == provider.requested_name ||
                               requested == provider.selection_name ||
                               sanitized == provider.selection_name;
                      }))
        selects_remote_provider = true;
    }
    if (group.Type == ProxyGroupType::Relay &&
        (dynamic_selector_count || !group.UsingProvider.empty()))
      return "unsupported-group-type";
  }

  return selects_remote_provider ? "native-capable"
                                 : "no-remote-policy-group";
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
  std::string &argTarget = parsed.target;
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

  RegexMatchConfigs stream_temp = settings.streamNodeRules,
                    time_temp = settings.timeNodeRules;
  string_array urls;
  std::vector<Proxy> &nodes = state.nodes;
  std::vector<Proxy> insert_nodes;
  std::string &subInfo = state.subscription_info;
  int groupID = 0;
  size_t source_calls = 0;
  size_t source_failures = 0;
  NodeParserStats parser_stats;

  RemoteSubscriptionMode remote_mode =
      parsed.target_descriptor->remote_subscription_mode;
  std::string remote_reason = "target-default";
  if (ext.nodelist) {
    remote_mode = RemoteSubscriptionMode::ServerSideParse;
    remote_reason = "list-mode";
  } else if (remote_mode == RemoteSubscriptionMode::QuanXServerRemote) {
    remote_reason = quanxRemoteCapabilityReason(parsed, policy, settings);
    if (remote_reason != "native-capable")
      remote_mode = RemoteSubscriptionMode::ServerSideParse;
  } else if (remote_mode == RemoteSubscriptionMode::SurgePolicyPath) {
    remote_reason =
        policyPathCapabilityReason(parsed, policy, settings, remote_mode);
    if (remote_reason != "native-capable")
      remote_mode = RemoteSubscriptionMode::ServerSideParse;
  } else if (remote_mode == RemoteSubscriptionMode::SurfboardPolicyPath) {
    remote_reason =
        policyPathCapabilityReason(parsed, policy, settings, remote_mode);
    if (remote_reason != "native-capable")
      remote_mode = RemoteSubscriptionMode::ServerSideParse;
  } else if (remote_mode == RemoteSubscriptionMode::LoonRemoteProxy) {
    remote_reason = loonRemoteCapabilityReason(parsed, policy, settings);
    if (remote_reason != "native-capable")
      remote_mode = RemoteSubscriptionMode::ServerSideParse;
  } else if (remote_mode == RemoteSubscriptionMode::StashProxyProvider) {
    remote_reason = stashProxyProviderCapabilityReason(parsed, policy);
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
  parse_set.stream_rules = &stream_temp;
  parse_set.time_rules = &time_temp;
  parse_set.sub_info = &subInfo;
  parse_set.parser_mode = parsed.target_descriptor->parser_mode;
  parse_set.surge_vless = parsed.target == "surge" && parsed.surge_version >= 6;
  parse_set.explicit_http_skip_cert_verify =
      ext.skip_cert_verify.get(false);
  parse_set.parser_stats = &parser_stats;
  string_icase_map subscription_headers = buildSubscriptionRequestHeaders();
  std::string selected_user_agent = providerUserAgentFromRequest(request);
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
    const size_t remote_count = ext.quanx_server_remotes.size() +
                                ext.surge_policy_paths.size() +
                                ext.surfboard_policy_paths.size() +
                                ext.loon_remote_proxies.size() +
                                ext.stash_proxy_providers.size();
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
    if (parsed.target_descriptor->remote_subscription_mode ==
            RemoteSubscriptionMode::QuanXServerRemote ||
        parsed.target_descriptor->remote_subscription_mode ==
            RemoteSubscriptionMode::SurgePolicyPath ||
        parsed.target_descriptor->remote_subscription_mode ==
            RemoteSubscriptionMode::SurfboardPolicyPath ||
        parsed.target_descriptor->remote_subscription_mode ==
            RemoteSubscriptionMode::LoonRemoteProxy ||
        parsed.target_descriptor->remote_subscription_mode ==
            RemoteSubscriptionMode::StashProxyProvider) {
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

  const bool provider_mode_eligible =
      remote_mode == RemoteSubscriptionMode::ClashProxyProvider;
  const bool quanx_remote_eligible =
      remote_mode == RemoteSubscriptionMode::QuanXServerRemote;
  const bool surge_remote_eligible =
      remote_mode == RemoteSubscriptionMode::SurgePolicyPath;
  const bool surfboard_remote_eligible =
      remote_mode == RemoteSubscriptionMode::SurfboardPolicyPath;
  const bool loon_remote_eligible =
      remote_mode == RemoteSubscriptionMode::LoonRemoteProxy;
  const bool stash_remote_eligible =
      remote_mode == RemoteSubscriptionMode::StashProxyProvider;
  const bool native_remote_target =
      parsed.target_descriptor->remote_subscription_mode ==
          RemoteSubscriptionMode::QuanXServerRemote ||
      parsed.target_descriptor->remote_subscription_mode ==
          RemoteSubscriptionMode::SurgePolicyPath ||
      parsed.target_descriptor->remote_subscription_mode ==
          RemoteSubscriptionMode::SurfboardPolicyPath ||
      parsed.target_descriptor->remote_subscription_mode ==
          RemoteSubscriptionMode::LoonRemoteProxy ||
      parsed.target_descriptor->remote_subscription_mode ==
          RemoteSubscriptionMode::StashProxyProvider;
  if (!provider_mode_eligible && !quanx_remote_eligible &&
      !surge_remote_eligible && !surfboard_remote_eligible &&
      !loon_remote_eligible && !stash_remote_eligible) {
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
  }

  if (provider_mode_eligible) {
    struct SubscriptionLinkItem {
      std::string url;
      std::string tag;
      std::string provider;
      std::string dialer_proxy;
      int interval = 0;
      bool proxy_direct = kDefaultProxyProviderDirect;
      bool has_interval = false;
      bool has_proxy_direct = false;
      bool url_decoded = false;
      std::string user_agent;
      bool has_user_agent = false;
      int group_id = 0;
    };
    std::vector<SubscriptionLinkItem> subscription_urls;
    std::vector<std::pair<std::string, int>> node_urls;

    for (size_t index = 0; index < urls.size(); ++index) {
      std::string &x = urls[index];
      x = regTrim(x);
      TaggedLink tagged = parseTaggedLink(x);
      if (tagged.error != TaggedLink::Error::None) {
        *status_code = 400;
        return {true, providerLinkPrefixError(index, tagged.error)};
      }
      std::string link = tagged.link.empty() ? x : tagged.link;
      bool isNodeLink = tagged.has_node ||
                        mihomo::isSupportedNonHttpSchemeLink(link);
      const int source_group_id = groupID++;
      const bool inline_subscription = startsWith(link, "data:");

      if (isNodeLink || inline_subscription) {
        if (tagged.has_interval) {
          *status_code = 400;
          return {true, providerIntervalScopeError(index)};
        }
        if (tagged.has_proxy_direct) {
          *status_code = 400;
          return {true, providerDirectScopeError(index)};
        }
        std::string node_link = tagged.has_node ? "node:" + link : link;
        if (tagged.has_tag)
          node_link = "tag:" + tagged.tag + "," + node_link;
        writeLog(LOG_LEVEL_INFO, "检测到节点链接：" + summarizeUrlForLog(link) +
                        "，将直接解析。");
        node_urls.emplace_back(std::move(node_link), source_group_id);
        if (inline_subscription)
          explain.subscription_url_count++;
        else
          explain.node_link_count++;
      } else if (mihomo::isHttpSchemeLink(link)) {
        writeLog(LOG_LEVEL_INFO, "检测到订阅链接：" + summarizeUrlForLog(link) +
                        "，将创建 provider。");
        subscription_urls.push_back(
            {link, tagged.tag, tagged.provider, tagged.dialer_proxy,
             tagged.interval, tagged.proxy_direct, tagged.has_interval,
             tagged.has_proxy_direct, tagged.link_decoded, tagged.user_agent,
             tagged.has_user_agent, source_group_id});
        explain.subscription_url_count++;
      } else {
        if (tagged.has_interval) {
          *status_code = 400;
          return {true, providerIntervalScopeError(index)};
        }
        if (tagged.has_proxy_direct) {
          *status_code = 400;
          return {true, providerDirectScopeError(index)};
        }
        std::string node_link = link;
        if (tagged.has_tag)
          node_link = "tag:" + tagged.tag + "," + link;
        writeLog(LOG_LEVEL_WARNING, "未知 URL 类型：" + summarizeUrlForLog(link) +
                        "，按节点链接处理。");
        node_urls.emplace_back(std::move(node_link), source_group_id);
        explain.node_link_count++;
        explain.unknown_node_link_count++;
      }
    }

    if (!subscription_urls.empty()) {
      writeLog(LOG_LEVEL_INFO, "检测到订阅 URL，启用 proxy-provider 模式。");
      ext.use_proxy_provider = true;
      std::string provider_user_agent =
          argTarget == "clash" ? providerUserAgentFromRequest(request) : "";
      std::unordered_set<std::string> provider_names;
      auto reserve_provider_name = [&](const std::string &base) {
        std::string base_name =
            clampProviderNameLength(base, kProviderNameMaxLen);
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
          std::string prefix = clampProviderNameLength(base_name, max_base);
          prefix = trimOf(prefix, '.', true, true);
          if (prefix.empty())
            prefix = clampProviderNameLength("Provider", max_base);
          std::string candidate = prefix + suffix;
          if (provider_names.insert(candidate).second)
            return candidate;
          index++;
        }
      };

      size_t generated_explain_provider_index = 0;

      for (const SubscriptionLinkItem &item : subscription_urls) {
        ProxyProvider provider;
        std::string urlHash =
            item.url_decoded ? generateProviderHashFromDecodedUrl(item.url)
                             : generateProviderHash(item.url);
        std::string default_name = "Provider_" + urlHash;
        std::string sanitized_provider = sanitizeProviderName(item.provider);
        const bool generated_provider_name = sanitized_provider.empty();
        std::string base_name =
            sanitized_provider.empty() ? default_name : sanitized_provider;
        base_name = sanitizeProviderName(base_name);
        if (base_name.empty())
          base_name = default_name;
        provider.name = reserve_provider_name(base_name);
        provider.tag = item.tag;
        provider.dialer_proxy = item.dialer_proxy;
        // Transport and prefix decoding is complete; preserve URL escapes.
        provider.url = item.url;
        provider.interval = static_cast<uint32_t>(
            item.has_interval ? item.interval : settings.proxyProviderInterval);
        provider.proxy_direct =
            item.has_proxy_direct ? item.proxy_direct
                                  : ext.provider_proxy_direct;
        provider.groupId = item.group_id;
        provider.path = "./providers/" + provider.name + ".yaml";
        provider.user_agent =
            item.has_user_agent ? item.user_agent : provider_user_agent;
        provider.user_agent_explicit = item.has_user_agent;
        if (item.has_user_agent) {
          const std::string identity =
              std::to_string(provider.url.size()) + ":" + provider.url +
              std::to_string(provider.user_agent.size()) + ":" +
              provider.user_agent;
          provider.path = "./providers/" + provider.name + "_ua_" +
                          getMD5(identity) + ".yaml";
        }
        provider.headers = provider_headers;
        provider.filter = buildProviderRemarkFilter(lIncludeRemarks);
        provider.exclude_filter =
            buildProviderRemarkFilter(lExcludeRemarks);
        writeLog(LOG_LEVEL_INFO,
                 "PROXY_PROVIDER_CREATED group_id=" +
                     std::to_string(provider.groupId) + " interval=" +
                     std::to_string(provider.interval) + " proxy_direct=" +
                     boolString(provider.proxy_direct) + " source=" +
                     summarizeUrlForLog(provider.url));

        ext.providers.push_back(provider);
        if (parsed.explain_mode) {
          SubExplainProvider explain_provider;
          explain_provider.name_generated = generated_provider_name;
          if (generated_provider_name) {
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
          explain.providers.push_back(std::move(explain_provider));
        }
      }
    } else {
      writeLog(LOG_LEVEL_INFO, "未检测到订阅 URL，禁用 proxy-provider 模式。");
      ext.use_proxy_provider = false;
    }

    if (!node_urls.empty()) {
      writeLog(LOG_LEVEL_INFO,
               "正在直接解析 " + std::to_string(node_urls.size()) +
                   " 个节点链接。");
      auto parse_local_source = [&](const std::string &x, int source_group_id) {
        logSourceFetch(x);
        source_calls++;
        if (addNodes(x, nodes, source_group_id, parse_set) == -1) {
          source_failures++;
          writeLog(LOG_LEVEL_WARNING,
                   "已跳过无效节点链接：" + summarizeUrlForLog(x) +
                       "，继续处理其他节点。");
        }
      };
      for (const auto &[link, source_group_id] : node_urls) {
        if (link.find("!!import:") == std::string::npos) {
          parse_local_source(link, source_group_id);
          continue;
        }
        string_array imported{link};
        if (importItems(imported, true, FetchContext::PublicRequest) != 0) {
          ++source_failures;
          continue;
        }
        for (const auto &item : imported)
          parse_local_source(item, source_group_id);
      }
    }
  } else if (quanx_remote_eligible) {
    struct QuanXRemoteLinkItem {
      std::string url;
      std::string source_tag;
      std::string resource_tag;
      int interval = 0;
      bool has_interval = false;
      int group_id = 0;
    };
    struct QuanXNodeLinkItem {
      std::string url;
      int group_id = 0;
      bool force_direct_link = false;
    };
    std::vector<QuanXRemoteLinkItem> subscription_urls;
    std::vector<QuanXNodeLinkItem> node_urls;

    for (size_t index = 0; index < urls.size(); ++index) {
      std::string &x = urls[index];
      x = regTrim(x);
      TaggedLink tagged = parseTaggedLink(x);
      if (tagged.error != TaggedLink::Error::None) {
        *status_code = 400;
        return {true, providerLinkPrefixError(index, tagged.error)};
      }
      std::string link = tagged.link.empty() ? x : tagged.link;
      const bool is_remote_subscription = isHttpSubscriptionLink(
          link, tagged.has_provider || tagged.has_interval);
      const int item_group_id = groupID++;

      if (is_remote_subscription) {
        if (tagged.has_proxy_direct) {
          *status_code = 400;
          return {true, providerDirectScopeError(index)};
        }
        const std::string decoded_link = link;
        if (hasUnsafeQuanXRemoteUrlChar(decoded_link)) {
          *status_code = 400;
          return {true, quanxRemoteSourceError(index)};
        }
        writeLog(LOG_LEVEL_INFO,
                 "检测到 Quantumult X 远程订阅：" +
                     summarizeUrlForLog(decoded_link) +
                     "，将由客户端更新。");
        subscription_urls.push_back(
            {decoded_link, tagged.tag, tagged.provider, tagged.interval,
             tagged.has_interval, item_group_id});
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
      std::string node_link = link;
      if (tagged.has_tag)
        node_link = "tag:" + tagged.tag + "," + link;
      node_urls.push_back(
          {std::move(node_link), item_group_id, isLegacyHttpProxyUri(link)});
      explain.node_link_count++;
    }

    std::unordered_set<std::string> resource_tags;
    auto reserve_resource_tag = [&](const std::string &base) {
      std::string base_tag =
          clampProviderNameLength(base, kProviderNameMaxLen);
      if (base_tag.empty())
        base_tag = "Provider";
      if (resource_tags.insert(base_tag).second)
        return base_tag;
      int suffix_index = 1;
      while (true) {
        const std::string suffix = "_" + std::to_string(suffix_index++);
        const size_t max_base = kProviderNameMaxLen > suffix.size()
                                    ? kProviderNameMaxLen - suffix.size()
                                    : 0;
        std::string candidate =
            clampProviderNameLength(base_tag, max_base) + suffix;
        if (resource_tags.insert(candidate).second)
          return candidate;
      }
    };

    for (const QuanXRemoteLinkItem &item : subscription_urls) {
      const std::string default_tag =
          "Provider_" + generateProviderHashFromDecodedUrl(item.url);
      std::string requested_tag = sanitizeRemoteResourceName(item.resource_tag);
      if (requested_tag.empty())
        requested_tag = default_tag;

      QuanXServerRemote remote;
      remote.resource_tag = reserve_resource_tag(requested_tag);
      remote.requested_resource_tag = item.resource_tag;
      remote.selection_resource_tag = remote.resource_tag;
      remote.source_tag = item.source_tag;
      remote.url = item.url;
      remote.update_interval = item.interval;
      remote.has_update_interval = item.has_interval;
      remote.group_id = item.group_id;
      writeLog(LOG_LEVEL_INFO,
               "QUANX_REMOTE_RESOURCE_CREATED group_id=" +
                   std::to_string(remote.group_id) + " interval=" +
                   (remote.has_update_interval
                        ? std::to_string(remote.update_interval)
                        : std::string("client-default")) +
                   " source=" + summarizeUrlForLog(remote.url));
      ext.quanx_server_remotes.push_back(std::move(remote));
    }

    if (!node_urls.empty()) {
      for (const QuanXNodeLinkItem &item : node_urls) {
        string_array import_urls{item.url};
        if (importItems(import_urls, true, FetchContext::PublicRequest) != 0) {
          source_calls++;
          source_failures++;
          continue;
        }
        for (std::string &x : import_urls) {
          source_calls++;
          parse_settings item_parse_set = parse_set;
          item_parse_set.force_direct_link = item.force_direct_link;
          if (addNodes(x, nodes, item.group_id, item_parse_set) == -1) {
            source_failures++;
            writeLog(LOG_LEVEL_WARNING,
                     "已跳过无效节点链接：" + summarizeUrlForLog(x) +
                         "，继续处理其他节点。");
          }
        }
      }
    }
    if (subscription_urls.empty()) {
      remote_mode = RemoteSubscriptionMode::ServerSideParse;
      remote_reason = "no-remote-subscription";
      explain.remote_subscription_backend =
          remoteSubscriptionModeName(remote_mode);
      explain.remote_subscription_reason = remote_reason;
    }
  } else if (stash_remote_eligible) {
    struct StashRemoteLinkItem {
      std::string url;
      std::string source_tag;
      std::string requested_name;
      int interval = 3600;
      int group_id = 0;
    };
    struct StashNodeLinkItem {
      std::string url;
      int group_id = 0;
      bool force_direct_link = false;
    };
    std::vector<StashRemoteLinkItem> subscription_urls;
    std::vector<StashNodeLinkItem> node_urls;

    for (size_t index = 0; index < urls.size(); ++index) {
      std::string &x = urls[index];
      x = regTrim(x);
      TaggedLink tagged = parseTaggedLink(x);
      if (tagged.error != TaggedLink::Error::None) {
        *status_code = 400;
        return {true, providerLinkPrefixError(index, tagged.error)};
      }
      const std::string link = tagged.link.empty() ? x : tagged.link;
      const bool is_remote_subscription = isHttpSubscriptionLink(
          link, tagged.has_provider || tagged.has_interval);
      const int item_group_id = groupID++;

      if (is_remote_subscription) {
        if (tagged.has_proxy_direct) {
          *status_code = 400;
          return {true, providerDirectScopeError(index)};
        }
        if (tagged.has_interval && tagged.interval <= 0) {
          *status_code = 400;
          return {true, surgePolicyPathIntervalError(index)};
        }
        if (hasUnsafeQuanXRemoteUrlChar(link)) {
          *status_code = 400;
          return {true, stashProxyProviderSourceError(index)};
        }
        writeLog(LOG_LEVEL_INFO,
                 "检测到 Stash proxy-provider 远程订阅：" +
                     summarizeUrlForLog(link) + "，将由客户端更新。");
        subscription_urls.push_back(
            {link, tagged.tag, tagged.provider,
             tagged.has_interval ? tagged.interval : 3600, item_group_id});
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
      std::string node_link = link;
      if (tagged.has_tag)
        node_link = "tag:" + tagged.tag + "," + link;
      node_urls.push_back(
          {std::move(node_link), item_group_id, isLegacyHttpProxyUri(link)});
      explain.node_link_count++;
    }

    std::unordered_set<std::string> provider_names;

    size_t generated_index = 0;
    for (const StashRemoteLinkItem &item : subscription_urls) {
      std::string requested = sanitizeRemoteResourceName(item.requested_name);
      if (requested.empty())
        requested =
            "SubConverter_Provider_" + std::to_string(++generated_index);

      StashProxyProvider provider;
      provider.name = reserveStashProviderName(requested, provider_names);
      provider.requested_name = item.requested_name;
      provider.selection_name = provider.name;
      provider.source_tag = item.source_tag;
      provider.url = item.url;
      provider.path = "./providers/" + provider.name + ".yaml";
      provider.interval = item.interval;
      provider.group_id = item.group_id;
      provider.headers = provider_headers;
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
        explain_provider.name_generated = item.requested_name.empty();
        explain_provider.group_id = provider.group_id;
        explain_provider.interval = provider.interval;
        explain_provider.proxy_direct = false;
        explain.providers.push_back(std::move(explain_provider));
      }
      ext.stash_proxy_providers.push_back(std::move(provider));
    }

    for (const StashNodeLinkItem &item : node_urls) {
      string_array import_urls{item.url};
      if (importItems(import_urls, true, FetchContext::PublicRequest) != 0) {
        source_calls++;
        source_failures++;
        continue;
      }
      for (std::string &x : import_urls) {
        source_calls++;
        parse_settings item_parse_set = parse_set;
        item_parse_set.force_direct_link = item.force_direct_link;
        if (addNodes(x, nodes, item.group_id, item_parse_set) == -1) {
          source_failures++;
          writeLog(LOG_LEVEL_WARNING,
                   "已跳过无效节点链接：" + summarizeUrlForLog(x) +
                       "，继续处理其他节点。");
        }
      }
    }
  } else if (loon_remote_eligible) {
    struct LoonRemoteLinkItem {
      std::string url;
      std::string source_tag;
      std::string requested_name;
      int group_id = 0;
    };
    struct LoonNodeLinkItem {
      std::string url;
      int group_id = 0;
      bool force_direct_link = false;
    };
    std::vector<LoonRemoteLinkItem> subscription_urls;
    std::vector<LoonNodeLinkItem> node_urls;

    for (size_t index = 0; index < urls.size(); ++index) {
      std::string &x = urls[index];
      x = regTrim(x);
      TaggedLink tagged = parseTaggedLink(x);
      if (tagged.error != TaggedLink::Error::None) {
        *status_code = 400;
        return {true, providerLinkPrefixError(index, tagged.error)};
      }
      std::string link = tagged.link.empty() ? x : tagged.link;
      const bool is_remote_subscription =
          isHttpSubscriptionLink(link, tagged.has_provider);
      const int item_group_id = groupID++;

      if (is_remote_subscription) {
        if (tagged.has_interval) {
          *status_code = 400;
          return {true, providerIntervalScopeError(index)};
        }
        if (tagged.has_proxy_direct) {
          *status_code = 400;
          return {true, providerDirectScopeError(index)};
        }
        if (hasUnsafeQuanXRemoteUrlChar(link)) {
          *status_code = 400;
          return {true, loonRemoteProxySourceError(index)};
        }
        writeLog(LOG_LEVEL_INFO,
                 "检测到 Loon Remote Proxy 远程订阅：" +
                     summarizeUrlForLog(link) + "，将由客户端更新。");
        subscription_urls.push_back(
            {link, tagged.tag, tagged.provider, item_group_id});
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
      std::string node_link = link;
      if (tagged.has_tag)
        node_link = "tag:" + tagged.tag + "," + link;
      node_urls.push_back(
          {std::move(node_link), item_group_id, isLegacyHttpProxyUri(link)});
      explain.node_link_count++;
    }

    std::unordered_set<std::string> resource_names;
    auto reserve_resource_name = [&](const std::string &base) {
      std::string base_name = clampProviderNameLength(base, 64);
      if (base_name.empty())
        base_name = "SubConverter_Remote";
      if (resource_names.insert(base_name).second)
        return base_name;
      int suffix_index = 1;
      while (true) {
        const std::string suffix = "_" + std::to_string(suffix_index++);
        const size_t max_base = 64 > suffix.size() ? 64 - suffix.size() : 0;
        const std::string candidate =
            clampProviderNameLength(base_name, max_base) + suffix;
        if (resource_names.insert(candidate).second)
          return candidate;
      }
    };

    size_t generated_index = 0;
    for (const LoonRemoteLinkItem &item : subscription_urls) {
      std::string requested = sanitizeRemoteResourceName(item.requested_name);
      if (requested.empty())
        requested =
            "SubConverter_Remote_" + std::to_string(++generated_index);

      LoonRemoteProxyResource remote;
      remote.resource_name = reserve_resource_name(requested);
      remote.requested_name = item.requested_name;
      remote.selection_name = remote.resource_name;
      remote.source_tag = item.source_tag;
      remote.url = item.url;
      remote.group_id = item.group_id;
      writeLog(LOG_LEVEL_INFO,
               "LOON_REMOTE_PROXY_CREATED group_id=" +
                   std::to_string(remote.group_id) + " source=" +
                   summarizeUrlForLog(remote.url));
      ext.loon_remote_proxies.push_back(std::move(remote));
    }

    for (const LoonNodeLinkItem &item : node_urls) {
      string_array import_urls{item.url};
      if (importItems(import_urls, true, FetchContext::PublicRequest) != 0) {
        source_calls++;
        source_failures++;
        continue;
      }
      for (std::string &x : import_urls) {
        source_calls++;
        parse_settings item_parse_set = parse_set;
        item_parse_set.force_direct_link = item.force_direct_link;
        if (addNodes(x, nodes, item.group_id, item_parse_set) == -1) {
          source_failures++;
          writeLog(LOG_LEVEL_WARNING,
                   "已跳过无效节点链接：" + summarizeUrlForLog(x) +
                       "，继续处理其他节点。");
        }
      }
    }
  } else if (surge_remote_eligible || surfboard_remote_eligible) {
    struct PolicyPathRemoteLinkItem {
      std::string url;
      std::string source_tag;
      std::string requested_name;
      int interval = 0;
      bool has_interval = false;
      int group_id = 0;
    };
    struct PolicyPathNodeLinkItem {
      std::string url;
      int group_id = 0;
      bool force_direct_link = false;
    };
    std::vector<PolicyPathRemoteLinkItem> subscription_urls;
    std::vector<PolicyPathNodeLinkItem> node_urls;

    for (size_t index = 0; index < urls.size(); ++index) {
      std::string &x = urls[index];
      x = regTrim(x);
      TaggedLink tagged = parseTaggedLink(x);
      if (tagged.error != TaggedLink::Error::None) {
        *status_code = 400;
        return {true, providerLinkPrefixError(index, tagged.error)};
      }

      std::string link = tagged.link.empty() ? x : tagged.link;
      const bool is_remote_subscription = isHttpSubscriptionLink(
          link, tagged.has_provider ||
                    (surge_remote_eligible && tagged.has_interval));
      const int item_group_id = groupID++;
      if (is_remote_subscription) {
        if (tagged.has_proxy_direct) {
          *status_code = 400;
          return {true, providerDirectScopeError(index)};
        }
        if (surfboard_remote_eligible && tagged.has_interval) {
          *status_code = 400;
          return {true, providerIntervalScopeError(index)};
        }
        if (surge_remote_eligible && tagged.has_interval &&
            tagged.interval <= 0) {
          *status_code = 400;
          return {true, surgePolicyPathIntervalError(index)};
        }
        if (hasUnsafeQuanXRemoteUrlChar(link)) {
          *status_code = 400;
          return {true, surge_remote_eligible
                            ? surgePolicyPathSourceError(index)
                            : surfboardPolicyPathSourceError(index)};
        }
        writeLog(LOG_LEVEL_INFO,
                 std::string("检测到 ") +
                     (surge_remote_eligible ? "Surge" : "Surfboard") +
                     " policy-path 远程订阅：" +
                     summarizeUrlForLog(link) + "，将由客户端更新。");
        subscription_urls.push_back({link, tagged.tag, tagged.provider,
                                     tagged.interval, tagged.has_interval,
                                     item_group_id});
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
      std::string node_link = link;
      if (tagged.has_tag)
        node_link = "tag:" + tagged.tag + "," + link;
      node_urls.push_back(
          {std::move(node_link), item_group_id, isLegacyHttpProxyUri(link)});
      explain.node_link_count++;
    }

    for (const PolicyPathRemoteLinkItem &item : subscription_urls) {
      if (surge_remote_eligible) {
        SurgePolicyPathResource resource;
        resource.url = item.url;
        resource.source_tag = item.source_tag;
        resource.requested_name = item.requested_name;
        resource.update_interval = item.interval;
        resource.has_update_interval = item.has_interval;
        resource.group_id = item.group_id;
        writeLog(LOG_LEVEL_INFO,
                 "SURGE_POLICY_PATH_CREATED group_id=" +
                     std::to_string(resource.group_id) + " interval=" +
                     (resource.has_update_interval
                          ? std::to_string(resource.update_interval)
                          : std::string("client-default")) +
                     " source=" + summarizeUrlForLog(resource.url));
        ext.surge_policy_paths.push_back(std::move(resource));
      } else {
        SurfboardPolicyPathResource resource;
        resource.url = item.url;
        resource.source_tag = item.source_tag;
        resource.requested_name = item.requested_name;
        resource.group_id = item.group_id;
        writeLog(LOG_LEVEL_INFO,
                 "SURFBOARD_POLICY_PATH_CREATED group_id=" +
                     std::to_string(resource.group_id) +
                     " interval=client-default source=" +
                     summarizeUrlForLog(resource.url));
        ext.surfboard_policy_paths.push_back(std::move(resource));
      }
    }

    for (const PolicyPathNodeLinkItem &item : node_urls) {
      string_array import_urls{item.url};
      if (importItems(import_urls, true, FetchContext::PublicRequest) != 0) {
        source_calls++;
        source_failures++;
        continue;
      }
      for (std::string &x : import_urls) {
        source_calls++;
        parse_settings item_parse_set = parse_set;
        item_parse_set.force_direct_link = item.force_direct_link;
        if (addNodes(x, nodes, item.group_id, item_parse_set) == -1) {
          source_failures++;
          writeLog(LOG_LEVEL_WARNING,
                   "已跳过无效节点链接：" + summarizeUrlForLog(x) +
                       "，继续处理其他节点。");
        }
      }
    }
  } else {
    if (importItems(urls, true, FetchContext::PublicRequest) != 0 && !settings.skipFailedLinks)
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
  }

  explain.provider_count =
      ext.providers.size() + ext.stash_proxy_providers.size();
  explain.remote_subscription_count = ext.quanx_server_remotes.size() +
                                      ext.surge_policy_paths.size() +
                                      ext.surfboard_policy_paths.size() +
                                      ext.loon_remote_proxies.size() +
                                      ext.stash_proxy_providers.size();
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
      ext.quanx_server_remotes.empty() && ext.surge_policy_paths.empty() &&
      ext.surfboard_policy_paths.empty() && ext.loon_remote_proxies.empty() &&
      ext.stash_proxy_providers.empty()) {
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
  if (argPrependInsert) {
    std::move(nodes.begin(), nodes.end(), std::back_inserter(insert_nodes));
    nodes.swap(insert_nodes);
  } else {
    std::move(insert_nodes.begin(), insert_nodes.end(),
              std::back_inserter(nodes));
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
          } catch (qjs::exception) {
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
