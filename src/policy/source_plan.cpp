#include "source_plan.h"

#include <algorithm>
#include <unordered_set>
#include <utility>

#include "parser/mihomo_scheme_utils.h"
#include "policy/group_plan.h"
#include "policy/selector.h"
#include "policy/target_plan.h"
#include "utils/md5/md5_interface.h"
#include "utils/regexp.h"
#include "utils/string.h"
#include "utils/urlencode.h"

namespace subscription {

namespace {

static std::string defaultProviderName(const std::string &decoded_url) {
  return "Provider_" + toUpper(getMD5(decoded_url).substr(0, 6));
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

  RemoteResourceName reserve(const SourceSpec &source,
                             RemoteSubscriptionMode mode) {
    const bool clash = mode == RemoteSubscriptionMode::ClashProxyProvider;
    const bool stash = mode == RemoteSubscriptionMode::StashProxyProvider;
    const auto &item = source.options();
    std::string base = clash ? sanitizeProviderName(item.provider)
                             : sanitizeRemoteResourceName(item.provider);
    // Clash historically classifies a name for explain after the first pass.
    // Trimming dots can expose whitespace, so keep the second pass as well.
    const bool generated = base.empty();
    if (clash && !generated && base != item.provider)
      base = sanitizeProviderName(base);
    if (base.empty()) {
      if (clash && !item.link_decoded)
        base = defaultProviderName(urlDecode(source.link()));
      else if (clash || mode == RemoteSubscriptionMode::QuanXServerRemote)
        base = defaultProviderName(source.link());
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
      return {std::move(base), false, generated};
    for (size_t index = 1;; ++index) {
      const std::string suffix = "_" + std::to_string(index);
      const size_t limit = kProviderNameMaxLen - suffix.size();
      std::string prefix = truncateUtf8(base, limit);
      if (clash) {
        prefix = trimOf(prefix, '.', true, true);
        if (prefix.empty())
          prefix = truncateUtf8("Provider", limit);
      }
      std::string candidate = prefix + suffix;
      if (try_reserve(candidate))
        return {std::move(candidate), true, generated};
    }
  }
};

static bool hasUnsafeRemoteUrlChar(const std::string &url) {
  return std::any_of(url.begin(), url.end(), [](unsigned char ch) {
    return ch <= 0x20 || ch == 0x7f;
  });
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

static const char *remoteSelectorError(const ParsedSelector &selector,
                                       bool (*safe)(const std::string &)) {
  if (selector.isSource()) {
    if (selector.kind == SelectorKind::Group && !regValid(selector.target))
      return "invalid-group-regex";
    if (selector.pattern.empty())
      return nullptr;
  } else if (selector.kind != SelectorKind::Remark) {
    return "unsupported-group-selector";
  }
  const auto &pattern = selector.remarkPattern();
  if (!safe(pattern) || !regValid(pattern))
    return "unsafe-group-regex";
  return nullptr;
}

static const char *quanxFallbackReason(
    const TargetPlan &target, const GroupPlan &groups,
    SourcePlanOptions options, const SourceCatalog &sources) {
  const auto &policy = target.policy.spec;
  const auto &ext = target.policy.target;
  for (const auto &source : sources)
    if (source.kind == SourceKind::Import)
      return "imported-source-list";
  if (!policy.include_remarks.empty() || !policy.exclude_remarks.empty())
    return "node-filters";
  if (!ext.rename_array.empty())
    return "provider-rename";
  if (target.group_override)
    return "group-override";
  if (ext.add_emoji || ext.remove_emoji || ext.append_proxy_type ||
      ext.sort_flag || ext.filter_deprecated || options.has_filter_script)
    return "node-transform";
  if (!ext.udp.is_undef() || !ext.tfo.is_undef() ||
      !ext.skip_cert_verify.is_undef() || !ext.tls13.is_undef())
    return "node-option-override";

  for (const auto &[group, projection, selectors] : groups.entries()) {
    if (projection.remote == RemoteGroupPolicy::Skip)
      continue;

    size_t dynamic_rule_count = 0;
    for (const auto &selector : selectors) {
      if (selector.isRemoteLiteral())
        continue;
      if (const char *reason =
              remoteSelectorError(selector, remotePolicyRegexIsSafe))
        return reason;
      if (++dynamic_rule_count > 1)
        return "multiple-group-selectors";
    }
    if (!group.UsingProvider.empty() && dynamic_rule_count)
      return "provider-and-rule-selectors";
  }
  return nullptr;
}

static const char *remoteNodeFallbackReason(const TargetPlan &target) {
  const auto &policy = target.policy.spec;
  if (policy.requested_remote_node_filter)
    return "node-filters";
  if (policy.requested_remote_node_rename)
    return "provider-rename";
  if (target.group_override)
    return "group-override";
  if (policy.requested_remote_node_transform)
    return "node-transform";
  if (policy.requested_remote_node_option_override)
    return "node-option-override";
  return nullptr;
}

static const char *policyPathFallbackReason(
    const TargetPlan &target, const GroupPlan &groups,
    SourcePlanOptions options, SourceDeliveryPlan &plan) {
  const bool surfboard = plan.mode == RemoteSubscriptionMode::SurfboardPolicyPath;
  if (surfboard ? !options.surfboard_policy_path : !options.surge_policy_path)
    return "disabled-by-config";
  if (!surfboard && target.version < 3)
    return "unsupported-target-version";

  const auto &sources = plan.sources;
  size_t remote_subscription_count = 0;
  size_t remote_index = 0;
  for (size_t index = 0; index < sources.size(); ++index) {
    const auto &source = sources[index];
    if (source.kind == SourceKind::Import)
      return "imported-source-list";
    if (surfboard && source.options().has_interval)
      return "unsupported-update-interval";
    if (source.options().error == TaggedLink::Error::None &&
        source.kind == SourceKind::RemoteSubscription) {
      ++remote_subscription_count;
      remote_index = index;
    }
  }
  if (remote_subscription_count == 0)
    return "no-remote-subscription";
  if (remote_subscription_count > 1)
    return "multiple-remote-subscriptions";

  if (const char *reason = remoteNodeFallbackReason(target))
    return reason;

  const auto &subscription = sources[remote_index].options();
  const int remote_group_id = static_cast<int>(remote_index);
  bool selects_remote = false;
  for (const auto &[group, projection, selectors] : groups.entries()) {
    size_t dynamic_rule_count = 0;
    for (const auto &selector : selectors) {
      if (selector.isRemoteLiteral())
        continue;
      if (const char *reason =
              remoteSelectorError(selector, policyPathRegexIsSafe))
        return reason;
      if (!selects_remote &&
          matchesRemoteSource(selector, remote_group_id, subscription.tag))
        selects_remote = true;
      // A second dynamic selector cannot share the same policy-path filter.
      if (++dynamic_rule_count > 1)
        return "multiple-group-selectors";
    }

    if (!group.UsingProvider.empty()) {
      if (dynamic_rule_count)
        return "provider-and-rule-selectors";
      if (!selects_remote && !subscription.provider.empty() &&
          std::find(group.UsingProvider.begin(), group.UsingProvider.end(),
                    subscription.provider) != group.UsingProvider.end())
        selects_remote = true;
    }
    if (projection.remote == RemoteGroupPolicy::RejectDynamic &&
        (dynamic_rule_count || !group.UsingProvider.empty()))
      return "unsupported-group-type";
  }

  if (!selects_remote)
    return "no-remote-policy-group";
  plan.remotes.push_back({remote_index, {}});
  return nullptr;
}

static const char *namedRemoteFallbackReason(
    const TargetPlan &target, const GroupPlan &groups,
    SourcePlanOptions options, SourceDeliveryPlan &plan) {
  const bool stash = plan.mode == RemoteSubscriptionMode::StashProxyProvider;
  if (!stash && !options.loon_remote_proxy)
    return "disabled-by-config";
  if (stash && target.explicit_provider_direct)
    return "unsupported-provider-proxy";

  auto &remotes = plan.remotes;
  RemoteResourceNames names;
  for (size_t index = 0; index < plan.sources.size(); ++index) {
    const auto &source = plan.sources[index];
    const auto &tagged = source.options();
    if (source.kind == SourceKind::Import)
      return "imported-source-list";
    if (stash && tagged.has_proxy_direct)
      return "unsupported-provider-proxy";
    if (tagged.has_interval && !stash)
      return "unsupported-update-interval";
    if (tagged.has_interval && tagged.interval <= 0)
      return "invalid-update-interval";
    if (tagged.error == TaggedLink::Error::None &&
        source.kind == SourceKind::RemoteSubscription)
      remotes.push_back({index, names.reserve(source, plan.mode)});
  }
  if (remotes.empty())
    return "no-remote-subscription";

  if (const char *reason = remoteNodeFallbackReason(target))
    return reason;

  // The built-in Stash base attaches all providers to its Proxy selector.
  if (stash && groups.entries().empty())
    return nullptr;

  bool selects_remote = false;
  for (const auto &[group, projection, selectors] : groups.entries()) {
    if (projection.remote == RemoteGroupPolicy::Reject)
      return "unsupported-group-type";
    size_t dynamic_selector_count = 0;
    for (const auto &selector : selectors) {
      if (selector.isRemoteLiteral() || mihomo::isHttpSchemeLink(selector.original))
        continue;
      const auto safe = stash ? remotePolicyRegexIsSafe : policyPathRegexIsSafe;
      if (const char *reason = remoteSelectorError(selector, safe))
        return reason;
      if (++dynamic_selector_count > 1 && stash)
        return "multiple-group-selectors";
      if (!selects_remote)
        selects_remote = std::any_of(
            remotes.begin(), remotes.end(), [&](const auto &remote) {
              return matchesRemoteSource(selector, static_cast<int>(remote.index),
                                         plan.sources[remote.index].options().tag);
            });
    }

    if (stash && !group.UsingProvider.empty() && dynamic_selector_count)
      return "provider-and-rule-selectors";
    for (const std::string &provider : group.UsingProvider) {
      if (selects_remote)
        break;
      const std::string sanitized = sanitizeRemoteResourceName(provider);
      if (std::any_of(remotes.begin(), remotes.end(), [&](const auto &remote) {
            // A generated Loon suffix is addressable only by its exact
            // spelling. Sanitizing a different selector can create a false hit.
            return provider == plan.sources[remote.index].options().provider ||
                   provider == remote.selection.value ||
                   ((stash || !remote.selection.suffixed) &&
                    sanitized == remote.selection.value);
          }))
        selects_remote = true;
    }

    if (projection.remote == RemoteGroupPolicy::RejectDynamic &&
        (dynamic_selector_count || !group.UsingProvider.empty()))
      return "unsupported-group-type";
  }

  return selects_remote ? nullptr : "no-remote-policy-group";
}

} // namespace

// Plan with the original group indexes. A native fallback still needs the
// original spellings for imports and the legacy provider-prefix rules.
SourceDeliveryPlan planSources(const TargetPlan &target, const GroupPlan &groups,
                               SourcePlanOptions options) {
  SourceDeliveryPlan plan;
  const auto mode = target.client.remote_subscription_mode;
  plan.sources = classifySources(target.sources, mode);
  plan.native_target = target.client.nativeRemote();
  if (target.policy.target.nodelist || !target.policy.spec.prefer_native) {
    plan.reason = target.policy.target.nodelist ? "list-mode" : "disabled-by-policy";
    return plan;
  }

  plan.mode = mode;
  const char *fallback = nullptr;
  switch (mode) {
  case RemoteSubscriptionMode::ServerSideParse:
    return plan;
  case RemoteSubscriptionMode::ClashProxyProvider:
    break;
  case RemoteSubscriptionMode::QuanXServerRemote:
    fallback = quanxFallbackReason(target, groups, options, plan.sources);
    break;
  case RemoteSubscriptionMode::SurgePolicyPath:
  case RemoteSubscriptionMode::SurfboardPolicyPath:
    fallback = policyPathFallbackReason(target, groups, options, plan);
    break;
  case RemoteSubscriptionMode::LoonRemoteProxy:
  case RemoteSubscriptionMode::StashProxyProvider:
    fallback = namedRemoteFallbackReason(target, groups, options, plan);
    break;
  }
  if (fallback) {
    plan.mode = RemoteSubscriptionMode::ServerSideParse;
    plan.remotes.clear();
  } else if (mode == RemoteSubscriptionMode::ClashProxyProvider ||
             mode == RemoteSubscriptionMode::QuanXServerRemote) {
    for (size_t index = 0; index < plan.sources.size(); ++index)
      if (plan.sources[index].kind == SourceKind::RemoteSubscription)
        plan.remotes.push_back({index, {}});
  }
  if (plan.native_target)
    plan.reason = fallback ? fallback : "native-capable";
  return plan;
}

uint64_t SourceDeliveryPlan::retainedBytes() const noexcept {
  const auto storage = [](const std::string &s) -> uint64_t {
    return s.capacity() > std::string().capacity() ? s.capacity() + 1 : 0;
  };
  uint64_t bytes = sizeof(SourceDeliveryPlan) + storage(reason) +
                   sources.capacity() * sizeof(SourceSpec) +
                   remotes.capacity() * sizeof(PlannedRemote);
  for (const auto &source : sources) {
    bytes += storage(source.original);
    if (source.prefixed) {
      const auto &link = *source.prefixed;
      bytes += sizeof(TaggedLink) + storage(link.tag) + storage(link.provider) +
               storage(link.link) + storage(link.user_agent) + storage(link.dialer_proxy);
    }
  }
  for (const auto &remote : remotes)
    bytes += storage(remote.selection.value);
  return bytes;
}

SourceError validateSource(const SourceSpec &source, RemoteSubscriptionMode mode) {
  const auto &tagged = source.options();
  if (tagged.error != TaggedLink::Error::None)
    return SourceError::Prefix;
  const bool remote = mode != RemoteSubscriptionMode::ServerSideParse &&
                      source.kind == SourceKind::RemoteSubscription;
  if (remote && mode == RemoteSubscriptionMode::ClashProxyProvider)
    return SourceError::None;
  if (tagged.has_interval &&
      (!remote || mode == RemoteSubscriptionMode::LoonRemoteProxy))
    return SourceError::IntervalScope;
  if (tagged.has_proxy_direct)
    return SourceError::ProxyDirectScope;
  if (remote) {
    if (mode == RemoteSubscriptionMode::SurfboardPolicyPath && tagged.has_interval)
      return SourceError::IntervalScope;
    if (mode != RemoteSubscriptionMode::QuanXServerRemote &&
        tagged.has_interval && tagged.interval <= 0)
      return SourceError::PolicyPathInterval;
    if (hasUnsafeRemoteUrlChar(source.link()))
      return SourceError::UnsafeRemoteUrl;
  }
  return SourceError::None;
}

void assignRemoteNames(SourceDeliveryPlan &plan) {
  if (plan.mode != RemoteSubscriptionMode::ClashProxyProvider &&
      plan.mode != RemoteSubscriptionMode::QuanXServerRemote)
    return;
  RemoteResourceNames names;
  for (auto &[index, selection] : plan.remotes)
    selection = names.reserve(plan.sources[index], plan.mode);
}

} // namespace subscription
