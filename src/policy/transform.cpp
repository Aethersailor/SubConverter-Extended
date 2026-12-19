#include "transform.h"

#include <algorithm>

namespace subscription {

size_t NodeTransformPlan::transformCount() const {
  return static_cast<size_t>(nodes.add_emoji) + nodes.remove_emoji +
         nodes.append_proxy_type + nodes.sort_flag + nodes.filter_deprecated +
         !filter_script.empty();
}

size_t NodeTransformPlan::optionCount() const {
  return static_cast<size_t>(!nodes.udp.is_undef()) + !nodes.tfo.is_undef() +
         !nodes.skip_cert_verify.is_undef() + !nodes.tls13.is_undef();
}

bool NodeTransformPlan::requiresScriptLane() const {
  // The operator's filter is independent of the request's script privileges.
  if (!filter_script.empty())
    return true;
  if (!nodes.authorized)
    return false;
  if (nodes.sort_flag && !nodes.sort_script.empty())
    return true;
  const auto has_script = [](const RegexMatchConfigs &rules) {
    return std::any_of(rules.begin(), rules.end(), [](const RegexMatchConfig &rule) {
      return !rule.Script.empty();
    });
  };
  return has_script(nodes.rename_array) || has_script(nodes.emoji_array);
}

const char *NodeTransformPlan::remoteFallbackReason(RemoteTransformScope scope) const {
  const NodeOverrides required = scope == RemoteTransformScope::Explicit
      ? requested
      : NodeOverrides{filterCount() != 0, !nodes.rename_array.empty(),
                      transformCount() != 0, optionCount() != 0};
  if (required.filter)
    return "node-filters";
  if (required.rename)
    return "provider-rename";
  if (!group.empty())
    return "group-override";
  if (required.transform)
    return "node-transform";
  if (required.options)
    return "node-option-override";
  return nullptr;
}

} // namespace subscription
