#include "rule_plan.h"

#include <string_view>

#include "policy/policy.h"
#include "policy/rule_projection.h"
#include "utils/string.h"

const std::map<std::string, ruleset_type> RulesetTypes = {
    {"clash-domain:", RULESET_CLASH_DOMAIN},
    {"clash-ipcidr:", RULESET_CLASH_IPCIDR},
    {"clash-classic:", RULESET_CLASH_CLASSICAL},
    {"quanx:", RULESET_QUANX},
    {"surge:", RULESET_SURGE}};

RulesetDelivery rulesetDelivery(RulesetRefreshMode mode, ruleset_type type,
                               const std::string &path, const RulesetOptions &options) {
  if (mode == RulesetRefreshMode::FetchAll ||
      !(startsWith(path, "https://") || startsWith(path, "http://")))
    return RulesetDelivery::ServerFetched;
  const bool clash_type = subscription::isClashRuleset(type);
  if (mode == RulesetRefreshMode::PreferClashClassicalProviders ||
      (mode == RulesetRefreshMode::PreferClashProviders && clash_type))
    return RulesetDelivery::ClashProvider;
  if (mode == RulesetRefreshMode::PreferNativeStashProviders && clash_type) {
    const auto name = toLower(path.substr(0, path.find_first_of("?#")));
    if (!options.stash_format.empty() || endsWith(name, ".mrs") ||
        endsWith(name, ".yaml") || endsWith(name, ".yml"))
      return RulesetDelivery::NativeStashProvider;
  }
  return RulesetDelivery::ServerFetched;
}

namespace subscription {

RulesetRefreshMode ruleRefreshMode(TargetKind target, const TargetOptions &options) {
  if (target == TargetKind::Stash)
    return RulesetRefreshMode::PreferNativeStashProviders;
  if (target == TargetKind::Clash || target == TargetKind::ClashR) {
    const bool managed = !options.managed_config_prefix.empty();
    if (managed && options.clash_classical_ruleset)
      return RulesetRefreshMode::PreferClashClassicalProviders;
    if (managed || options.clash_script)
      return RulesetRefreshMode::PreferClashProviders;
  }
  return RulesetRefreshMode::FetchAll;
}

RulePlan planRules(const RulesetConfigs &configs, RulesetRefreshMode mode) {
  RulePlan plan;
  plan.reserve(configs.size());
  for (const auto &config : configs) {
    auto &rule = plan.emplace_back(config);
    // The legacy marker takes precedence over a type prefix, even mid-string.
    rule.inline_offset = config.Url.find("[]");
    if (rule.isInline())
      continue;

    std::string_view path = config.Url;
    for (const auto &[prefix, type] : RulesetTypes) {
      if (path.starts_with(prefix)) {
        path.remove_prefix(prefix.size());
        rule.type = type;
        break;
      }
    }
    rule.path = path;
    rule.delivery = rulesetDelivery(mode, rule.type, rule.path, config.Options);
  }
  return plan;
}

} // namespace subscription
