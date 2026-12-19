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

std::optional<ruleset_type> ruleFormat(std::string_view name) {
  for (const auto &[prefix, type] : RulesetTypes)
    if (name == std::string_view(prefix).substr(0, prefix.size() - 1))
      return type;
  return std::nullopt;
}

PlannedRule::PlannedRule(const PolicyRule &rule)
    : group(rule.group), options(rule.options), interval(rule.interval),
      kind(rule.kind), path(rule.source), format(rule.format) {}

PlannedRule::PlannedRule(const RulesetConfig &config)
    : group(config.Group), options(config.Options), interval(config.Interval),
      legacy_url(config.Url) {
  // The legacy marker takes precedence over a type prefix, even mid-string.
  const auto offset = legacy_url.find("[]");
  if (offset != std::string_view::npos) {
    kind = RuleSourceKind::LegacyInline;
    legacy_inline = legacy_url.substr(offset + 2);
    return;
  }
  auto source = legacy_url;
  for (const auto &[prefix, type] : RulesetTypes) {
    if (source.starts_with(prefix)) {
      source.remove_prefix(prefix.size());
      format = type;
      break;
    }
  }
  path = source;
}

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

template <class Rules>
static RulePlan buildRulePlan(const Rules &configs, RulesetRefreshMode mode) {
  RulePlan plan;
  plan.reserve(configs.size());
  for (const auto &config : configs) {
    auto &rule = plan.emplace_back(config);
    if (!rule.isInline())
      rule.delivery = rulesetDelivery(mode, rule.type(), rule.path, rule.options);
  }
  return plan;
}

RulePlan planRules(const RulesetConfigs &configs, RulesetRefreshMode mode) {
  return buildRulePlan(configs, mode);
}

RulePlan planRules(const PolicyRules &rules, RulesetRefreshMode mode) {
  return buildRulePlan(rules, mode);
}

} // namespace subscription
