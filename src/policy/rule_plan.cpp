#include "rule_plan.h"

#include <string_view>

#include "policy/document.h"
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

PlannedRule::PlannedRule(const PolicyRule &rule, const PolicyDocument &document)
    : PolicyRule(rule) {
  if (group_index)
    group = document.destination(rule);
  // Script mode must distinguish a typed domain from a legacy []DOMAIN.
  if (kind == RuleSourceKind::Domain)
    delivery = RulesetDelivery::StructuredInline;
}

PlannedRule::PlannedRule(const RulesetConfig &config) {
  group = config.Group;
  options = config.Options;
  interval = config.Interval;
  // Legacy markers win over type prefixes, even mid-string. Retain the
  // complete spelling for the asynchronous renderer and the literal offset.
  const auto offset = config.Url.find("[]");
  if (offset != std::string::npos) {
    kind = RuleSourceKind::LegacyInline;
    source = config.Url;
    inline_offset = offset + 2;
    return;
  }
  std::string_view path = config.Url;
  for (const auto &[prefix, type] : RulesetTypes) {
    if (path.starts_with(prefix)) {
      path.remove_prefix(prefix.size());
      format = type;
      break;
    }
  }
  source = path;
}

static uint64_t copiedBytes(const std::string &text) noexcept {
  return text.size() > std::string().capacity() ? text.size() + 1 : 0;
}

uint64_t RulePlan::minimumLegacyBytes(const RulesetConfigs &rules) noexcept {
  uint64_t bytes = sizeof(RulePlan) + rules.size() * sizeof(PlannedRule);
  for (const auto &rule : rules)
    bytes += copiedBytes(rule.Group) + copiedBytes(rule.Url) +
             copiedBytes(rule.Options.stash_format);
  return bytes;
}

uint64_t RulePlan::minimumDocumentBytes(const PolicyDocument &document) noexcept {
  const auto &rules = document.rules;
  if (rules.empty())
    return 0;
  uint64_t bytes = sizeof(RulePlan) + rules.size() * sizeof(PlannedRule);
  for (const auto &rule : rules)
    bytes += copiedBytes(document.destination(rule)) + copiedBytes(rule.source) +
             copiedBytes(rule.options.stash_format);
  return bytes;
}

uint64_t RulePlan::retainedBytes() const noexcept {
  uint64_t bytes = sizeof(RulePlan) + entries.capacity() * sizeof(PlannedRule);
  for (const auto &rule : entries)
    for (const auto *text : {&rule.group, &rule.source, &rule.options.stash_format})
      if (text->capacity() > std::string().capacity())
        bytes += text->capacity() + 1;
  return bytes;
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

template <class Rules, class... Context>
static RulePlan buildRulePlan(const Rules &configs, RulesetRefreshMode mode,
                              const Context &...context) {
  RulePlan plan{mode, false, {}};
  plan.entries.reserve(configs.size());
  for (const auto &config : configs) {
    auto &rule = plan.entries.emplace_back(config, context...);
    if (!rule.isInline())
      rule.delivery = rulesetDelivery(mode, rule.type(), rule.source, rule.options);
  }
  return plan;
}

RulePlan planRules(const RulesetConfigs &configs, RulesetRefreshMode mode,
                   bool reuse_preloaded) {
  auto plan = buildRulePlan(configs, mode);
  plan.reuse_preloaded = reuse_preloaded;
  return plan;
}

RulePlan planRules(const PolicyDocument &document, RulesetRefreshMode mode) {
  return buildRulePlan(document.rules, mode, document);
}

} // namespace subscription
