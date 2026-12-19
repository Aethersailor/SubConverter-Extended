#ifndef SUBCONVERTER_POLICY_RULE_PLAN_H
#define SUBCONVERTER_POLICY_RULE_PLAN_H

#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "generator/config/ruleconvert.h"
#include "policy/rule_spec.h"
#include "policy/target_kind.h"

extern const std::map<std::string, ruleset_type> RulesetTypes;
RulesetDelivery rulesetDelivery(RulesetRefreshMode mode, ruleset_type type,
                               const std::string &path, const RulesetOptions &options);

namespace subscription {

struct TargetOptions;

// One ordered slot per input. Metadata and legacy text are borrowed until
// the handler binds the plan to owned RulesetContent instances.
struct PlannedRule {
  explicit PlannedRule(const RulesetConfig &config);
  explicit PlannedRule(const PolicyRule &rule);
  PlannedRule(RulesetConfig &&) = delete;
  PlannedRule(PolicyRule &&) = delete;

  const std::string &group;
  const RulesetOptions &options;
  Integer interval;
  RuleSourceKind kind = RuleSourceKind::Ruleset;
  std::string path;
  std::optional<ruleset_type> format;
  RulesetDelivery delivery = RulesetDelivery::ServerFetched;
  std::string_view legacy_url;
  std::string_view legacy_inline;

  bool isInline() const { return kind != RuleSourceKind::Ruleset; }
  ruleset_type type() const { return format.value_or(RULESET_SURGE); }
};

using RulePlan = std::vector<PlannedRule>;

RulesetRefreshMode ruleRefreshMode(TargetKind target, const TargetOptions &options);
RulePlan planRules(const RulesetConfigs &configs, RulesetRefreshMode mode);
RulePlan planRules(RulesetConfigs &&, RulesetRefreshMode) = delete;
RulePlan planRules(const PolicyRules &rules, RulesetRefreshMode mode);
RulePlan planRules(PolicyRules &&, RulesetRefreshMode) = delete;

} // namespace subscription

#endif
