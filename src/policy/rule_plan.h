#ifndef SUBCONVERTER_POLICY_RULE_PLAN_H
#define SUBCONVERTER_POLICY_RULE_PLAN_H

#include <map>
#include <string>
#include <vector>

#include "generator/config/ruleconvert.h"
#include "policy/target_kind.h"

extern const std::map<std::string, ruleset_type> RulesetTypes;
RulesetDelivery rulesetDelivery(RulesetRefreshMode mode, ruleset_type type,
                               const std::string &path, const RulesetOptions &options);

namespace subscription {

struct TargetOptions;

// A rule may emit several resources or inline rules. Delivery only specifies
// whether the converter needs the source bytes. Keep one slot per input.
struct PlannedRule {
  explicit PlannedRule(const RulesetConfig &source) : config(source) {}

  const RulesetConfig &config;
  std::string path;
  ruleset_type type = RULESET_SURGE;
  RulesetDelivery delivery = RulesetDelivery::ServerFetched;
  size_t inline_offset = std::string::npos;

  bool isInline() const { return inline_offset != std::string::npos; }
  std::string inlineRule() const { return config.Url.substr(inline_offset); }
};

using RulePlan = std::vector<PlannedRule>;

RulesetRefreshMode ruleRefreshMode(TargetKind target, const TargetOptions &options);
RulePlan planRules(const RulesetConfigs &configs, RulesetRefreshMode mode);
RulePlan planRules(RulesetConfigs &&, RulesetRefreshMode) = delete;

} // namespace subscription

#endif
