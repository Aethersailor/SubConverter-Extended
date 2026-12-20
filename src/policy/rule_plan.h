#ifndef SUBCONVERTER_POLICY_RULE_PLAN_H
#define SUBCONVERTER_POLICY_RULE_PLAN_H

#include <cstdint>
#include <map>
#include <string>
#include <string_view>
#include <vector>

#include "policy/rule_spec.h"
#include "policy/target_kind.h"

extern const std::map<std::string, ruleset_type> RulesetTypes;
RulesetDelivery rulesetDelivery(RulesetRefreshMode mode, ruleset_type type,
                               const std::string &path, const RulesetOptions &options);

namespace subscription {

struct TargetOptions;
struct PolicyDocument;

// Own the selected rule input. A resumed request rebuilds execution state,
// so neither the template parser nor the previous policy may own our strings.
struct PlannedRule : PolicyRule {
  explicit PlannedRule(const RulesetConfig &config);
  PlannedRule(const PolicyRule &rule, const PolicyDocument &document);

  RulesetDelivery delivery = RulesetDelivery::ServerFetched;
  size_t inline_offset = 0;

  bool isInline() const { return kind != RuleSourceKind::Ruleset; }
  ruleset_type type() const { return format.value_or(RULESET_SURGE); }
  std::string_view literal() const {
    if (kind == RuleSourceKind::Final)
      return "FINAL";
    return std::string_view(source).substr(inline_offset);
  }
};

struct RulePlan {
  RulesetRefreshMode mode;
  bool reuse_preloaded = false;
  std::vector<PlannedRule> entries;

  static uint64_t minimumLegacyBytes(const RulesetConfigs &rules) noexcept;
  static uint64_t minimumDocumentBytes(const PolicyDocument &document) noexcept;
  uint64_t retainedBytes() const noexcept;
};

RulesetRefreshMode ruleRefreshMode(TargetKind target, const TargetOptions &options);
RulePlan planRules(const RulesetConfigs &configs, RulesetRefreshMode mode,
                   bool reuse_preloaded = false);
RulePlan planRules(const PolicyDocument &document, RulesetRefreshMode mode);

} // namespace subscription

#endif
