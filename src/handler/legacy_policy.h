#ifndef SUBCONVERTER_LEGACY_POLICY_H
#define SUBCONVERTER_LEGACY_POLICY_H

#include "conversion_request.h"

namespace subscription {

// The selected template's trust boundary is independent of its contents.
// Full Clash rules use their own context, even when the regular rulesets
// are inherited from preferences.
struct PolicyResources {
  FetchContext base_context = FetchContext::TrustedConfig;
  FetchContext ruleset_context = FetchContext::TrustedConfig;
  FetchContext external_rule_context = FetchContext::TrustedConfig;
  string_array prepend_sources;
  string_array append_sources;
};

// Both dialects supply the same target and resource bindings.
TargetPlan compileTargetPlan(TargetContext context, const Settings &settings,
                             const PolicyResources &resources);

struct LegacyPolicyAdapter {
  const Settings &settings;
  ParsedSubRequest &parsed;
  EffectiveSubPolicy &policy;

  void initialize() const;
  const ProxyGroupConfigs &selectedGroups(const ExternalConfig &config) const;
  const RulesetConfigs &selectedRules(const ExternalConfig &config) const;
  PolicyResources apply(const ExternalConfig &config, FetchContext context) const;
  void finish() const;
};

} // namespace subscription

#endif
