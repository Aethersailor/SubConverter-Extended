#ifndef SUBCONVERTER_POLICY_TARGET_PLAN_H
#define SUBCONVERTER_POLICY_TARGET_PLAN_H

#include "policy/policy.h"
#include "policy/target.h"

namespace subscription {

// Read-only input to source, rule and base planning. Construct it from the
// current request after overrides have been applied, never across a resume.
struct TargetPlan {
  PolicyView policy;
  const TargetDescriptor &client;
  int version;
  const std::string &sources;
  NodeTransformPlan transforms;
  bool explicit_provider_direct;

  bool fullConfig() const {
    return !policy.target.nodelist && !client.simpleSubscription();
  }

  bool generateRules() const {
    return policy.target.enable_rule_generator && fullConfig();
  }

  bool resolveBase() const {
    // SSSub needs its JSON base even for list output.
    return client.ssSub() || fullConfig();
  }
};

} // namespace subscription

#endif
