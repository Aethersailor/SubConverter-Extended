#ifndef SUBCONVERTER_POLICY_TARGET_PLAN_H
#define SUBCONVERTER_POLICY_TARGET_PLAN_H

#include <utility>

#include "policy/document.h"
#include "policy/policy.h"
#include "policy/target.h"
#include "policy/source_plan.h"

enum class FetchContext;

namespace subscription {

// Read-only input to source, rule and base planning. Construct it from the
// current request after overrides have been applied, never across a resume.
struct TargetContext {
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

struct TemplatePlan {
  const std::string &path;
  FetchContext context;
  bool required;
};

// One binding per completed planning pass. Group and rule inputs are
// immutable and can survive a wait. The typed source plan is materialized
// only at the source stage, so an earlier template error still wins.
struct TargetPlan : TargetContext {
  const GroupPlan &groups;
  const RulePlan *rules;
  TemplatePlan base;
  FetchContext ruleset_context;
  SourcePlanOptions source_options;
  PolicyRequirements compatibility;

  SourceDeliveryPlan compileSources() const {
    return planSources(*this, groups, source_options);
  }
  SourceDeliveryPlan compileSources(SourceCatalog catalog) const {
    return planSources(*this, groups, source_options, std::move(catalog));
  }
};

} // namespace subscription

#endif
