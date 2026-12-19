#ifndef SUBCONVERTER_POLICY_H
#define SUBCONVERTER_POLICY_H

#include <map>
#include <memory>
#include <string>

#include "policy/transform.h"

namespace subscription {

// Reference only fields needed to plan a target. The legacy exporter still
// owns its options, so pref, template and request overrides stay visible.
struct TargetOptions {
  NodeOptions nodes;
  const bool &enable_rule_generator;
  const bool &overwrite_original_rules;
  const bool &provider_emoji_enabled;
  const bool &nodelist;
  const bool &clash_new_field_name;
  const bool &clash_script;
  const std::string &managed_config_prefix;
  const std::string &quanx_dev_id;
  const bool &clash_classical_ruleset;
  const bool &provider_proxy_direct;
};

struct PolicyDocument;
class GroupPlan;
struct RulePlan;

struct PolicySpec {
  std::shared_ptr<const PolicyDocument> document;
  std::shared_ptr<const GroupPlan> groups;
  std::shared_ptr<const RulePlan> rules;
  size_t configured_rule_count = 0;
  string_array include_remarks;
  string_array exclude_remarks;
  int update_interval = 0;
  bool update_strict = false;

  std::string base_template;

  // Optional structured policy constraints. Legacy requests keep the existing
  // delivery choice, filtering behavior and provider probe interval.
  bool prefer_native = true;
  bool deny_subscription_fetch = false;
  bool reject_unsupported_nodes = false;
  int provider_health_interval = 300;
  std::map<std::string, std::string> provider_headers;

  NodeOverrides node_overrides;
};

// A view is borrowed for a single planning pass. A resumed conversion can
// rebuild its policy and must obtain a fresh view.
struct PolicyView {
  const PolicySpec &spec;
  const TargetOptions &target;
};

} // namespace subscription

#endif
