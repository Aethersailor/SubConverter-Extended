#ifndef SUBCONVERTER_POLICY_H
#define SUBCONVERTER_POLICY_H

#include <map>
#include <memory>
#include <string>

#include "config/regmatch.h"
#include "config/ruleset.h"

namespace subscription {

// Reference only fields needed to plan a target. The legacy exporter still
// owns its options, so pref, template and request overrides stay visible.
struct TargetOptions {
  const bool &enable_rule_generator;
  const bool &overwrite_original_rules;
  const RegexMatchConfigs &rename_array;
  const RegexMatchConfigs &emoji_array;
  const bool &add_emoji;
  const bool &remove_emoji;
  const bool &provider_emoji_enabled;
  const bool &append_proxy_type;
  const bool &nodelist;
  const bool &sort_flag;
  const bool &filter_deprecated;
  const bool &clash_new_field_name;
  const bool &clash_script;
  const std::string &managed_config_prefix;
  const std::string &quanx_dev_id;
  const tribool &udp;
  const tribool &tfo;
  const tribool &skip_cert_verify;
  const tribool &tls13;
  const bool &clash_classical_ruleset;
  const std::string &sort_script;
  const bool &provider_proxy_direct;
  const bool &authorized;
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

  // Client-managed remote resources cannot consume server-side node
  // transformations. Preserve explicit request semantics by selecting the
  // Legacy route, while configured defaults remain applicable to direct
  // nodes without disabling native remote subscriptions for existing
  // deployments.
  bool requested_remote_node_filter = false;
  bool requested_remote_node_rename = false;
  bool requested_remote_node_transform = false;
  bool requested_remote_node_option_override = false;
};

// A view is borrowed for a single planning pass. A resumed conversion can
// rebuild its policy and must obtain a fresh view.
struct PolicyView {
  const PolicySpec &spec;
  const TargetOptions &target;
};

} // namespace subscription

#endif
