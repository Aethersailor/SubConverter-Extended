#ifndef SUBCONVERTER_POLICY_H
#define SUBCONVERTER_POLICY_H

#include <map>
#include <memory>
#include <string>

#include "generator/config/subexport.h"

namespace subscription {

// Reference only fields needed to plan a target. The legacy exporter still
// owns its options, so pref, template and request overrides stay visible.
struct TargetOptions {
private:
  const extra_settings &generator;

public:
  explicit TargetOptions(const extra_settings &settings) : generator(settings) {}
  TargetOptions(extra_settings &&) = delete;

  const bool &enable_rule_generator = generator.enable_rule_generator;
  const bool &overwrite_original_rules = generator.overwrite_original_rules;
  const RegexMatchConfigs &rename_array = generator.rename_array;
  const RegexMatchConfigs &emoji_array = generator.emoji_array;
  const bool &add_emoji = generator.add_emoji;
  const bool &remove_emoji = generator.remove_emoji;
  const bool &provider_emoji_enabled = generator.provider_emoji_enabled;
  const bool &append_proxy_type = generator.append_proxy_type;
  const bool &nodelist = generator.nodelist;
  const bool &sort_flag = generator.sort_flag;
  const bool &filter_deprecated = generator.filter_deprecated;
  const bool &clash_new_field_name = generator.clash_new_field_name;
  const bool &clash_script = generator.clash_script;
  const std::string &managed_config_prefix = generator.managed_config_prefix;
  const std::string &quanx_dev_id = generator.quanx_dev_id;
  const tribool &udp = generator.udp;
  const tribool &tfo = generator.tfo;
  const tribool &skip_cert_verify = generator.skip_cert_verify;
  const tribool &tls13 = generator.tls13;
  const bool &clash_classical_ruleset = generator.clash_classical_ruleset;
  const std::string &sort_script = generator.sort_script;
  const bool &provider_proxy_direct = generator.provider_proxy_direct;
  const bool &authorized = generator.authorized;
};

// Mutable output bindings for one conversion. QuickJS ownership remains
// with extra_settings or the lending lane, never with the policy view.
struct ExecutionState {
private:
  extra_settings &generator;

public:
  explicit ExecutionState(extra_settings &settings) : generator(settings) {}

  string_array &rule_prepend = generator.rule_prepend;
  string_array &rule_append = generator.rule_append;
  bool &use_proxy_provider = generator.use_proxy_provider;
  std::vector<ProxyProvider> &providers = generator.providers;
  std::vector<QuanXServerRemote> &quanx_server_remotes = generator.quanx_server_remotes;
  std::vector<SurgePolicyPathResource> &surge_policy_paths = generator.surge_policy_paths;
  std::vector<SurfboardPolicyPathResource> &surfboard_policy_paths = generator.surfboard_policy_paths;
  std::vector<LoonRemoteProxyResource> &loon_remote_proxies = generator.loon_remote_proxies;
  std::vector<StashProxyProvider> &stash_proxy_providers = generator.stash_proxy_providers;
  bool &force_max_group_script_limited = generator.force_max_group_script_limited;
  std::size_t &force_max_group_script_remaining_bytes = generator.force_max_group_script_remaining_bytes;
  RuleConversionStats *&rule_stats = generator.rule_stats;
#ifndef NO_JS_RUNTIME
  qjs::Runtime *&js_runtime = generator.js_runtime;
  qjs::Context *&js_context = generator.js_context;
#endif
};

struct PolicyDocument;
class GroupPlan;

struct PolicySpec {
  std::shared_ptr<const PolicyDocument> document;
  std::shared_ptr<const GroupPlan> groups;
  RulesetConfigs custom_rulesets;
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
