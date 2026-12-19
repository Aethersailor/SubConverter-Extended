#ifndef SUBCONVERTER_GENERATOR_BINDINGS_H
#define SUBCONVERTER_GENERATOR_BINDINGS_H

#include "generator/config/subexport.h"
#include "policy/policy.h"

namespace subscription {

// Keep legacy storage and the public exporter ABI at the execution boundary.
inline TargetOptions bindTargetOptions(const extra_settings &settings) {
  return {
      .enable_rule_generator = settings.enable_rule_generator,
      .overwrite_original_rules = settings.overwrite_original_rules,
      .rename_array = settings.rename_array,
      .emoji_array = settings.emoji_array,
      .add_emoji = settings.add_emoji,
      .remove_emoji = settings.remove_emoji,
      .provider_emoji_enabled = settings.provider_emoji_enabled,
      .append_proxy_type = settings.append_proxy_type,
      .nodelist = settings.nodelist,
      .sort_flag = settings.sort_flag,
      .filter_deprecated = settings.filter_deprecated,
      .clash_new_field_name = settings.clash_new_field_name,
      .clash_script = settings.clash_script,
      .managed_config_prefix = settings.managed_config_prefix,
      .quanx_dev_id = settings.quanx_dev_id,
      .udp = settings.udp,
      .tfo = settings.tfo,
      .skip_cert_verify = settings.skip_cert_verify,
      .tls13 = settings.tls13,
      .clash_classical_ruleset = settings.clash_classical_ruleset,
      .sort_script = settings.sort_script,
      .provider_proxy_direct = settings.provider_proxy_direct,
      .authorized = settings.authorized,
  };
}
TargetOptions bindTargetOptions(extra_settings &&) = delete;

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

} // namespace subscription

#endif
