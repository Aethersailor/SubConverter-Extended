#ifndef SUBCONVERTER_GENERATOR_BINDINGS_H
#define SUBCONVERTER_GENERATOR_BINDINGS_H

#include "generator/config/node_transform.h"
#include "policy/policy.h"

namespace subscription {

// Values resolved by preferences, templates and the request. Unlike the
// public extra_settings ABI, these have no runtime, handles or output state.
struct GeneratorOptions {
  bool enable_rule_generator = true;
  bool overwrite_original_rules = true;
  RegexMatchConfigs rename_array;
  bool rename_for_providers = false;
  RegexMatchConfigs emoji_array;
  bool add_emoji = false;
  bool remove_emoji = false;
  bool provider_emoji_enabled = false;
  bool append_proxy_type = false;
  bool nodelist = false;
  bool sort_flag = false;
  bool filter_deprecated = false;
  bool clash_new_field_name = false;
  bool clash_script = false;
  std::string surge_ssr_path;
  std::string managed_config_prefix;
  std::string quanx_dev_id;
  tribool udp;
  tribool tfo;
  tribool xudp;
  tribool skip_cert_verify;
  tribool tls13;
  tribool stash_request_udp;
  tribool stash_request_tfo;
  tribool stash_request_tls13;
  bool clash_classical_ruleset = false;
  std::string sort_script;
  std::string clash_proxies_style = "flow";
  std::string clash_proxy_groups_style = "flow";
  bool provider_proxy_direct = kDefaultProxyProviderDirect;
  std::string provider_health_check_url;
  bool authorized = false;
};

inline TargetOptions bindTargetOptions(const GeneratorOptions &settings) {
  return {
      .nodes = bindNodeOptions(settings),
      .enable_rule_generator = settings.enable_rule_generator,
      .overwrite_original_rules = settings.overwrite_original_rules,
      .provider_emoji_enabled = settings.provider_emoji_enabled,
      .nodelist = settings.nodelist,
      .clash_new_field_name = settings.clash_new_field_name,
      .clash_script = settings.clash_script,
      .managed_config_prefix = settings.managed_config_prefix,
      .quanx_dev_id = settings.quanx_dev_id,
      .clash_classical_ruleset = settings.clash_classical_ruleset,
      .provider_proxy_direct = settings.provider_proxy_direct,
  };
}
TargetOptions bindTargetOptions(GeneratorOptions &&) = delete;

// Keep the public exporter layout intact. Lend the finished configuration
// only while serializing, then restore it for explain and error handling.
// Even large rename tables and scripts cross this boundary without copies.
class ExportBinding {
  GeneratorOptions &input_;
  extra_settings &output_;

  void exchange() noexcept {
    using std::swap;
    swap(input_.enable_rule_generator, output_.enable_rule_generator);
    swap(input_.overwrite_original_rules, output_.overwrite_original_rules);
    swap(input_.rename_array, output_.rename_array);
    swap(input_.rename_for_providers, output_.rename_for_providers);
    swap(input_.emoji_array, output_.emoji_array);
    swap(input_.add_emoji, output_.add_emoji);
    swap(input_.remove_emoji, output_.remove_emoji);
    swap(input_.provider_emoji_enabled, output_.provider_emoji_enabled);
    swap(input_.append_proxy_type, output_.append_proxy_type);
    swap(input_.nodelist, output_.nodelist);
    swap(input_.sort_flag, output_.sort_flag);
    swap(input_.filter_deprecated, output_.filter_deprecated);
    swap(input_.clash_new_field_name, output_.clash_new_field_name);
    swap(input_.clash_script, output_.clash_script);
    swap(input_.surge_ssr_path, output_.surge_ssr_path);
    swap(input_.managed_config_prefix, output_.managed_config_prefix);
    swap(input_.quanx_dev_id, output_.quanx_dev_id);
    swap(input_.udp, output_.udp);
    swap(input_.tfo, output_.tfo);
    swap(input_.xudp, output_.xudp);
    swap(input_.skip_cert_verify, output_.skip_cert_verify);
    swap(input_.tls13, output_.tls13);
    swap(input_.stash_request_udp, output_.stash_request_udp);
    swap(input_.stash_request_tfo, output_.stash_request_tfo);
    swap(input_.stash_request_tls13, output_.stash_request_tls13);
    swap(input_.clash_classical_ruleset, output_.clash_classical_ruleset);
    swap(input_.sort_script, output_.sort_script);
    swap(input_.clash_proxies_style, output_.clash_proxies_style);
    swap(input_.clash_proxy_groups_style, output_.clash_proxy_groups_style);
    swap(input_.provider_proxy_direct, output_.provider_proxy_direct);
    swap(input_.provider_health_check_url, output_.provider_health_check_url);
    swap(input_.authorized, output_.authorized);
  }

public:
  ExportBinding(GeneratorOptions &input, extra_settings &output)
      : input_(input), output_(output) { exchange(); }
  ~ExportBinding() { exchange(); }
  ExportBinding(const ExportBinding &) = delete;
  ExportBinding &operator=(const ExportBinding &) = delete;
};

} // namespace subscription

#endif
