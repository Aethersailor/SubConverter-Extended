#ifndef SUBCONVERTER_CONVERSION_REQUEST_H
#define SUBCONVERTER_CONVERSION_REQUEST_H

#include <cstddef>
#include <map>
#include <string>
#include <vector>

#include "generator/config/nodemanip.h"
#include "generator/config/subexport.h"
#include "generator/template/templates.h"
#include "server/webserver.h"
#include "settings.h"
#include "user_agent.h"

namespace subscription {

enum class RemoteSubscriptionMode {
  ServerSideParse,
  ClashProxyProvider,
  QuanXServerRemote,
  SurgePolicyPath,
  SurfboardPolicyPath,
  LoonRemoteProxy,
  StashProxyProvider,
};

struct TargetDescriptor {
  const char *name;
  NodeParserMode parser_mode;
  RemoteSubscriptionMode remote_subscription_mode;
  bool simple_subscription;
  SingleLinkTypes single_link_types;
};

struct TaggedLink {
  enum class Error {
    None,
    InvalidInterval,
    DuplicateInterval,
    InvalidProxyDirect,
    DuplicateProxyDirect,
    InvalidUserAgent,
    DuplicateUserAgent,
    InvalidDialerProxy,
    DuplicateDialerProxy,
    InvalidNode,
  };

  std::string tag;
  std::string provider;
  std::string link;
  std::string user_agent;
  std::string dialer_proxy;
  int interval = 0;
  bool proxy_direct = kDefaultProxyProviderDirect;
  bool has_tag = false;
  bool has_provider = false;
  bool has_interval = false;
  bool has_proxy_direct = false;
  bool has_node = false;
  bool has_user_agent = false;
  bool link_decoded = false;
  Error error = Error::None;
};

struct SubExplainProvider {
  std::string backend = "mihomo";
  std::string name;
  std::string tag;
  std::string source_hash;
  std::string source_summary;
  std::string path;
  std::string filter;
  std::string exclude_filter;
  bool filter_present = false;
  bool exclude_filter_present = false;
  bool name_generated = false;
  int group_id = 0;
  uint32_t interval = 0;
  bool proxy_direct = kDefaultProxyProviderDirect;
  size_t explicit_user_agent_length = 0;
};

struct SubExplainParameter {
  std::string name;
  std::string source;
  std::string status;
  std::string value_preview;
  std::string value_hash;
  std::string effective_value;
  std::string note;
  size_t raw_length = 0;
  size_t value_length = 0;
  bool present = false;
  bool sensitive = false;
};

struct SubExplainConfigSection {
  std::string name;
  std::string source;
  std::string status;
  std::string detail;
};

struct SubExplainReport {
  bool enabled = false;
  std::string requested_target;
  std::string target;
  bool simple_subscription = false;
  bool upload_requested = false;
  bool upload_suppressed = false;
  bool external_config_provided = false;
  bool external_config_loaded = false;
  bool fallback_config_used = false;
  bool rule_generator_enabled = false;
  bool expand_rulesets = false;
  bool proxy_provider_mode = false;
  std::string remote_subscription_backend = "server-side-parse";
  std::string remote_subscription_reason = "target-default";
  bool nodelist = false;
  bool managed_config = false;
  std::string proxy_config;
  std::string proxy_ruleset;
  std::string proxy_subscription;
  std::string proxy_bypass;
  std::string base_fetch_context = "trusted_config";
  std::string ruleset_fetch_context = "trusted_config";
  size_t raw_url_count = 0;
  size_t insert_url_count = 0;
  size_t subscription_url_count = 0;
  size_t node_link_count = 0;
  size_t unknown_node_link_count = 0;
  size_t provider_count = 0;
  size_t remote_subscription_count = 0;
  size_t insert_node_count = 0;
  size_t direct_node_count = 0;
  size_t total_node_count = 0;
  size_t generated_node_count = 0;
  size_t unsupported_node_count = 0;
  string_array unsupported_protocols;
  size_t ruleset_count = 0;
  size_t rule_provider_count = 0;
  size_t inline_rule_source_count = 0;
  size_t expanded_rule_source_count = 0;
  size_t unsupported_ruleset_count = 0;
  size_t custom_group_count = 0;
  size_t output_bytes = 0;
  std::vector<SubExplainProvider> providers;
  std::vector<SubExplainParameter> recognized_parameters;
  std::vector<SubExplainParameter> unrecognized_parameters;
  std::string effective_config_source = "none";
  std::vector<SubExplainConfigSection> effective_config_sections;
};

struct ParsedSubRequest {
  std::string target;
  std::string surge_version_text;
  bool target_was_auto = false;
  UserAgentMatch user_agent_match;
  bool explain_mode = false;
  SubExplainReport explain;
  tribool clash_new_field;
  int surge_version = 3;
  const TargetDescriptor *target_descriptor = nullptr;
  bool simple_subscription = false;

  std::string url;
  std::string group_name;
  std::string upload_path;
  std::string include_remark;
  std::string exclude_remark;
  std::string external_config;
  std::string device_id;
  std::string filename;
  std::string update_interval;
  std::string update_strict;
  std::string renames;
  std::string provider_headers;

  tribool upload;
  tribool emoji;
  tribool add_emoji;
  tribool remove_emoji;
  tribool append_type;
  tribool tfo;
  tribool udp;
  tribool generate_node_list;
  tribool sort;
  tribool use_sort_script;
  tribool generate_clash_script;
  tribool enable_insert;
  tribool skip_cert_verify;
  tribool filter_deprecated;
  tribool expand_rulesets;
  tribool append_userinfo;
  tribool prepend_insert;
  tribool generate_classical_rule_provider;
  tribool tls13;
  tribool provider_proxy_direct;
};

struct EffectiveSubPolicy {
  ProxyGroupConfigs custom_proxy_groups;
  RulesetConfigs custom_rulesets;
  string_array include_remarks;
  string_array exclude_remarks;
  extra_settings generator;
  int update_interval = 0;
  bool update_strict = false;

  std::string clash_base;
  std::string surge_base;
  std::string mellow_base;
  std::string surfboard_base;
  std::string stash_base;
  std::string quan_base;
  std::string quanx_base;
  std::string loon_base;
  std::string sssub_base;
  std::string singbox_base;

  std::map<std::string, std::string> provider_headers;
  template_args template_arguments;
  ProxyPolicy subscription_proxy;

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

inline std::string boolString(bool value) { return value ? "true" : "false"; }

const TargetDescriptor *findTargetDescriptor(const std::string &name);

const char *nodeParserModeName(NodeParserMode mode);

const char *remoteSubscriptionModeName(RemoteSubscriptionMode mode);

std::string providerUserAgentFromRequest(const Request &request);

void appendVaryHeader(Response &response, const std::string &field);

TaggedLink parseTaggedLink(const std::string &input);

std::string providerLinkPrefixError(
    size_t item_index, TaggedLink::Error error);

bool isTruthyRequestValue(const std::string &value);

std::string prepareConversionRequest(Request &request, Response &response,
                                     const Settings &settings,
                                     RuleConversionStats *rule_stats,
                                     ParsedSubRequest &parsed,
                                     EffectiveSubPolicy &policy);

} // namespace subscription

#endif
