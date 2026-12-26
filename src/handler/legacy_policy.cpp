#include "legacy_policy.h"

#include "config/binding.h"
#include "handler/conversion_stages.h"
#include "handler/webget.h"
#include "policy/document.h"
#include "policy/rule_plan.h"
#include "utils/file.h"
#include "utils/network.h"
#include "utils/regexp.h"

namespace subscription {
namespace {

struct BaseBinding {
  TargetKind kind;
  std::string Settings::*preference;
  std::string ExternalConfig::*external;

  bool selected(const TargetDescriptor &target) const {
    if (kind == TargetKind::Clash)
      return target.mihomo();
    return kind == target.kind;
  }
};

// Preserve the legacy traversal order. Any accepted base can set the fetch
// context, but only the selected base is ever loaded and rendered.
constexpr BaseBinding bases[] = {
    {TargetKind::SSSub, &Settings::SSSubBase, &ExternalConfig::sssub_rule_base},
    {TargetKind::Clash, &Settings::clashBase, &ExternalConfig::clash_rule_base},
    {TargetKind::Surge, &Settings::surgeBase, &ExternalConfig::surge_rule_base},
    {TargetKind::Surfboard, &Settings::surfboardBase, &ExternalConfig::surfboard_rule_base},
    {TargetKind::Stash, &Settings::stashBase, &ExternalConfig::stash_rule_base},
    {TargetKind::Mellow, &Settings::mellowBase, &ExternalConfig::mellow_rule_base},
    {TargetKind::Quan, &Settings::quanBase, &ExternalConfig::quan_rule_base},
    {TargetKind::QuanX, &Settings::quanXBase, &ExternalConfig::quanx_rule_base},
    {TargetKind::Loon, &Settings::loonBase, &ExternalConfig::loon_rule_base},
    {TargetKind::SingBox, &Settings::singBoxBase, &ExternalConfig::singbox_rule_base},
};

bool allowedBase(const std::string &path, FetchContext context) {
  if (path.empty())
    return false;
  if (isLink(path))
    return isFetchUrlAllowed(path, context);
  return isTrustedLocalResourcePath(path) && fileExist(path, false);
}

} // namespace

bool validateSelectedExternalBase(const ExternalConfig &config,
                                  const TargetDescriptor &target,
                                  bool nodelist, FetchContext context) {
  if (config.document) {
    const auto *options = config.document->targetFor(target.kind);
    return nodelist || !options || options->base.empty() ||
           allowedBase(options->base, context);
  }
  if (!nodelist) {
    for (const auto &base : bases) {
      if (!base.selected(target))
        continue;
      const auto &path = config.*base.external;
      return path.empty() || allowedBase(path, context);
    }
  }
  return true;
}

bool hasEffectiveExternalConfig(const ExternalConfig &extconf,
                                const template_args &tpl_args,
                                const string_map &tpl_args_base,
                                const TargetDescriptor &target) {
  if (extconf.document || tpl_args.local_vars != tpl_args_base)
    return true;
  if (!extconf.custom_proxy_group.empty() || !extconf.surge_ruleset.empty() ||
      !extconf.rule_prepend_sources.empty() || !extconf.rule_append_sources.empty())
    return true;
  for (const auto &base : bases) {
    if (base.kind == TargetKind::Stash && !base.selected(target))
      continue;
    if (!(extconf.*base.external).empty())
      return true;
  }
  return !extconf.rename.empty() || !extconf.emoji.empty() ||
         !extconf.include.empty() || !extconf.exclude.empty() ||
         !extconf.add_emoji.is_undef() || !extconf.remove_old_emoji.is_undef() ||
         !extconf.enable_rule_generator || extconf.overwrite_original_rules;
}

void LegacyPolicyAdapter::initialize() const {
  policy.include_remarks = settings.includeRemarks;
  policy.exclude_remarks = settings.excludeRemarks;
  policy.update_interval =
      !parsed.update_interval.empty()
          ? to_int(parsed.update_interval, settings.updateInterval)
          : settings.updateInterval;
  policy.update_strict = !parsed.update_strict.empty()
                             ? parsed.update_strict == "true"
                             : settings.updateStrict;
  parsed.explain.simple_subscription = parsed.target_descriptor->simpleSubscription();
  for (const auto &base : bases) {
    if (base.selected(*parsed.target_descriptor)) {
      policy.base_template = settings.*base.preference;
      break;
    }
  }

  policy.subscription_proxy =
      parseProxy(settings.proxySubscription, settings.proxyBypass);
  policy.node_overrides.filter =
      !parsed.include_remark.empty() || !parsed.exclude_remark.empty();
  policy.node_overrides.rename = !parsed.renames.empty();
  policy.node_overrides.transform =
      (settings.emojiEnabled &&
       (!parsed.emoji.is_undef() || parsed.add_emoji.get(false) ||
        parsed.remove_emoji.get(false))) ||
      parsed.append_type.get(false) || parsed.sort.get(false) ||
      parsed.filter_deprecated.get(false);
  policy.node_overrides.options =
      !parsed.tfo.is_undef() || !parsed.udp.is_undef() ||
      !parsed.skip_cert_verify.is_undef() || !parsed.tls13.is_undef();
  policy.output.append_proxy_type =
      parsed.append_type.get(settings.appendType);
  // 上游项目默认在 clash 目标下自动把 expand 设为 true
  // 本项目默认 expand=false（使用 rule-provider 模式不展开规则集）
  // 若用户主动传入 expand=true，则按照用户意愿内联展开规则集
  parsed.expand_rulesets.define(false);

  policy.output.clash_proxies_style = settings.clashProxiesStyle;
  policy.output.clash_proxy_groups_style = settings.clashProxyGroupsStyle;
  policy.output.stash_request_tfo = parsed.tfo;
  policy.output.stash_request_udp = parsed.udp;
  policy.output.stash_request_tls13 = parsed.tls13;
  policy.output.tfo.define(parsed.tfo).define(settings.TFOFlag);
  policy.output.udp.define(parsed.udp).define(settings.UDPFlag);
  policy.output.skip_cert_verify
      .define(parsed.skip_cert_verify)
      .define(settings.skipCertVerify);
  policy.output.tls13.define(parsed.tls13).define(settings.TLS13Flag);

  policy.output.sort_flag = parsed.sort.get(settings.enableSort);
  parsed.use_sort_script.define(!settings.sortScript.empty());
  if (policy.output.sort_flag && parsed.use_sort_script)
    policy.output.sort_script = settings.sortScript;
  policy.output.filter_deprecated =
      parsed.filter_deprecated.get(settings.filterDeprecated);
  policy.output.clash_script = parsed.generate_clash_script.get();
  policy.output.clash_classical_ruleset =
      parsed.generate_classical_rule_provider.get();
  policy.output.provider_proxy_direct =
      parsed.provider_proxy_direct.get(settings.proxyProviderDirect);
  policy.output.provider_health_check_url =
      settings.proxyProviderHealthCheckUrl;
  // 无论 expand 取何值，均强制使用 Mihomo 新字段名（proxy-groups / rules）
  // 避免因全局配置为旧字段名而导致 Mihomo 无法识别
  policy.output.clash_new_field_name = true;
  if (parsed.expand_rulesets)
    policy.output.clash_script = false;
  parsed.explain.expand_rulesets = parsed.expand_rulesets.get(false);

  // Clash defaults to proxy-provider mode, while an explicit list=true keeps
  // the traditional expanded-node behavior.
  policy.output.nodelist = parsed.generate_node_list.get(false);
  parsed.explain.nodelist = policy.output.nodelist;
  policy.output.surge_ssr_path = settings.surgeSSRPath;
  policy.output.quanx_dev_id = !parsed.device_id.empty()
                                        ? parsed.device_id
                                        : settings.quanXDevID;
  policy.output.enable_rule_generator = settings.enableRuleGen;
  policy.output.overwrite_original_rules = settings.overwriteOriginalRules;
  if (!parsed.expand_rulesets)
    policy.output.managed_config_prefix = settings.managedConfigPrefix;
  parsed.explain.rule_generator_enabled =
      policy.output.enable_rule_generator;
  parsed.explain.managed_config =
      !policy.output.managed_config_prefix.empty();
}

const ProxyGroupConfigs &LegacyPolicyAdapter::selectedGroups(
    const ExternalConfig &config) const {
  if (policy.contextFor(parsed, settings).fullConfig() && !config.custom_proxy_group.empty())
    return config.custom_proxy_group;
  return settings.customProxyGroups;
}

const RulesetConfigs &LegacyPolicyAdapter::selectedRules(
    const ExternalConfig &config) const {
  if (policy.contextFor(parsed, settings).fullConfig() && !config.surge_ruleset.empty())
    return config.surge_ruleset;
  return settings.customRulesets;
}

PolicyResources LegacyPolicyAdapter::apply(ExternalConfig &extconf,
                                           FetchContext context) const {
  PolicyResources resources;
  const auto &rules = selectedRules(extconf);
  const bool requested_config = context == FetchContext::PublicRequest;
  const auto &target = *parsed.target_descriptor;
  resources.prepend_sources = extconf.rule_prepend_sources;
  resources.append_sources = extconf.rule_append_sources;
  resources.external_rule_context = extconf.rule_sources_context;
  if (!policy.output.nodelist) {
    for (const auto &base : bases) {
      if (target.simpleSubscription() && base.kind != TargetKind::SSSub)
        continue;
      if (base.kind == TargetKind::Stash && !base.selected(target))
        continue;
      const auto &path = extconf.*base.external;
      if (allowedBase(path, context)) {
        resources.base_context = context;
        if (base.selected(target))
          policy.base_template = path;
      }
    }
    if (!target.simpleSubscription()) {
      if (!extconf.surge_ruleset.empty())
        resources.ruleset_context = context;
      policy.output.enable_rule_generator =
          extconf.enable_rule_generator;
      policy.output.overwrite_original_rules =
          extconf.overwrite_original_rules;
    }
  }
  // The cost classifier also counts configured rules for list-only output.
  policy.configured_rule_count = rules.size();
  if (!policy.rules && policy.contextFor(parsed, settings).generateRules()) {
    const auto mode = ruleRefreshMode(target.kind, policy.options);
    // Preload slots are positional. Preserve the legacy exact-list check,
    // including an explicit template identical to the user's preferences.
    const bool reuse = !settings.updateRulesetOnRequest &&
                       settings.rulesetsContent.size() == rules.size() &&
                       (&rules == &settings.customRulesets || rules == settings.customRulesets);
    policy.rules = std::make_shared<const RulePlan>(planRules(rules, mode, reuse));
  }
  if (!policy.groups) {
    const auto &groups = selectedGroups(extconf);
    // The legacy Surge -3 selector shares the Surfboard renderer.
    const auto kind = target.kind == TargetKind::Surge && parsed.surge_version == -3
                          ? TargetKind::Surfboard : target.kind;
    // Move only request-owned data. Resumed passes reattach this same plan;
    // preference groups stay immutable for the lifetime of the settings.
    if (&groups == &extconf.custom_proxy_group)
      policy.groups = std::make_shared<const GroupPlan>(
          std::move(extconf.custom_proxy_group), kind, parsed.surge_version);
    else
      policy.groups = std::make_shared<const GroupPlan>(groups, kind, parsed.surge_version);
  }

  if (!extconf.rename.empty()) {
    policy.output.rename_array = extconf.rename;
    policy.output.rename_for_providers = true;
    if (requested_config)
      policy.node_overrides.rename = true;
  }
  if (settings.emojiEnabled && !extconf.emoji.empty())
    policy.output.emoji_array = extconf.emoji;
  if (!extconf.include.empty()) {
    policy.include_remarks = extconf.include;
    if (requested_config)
      policy.node_overrides.filter = true;
  }
  if (!extconf.exclude.empty()) {
    policy.exclude_remarks = extconf.exclude;
    if (requested_config)
      policy.node_overrides.filter = true;
  }
  if (requested_config && settings.emojiEnabled &&
      (extconf.add_emoji.get(false) ||
       extconf.remove_old_emoji.get(false)))
    policy.node_overrides.transform = true;
  parsed.add_emoji.define(extconf.add_emoji);
  parsed.remove_emoji.define(extconf.remove_old_emoji);
  return resources;
}

void LegacyPolicyAdapter::finish() const {
  if (settings.emojiEnabled) {
    // Provider rewrites are opt-in per request. Server-side nodes can
    // still inherit the configured default when emoji is omitted.
    policy.output.provider_emoji_enabled = parsed.emoji.get(false);
    if (!parsed.emoji.is_undef()) {
      parsed.add_emoji.set(parsed.emoji);
      parsed.remove_emoji.set(true);
    }
    policy.output.add_emoji = parsed.add_emoji.get(settings.addEmoji);
    policy.output.remove_emoji =
        parsed.remove_emoji.get(settings.removeEmoji);
    if (policy.output.add_emoji && policy.output.emoji_array.empty())
      policy.output.emoji_array = settings.emojis;
  }
  if (!parsed.renames.empty()) {
    policy.output.rename_array =
        INIBinding::from<RegexMatchConfig>::from_ini(
            split(parsed.renames, "`"), "@");
    policy.output.rename_for_providers = true;
  } else if (policy.output.rename_array.empty())
    policy.output.rename_array = settings.renames;

  if (!parsed.include_remark.empty() && regValid(parsed.include_remark))
    policy.include_remarks = string_array{parsed.include_remark};
  if (!parsed.exclude_remark.empty() && regValid(parsed.exclude_remark))
    policy.exclude_remarks = string_array{parsed.exclude_remark};
}

} // namespace subscription
