#include "conversion_stages.h"

#include <algorithm>
#include <optional>
#include <utility>

#include "handler/legacy_policy.h"
#include "handler/multithread.h"
#include "handler/policy_input.h"
#include "utils/logger.h"
#include "utils/redact.h"
#include "utils/network.h"

namespace subscription {

std::string fetchContextName(FetchContext context) {
  switch (context) {
  case FetchContext::PublicRequest:
    return "public_request";
  case FetchContext::TrustedConfig:
  default:
    return "trusted_config";
  }
}

static const ResolvedConversionResource *findResolvedDependency(
    const ConversionDependencyResolution *resolution,
    ConversionResourceKind kind, uint64_t source_index,
    const std::string &url) {
  if (!resolution || !resolution->resolved)
    return nullptr;
  for (const ResolvedConversionResource &resource :
       resolution->resolved->resources) {
    if (resource.kind == kind && resource.source_index == source_index &&
        resource.url == url)
      return &resource;
  }
  return nullptr;
}

void prepareTargetTemplateArguments(
    const ParsedSubRequest &parsed, EffectiveSubPolicy &policy) {
  if (parsed.target_descriptor->mihomo()) {
    policy.template_arguments.local_vars["clash.new_field_name"] =
        policy.generator.clash_new_field_name ? "true" : "false";
  }
}

const ResolvedConversionResource *resolveOrPlanDependency(
    ConversionDependencyResolution *resolution,
    AsyncConversionResourceRequest request) {
  if (!resolution)
    return nullptr;
  const ResolvedConversionResource *resolved = findResolvedDependency(
      resolution, request.kind, request.source_index, request.url);
  if (!resolved && resolution->requests)
    resolution->requests->emplace_back(std::move(request));
  return resolved;
}

std::vector<ExternalConfigCandidate> externalConfigCandidates(
    const ParsedSubRequest &parsed, const Settings &settings) {
  std::vector<ExternalConfigCandidate> candidates;
  const bool requested = !parsed.external_config.empty();
  if (requested)
    candidates.push_back({parsed.external_config, FetchContext::PublicRequest, false});
  // A structured policy is always explicit. A failed document must not
  // silently select a legacy default template.
  if (parsed.dialect == ConfigDialect::Policy)
    return candidates;
  if (!settings.defaultExtConfig.empty() &&
      (!requested || (settings.fallbackToDefaultExternalConfig &&
                      settings.defaultExtConfig != parsed.external_config)))
    candidates.push_back({settings.defaultExtConfig, FetchContext::TrustedConfig,
                          requested});
  return candidates;
}

std::string buildExternalConfigFetchPlan(
    Response &response, const Settings &settings, ParsedSubRequest &parsed,
    EffectiveSubPolicy &policy, ExternalConfigFetchPlan &plan,
    const ResolvedExternalConfigSelection *resolved_config,
    ConversionDependencyResolution *dependency_resolution) {
  plan.user_provided_external_config = !parsed.external_config.empty();
  plan.structured = parsed.dialect == ConfigDialect::Policy;
  policy.groups = resolved_config ? resolved_config->groups : nullptr;
  policy.rules = resolved_config ? resolved_config->rules : nullptr;
  const LegacyPolicyAdapter adapter{settings, parsed, policy};
  std::optional<PolicyResources> selected;
  auto apply = [&](const ExternalConfig &config, FetchContext context) -> std::string {
    if (config.document) {
      selected.emplace();
      policy.document = config.document;
      auto error = applyPolicyDocument(*config.document, settings, parsed,
                                       policy, *selected);
      if (!error.empty()) {
        response.status_code = 400;
        response.headers["Cache-Control"] = "private, no-store";
      }
      return error;
    }
    selected = adapter.apply(config, context);
    return {};
  };
  string_map tpl_args_base = policy.template_arguments.local_vars;
  parsed.explain.external_config_provided =
      plan.user_provided_external_config;

  auto loadStatusName = [](ExternalConfigLoadStatus status) {
    switch (status) {
    case ExternalConfigLoadStatus::Success:
      return "success";
    case ExternalConfigLoadStatus::FetchFailed:
      return "fetch_failed";
    case ExternalConfigLoadStatus::RenderFailed:
      return "render_failed";
    case ExternalConfigLoadStatus::ParseFailed:
      return "parse_failed";
    case ExternalConfigLoadStatus::ImportFailed:
      return "import_failed";
    case ExternalConfigLoadStatus::ResourceLimitExceeded:
      return "resource_limit_exceeded";
    case ExternalConfigLoadStatus::Cancelled:
      return "cancelled";
    case ExternalConfigLoadStatus::Deadline:
      return "deadline";
    case ExternalConfigLoadStatus::Shutdown:
      return "shutdown";
    }
    return "unknown";
  };

  // A resumed conversion already chose a candidate, including any
  // fallback. Reuse its template variables along with the parsed rules.
  if (resolved_config) {
    policy.template_arguments = resolved_config->template_arguments;
    auto error = apply(resolved_config->config, resolved_config->context);
    if (!error.empty())
      return error;
    parsed.explain.fallback_config_used = resolved_config->fallback;
  } else {
    for (const auto &candidate : externalConfigCandidates(parsed, settings)) {
      policy.template_arguments.local_vars = tpl_args_base;
      writeLog((candidate.fallback ? LOG_LEVEL_WARNING : LOG_LEVEL_INFO),
               candidate.fallback
                   ? "用户外部配置失败，显式尝试默认外部配置：" +
                         summarizeUrlForLog(candidate.path)
                   : "正在加载外部配置：" +
                         summarizeUrlForLog(candidate.path));

      ExternalConfig extconf;
      extconf.tpl_args = &policy.template_arguments;
      ExternalConfigLoadResult loaded;
      if (parsed.dialect == ConfigDialect::Policy) {
        const auto proxy = parseProxy(settings.proxyConfig, settings.proxyBypass);
        const auto content = isLink(candidate.path)
            ? fetchFile(candidate.path, proxy, settings.cacheConfig, false,
                        candidate.context)
            : readLocalPolicy(candidate.path, candidate.context);
        loaded = parseExternalPolicy(content, settings, extconf);
      } else {
        loaded = loadExternalConfig(candidate.path, extconf, candidate.context);
      }
      bool effective =
          loaded.ok() && hasEffectiveExternalConfig(
                             extconf, policy.template_arguments,
                             tpl_args_base, *parsed.target_descriptor);
      bool selected_base_valid =
          effective && validateSelectedExternalBase(
                           extconf, *parsed.target_descriptor,
                           policy.generator.nodelist,
                           candidate.context);
      if (loaded.ok() && effective && selected_base_valid) {
        auto error = apply(extconf, candidate.context);
        if (!error.empty())
          return error;
        parsed.explain.fallback_config_used = candidate.fallback;
        break;
      }

      policy.template_arguments.local_vars = tpl_args_base;
      std::string reason = !loaded.ok()
                               ? loadStatusName(loaded.status)
                               : (!effective ? "no_effective_settings"
                                             : "selected_base_invalid");
      writeLog(LOG_LEVEL_WARNING,
               "外部配置不可用，原因：" + reason + "，来源：" +
                   summarizeUrlForLog(candidate.path));
    }
  }

  if (!selected) {
    policy.template_arguments.local_vars = tpl_args_base;
    response.status_code = plan.user_provided_external_config ? 400 : 500;
    response.content_type = "text/plain; charset=utf-8";
    response.headers["Cache-Control"] = "private, no-store";
    if (plan.user_provided_external_config)
      return "Invalid request: selected external configuration could not be "
             "loaded or applied.\n"
             "无效请求：无法加载或应用用户选择的外部配置。";
    return "Server configuration error: default external configuration could "
           "not be loaded or applied.\n"
           "服务器配置错误：无法加载或应用默认外部配置。";
  }

  parsed.explain.external_config_loaded = true;
  const auto &resources = *selected;
  plan.base_fetch_context = resources.base_context;
  const size_t externalRuleSourceCount =
      resources.prepend_sources.size() + resources.append_sources.size();
  if (externalRuleSourceCount) {
    if (settings.maxAllowedRulesets &&
        externalRuleSourceCount > settings.maxAllowedRulesets) {
      response.status_code = 400;
      return "Invalid request: ruleprepend and ruleappend contain more "
             "sources than max_allowed_rulesets (" +
             std::to_string(settings.maxAllowedRulesets) +
             ").\n"
             "无效请求：ruleprepend 与 ruleappend 的来源总数超过 "
             "max_allowed_rulesets 限制（" +
             std::to_string(settings.maxAllowedRulesets) + "）。";
    }
    if (parsed.target_descriptor->kind != TargetKind::Clash) {
      response.status_code = 400;
      return "Invalid request: ruleprepend and ruleappend are supported only "
             "for target=clash.\n"
             "无效请求：ruleprepend 与 ruleappend 第一版仅支持 "
             "target=clash。";
    }
    if (parsed.generate_node_list.get(false)) {
      response.status_code = 400;
      return "Invalid request: ruleprepend and ruleappend do not support "
             "list=true.\n"
             "无效请求：ruleprepend 与 ruleappend 不支持 list=true。";
    }
    if (parsed.generate_clash_script.get(false)) {
      response.status_code = 400;
      return "Invalid request: ruleprepend and ruleappend do not support "
             "script=true.\n"
             "无效请求：ruleprepend 与 ruleappend 不支持 script=true。";
    }

    std::string error = resolveExternalRules(
        settings, resources.external_rule_context, resources.prepend_sources,
        ConversionResourceKind::RulePrepend, policy.execution().rule_prepend,
        dependency_resolution);
    if (error.empty())
      error = resolveExternalRules(
          settings, resources.external_rule_context, resources.append_sources,
          ConversionResourceKind::RuleAppend, policy.execution().rule_append,
          dependency_resolution);
    if (!error.empty()) {
      response.status_code = 400;
      return error;
    }
  }

  const auto target = policy.planFor(parsed, settings);
  if (target.generateRules()) {
    std::string error = resolveRuleResources(
        settings, *policy.rules, resources.ruleset_context,
        plan, response, dependency_resolution);
    if (!error.empty())
      return error;
  }

  // Only the selected target needs a base. Record unresolved work here
  // so a resumed generation can consume it without another fetch.
  if (dependency_resolution) {
    plan.base_path = target.resolveBase() ? policy.base_template : std::string();
    plan.resolved_base_content.clear();
    if (!plan.base_path.empty()) {
      AsyncConversionResourceRequest request;
      request.kind = ConversionResourceKind::Base;
      request.source_index = 0;
      request.url = plan.base_path;
      request.proxy = parseProxy(settings.proxyConfig, settings.proxyBypass);
      request.cache_ttl =
          static_cast<unsigned int>(std::max(0, settings.cacheConfig));
      request.context = plan.base_fetch_context;
      const ResolvedConversionResource *resource =
          resolveOrPlanDependency(dependency_resolution,
                                  std::move(request));
      if (resource && resource->payload &&
          resource->failure == AsyncFetchFailure::None)
        plan.resolved_base_content = resource->payload->content;
      if (plan.structured && plan.base_fetch_context == FetchContext::PublicRequest &&
          dependency_resolution->resolved &&
          (!resource || !resource->payload || resource->payload->status_code != 200 ||
           plan.resolved_base_content.empty())) {
        response.status_code = 400;
        return "Cannot load the policy base template.\n无法读取指定的策略基础模板。";
      }
    }
  }
  parsed.explain.rule_generator_enabled =
      policy.generator.enable_rule_generator;
  parsed.explain.base_fetch_context =
      fetchContextName(plan.base_fetch_context);
  parsed.explain.ruleset_fetch_context =
      fetchContextName(resources.ruleset_context);
  parsed.explain.ruleset_count = plan.ruleset_content.size();
  parsed.explain.custom_group_count = policy.groups->configs().size();
  const auto &changes = policy.groups->adjustments();
  parsed.explain.mapped_groups = changes.mapped;
  parsed.explain.skipped_groups = changes.skipped;
  parsed.explain.adjusted_probes = changes.adjusted_probes;

  adapter.finish();
  return "";
}

} // namespace subscription
