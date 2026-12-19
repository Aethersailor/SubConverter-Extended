#include "conversion_stages.h"

#include <algorithm>
#include <iterator>
#include "config/binding.h"
#include "generator/config/external_rules.h"
#include "handler/interfaces.h"
#include "handler/multithread.h"
#include "handler/settings_view.h"
#include "handler/webget.h"
#include "utils/file.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/redact.h"
#include "utils/regexp.h"
#include "utils/string_hash.h"
#include "utils/urlencode.h"

extern string_array ClashRuleTypes;

namespace subscription {

static bool checkExternalBase(const std::string &path, std::string &dest,
                       FetchContext context) {
  if (path.empty())
    return false;
  if (isLink(path)) {
    if (!isFetchUrlAllowed(path, context))
      return false;
    dest = path;
    return true;
  }
  // The configured trust roots already permit files outside the preference
  // working directory. Apply that same canonical boundary to external bases.
  if (isTrustedLocalResourcePath(path) && fileExist(path, false)) {
    dest = path;
    return true;
  }
  return false;
}

static const std::string *selectedExternalBase(const ExternalConfig &extconf,
                                               const std::string &target,
                                               bool simple_subscription,
                                               bool nodelist) {
  if (nodelist)
    return nullptr;
  if (target == "sssub")
    return &extconf.sssub_rule_base;
  if (simple_subscription)
    return nullptr;
  if (target == "clash" || target == "clashr")
    return &extconf.clash_rule_base;
  if (target == "surge")
    return &extconf.surge_rule_base;
  if (target == "surfboard")
    return &extconf.surfboard_rule_base;
  if (target == "stash")
    return &extconf.stash_rule_base;
  if (target == "mellow")
    return &extconf.mellow_rule_base;
  if (target == "quan")
    return &extconf.quan_rule_base;
  if (target == "quanx")
    return &extconf.quanx_rule_base;
  if (target == "loon")
    return &extconf.loon_rule_base;
  if (target == "singbox")
    return &extconf.singbox_rule_base;
  return nullptr;
}

bool validateSelectedExternalBase(const ExternalConfig &extconf,
                                  const std::string &target,
                                  bool simple_subscription,
                                  bool nodelist,
                                  FetchContext context) {
  const std::string *base = selectedExternalBase(
      extconf, target, simple_subscription, nodelist);
  if (!base || base->empty())
    return true;
  std::string validated;
  return checkExternalBase(*base, validated, context);
}

bool hasEffectiveExternalConfig(const ExternalConfig &extconf,
                                const template_args &tpl_args,
                                const string_map &tpl_args_base,
                                const std::string &target) {
  if (tpl_args.local_vars != tpl_args_base)
    return true;

  if (!extconf.custom_proxy_group.empty() || !extconf.surge_ruleset.empty())
    return true;

  if (!extconf.rule_prepend_sources.empty() ||
      !extconf.rule_append_sources.empty())
    return true;

  if (!extconf.clash_rule_base.empty() || !extconf.surge_rule_base.empty() ||
      !extconf.surfboard_rule_base.empty() ||
      !extconf.mellow_rule_base.empty() || !extconf.quan_rule_base.empty() ||
      !extconf.quanx_rule_base.empty() || !extconf.loon_rule_base.empty() ||
      (target == "stash" && !extconf.stash_rule_base.empty()) ||
      !extconf.sssub_rule_base.empty() ||
      !extconf.singbox_rule_base.empty())
    return true;

  if (!extconf.rename.empty() || !extconf.emoji.empty() ||
      !extconf.include.empty() || !extconf.exclude.empty())
    return true;

  if (!extconf.add_emoji.is_undef() || !extconf.remove_old_emoji.is_undef())
    return true;

  if (!extconf.enable_rule_generator || extconf.overwrite_original_rules)
    return true;

  return false;
}

static bool fetchExternalRuleSources(const string_array &sources,
                                     const std::string &field_name,
                                     FetchContext context,
                                     string_array &destination,
                                     std::string &error) {
  const Settings &settings = effectiveSettings();
  ProxyPolicy proxy = parseProxy(settings.proxyRuleset, settings.proxyBypass);
  string_icase_map request_headers = {
      {"Cache-Control", "no-cache, no-store, max-age=0"},
      {"Pragma", "no-cache"}};

  for (size_t i = 0; i < sources.size(); ++i) {
    const std::string source_identifier =
        field_name + " source #" + std::to_string(i + 1);
    const std::string lower_source = toLower(sources[i]);
    if (!startsWith(lower_source, "http://") &&
        !startsWith(lower_source, "https://")) {
      error =
          "Invalid external rule source " + source_identifier +
          ": only remote HTTP(S) URLs are supported; local paths and data "
          "URLs are not allowed.\n"
          "外部规则来源 " +
          source_identifier +
          " 无效：仅支持远程 HTTP(S) URL，不允许本地路径或 data URL。";
      return false;
    }

    int fetch_status = 0;
    std::string content;
    FetchArgument argument{HTTP_GET,
                           sources[i],
                           proxy,
                           nullptr,
                           &request_headers,
                           nullptr,
                           0,
                           false,
                           context};
    FetchResult result{&fetch_status, &content, nullptr, nullptr};
    webGet(argument, result);
    if (fetch_status < 200 || fetch_status >= 300 || content.empty()) {
      writeLog(LOG_LEVEL_WARNING,
               "外部规则来源 " + source_identifier +
                   " 拉取失败、HTTP 状态异常或内容为空，已跳过。");
      continue;
    }

    ExternalRuleParseResult parsed =
        parseExternalClashRules(content, source_identifier, ClashRuleTypes);
    if (!parsed.ok) {
      error = std::move(parsed.error);
      return false;
    }
    if (parsed.rules.empty()) {
      error =
          "Invalid external rule source " + source_identifier +
          ": no usable rules were found.\n"
          "外部规则来源 " +
          source_identifier + " 无效：未找到可用规则。";
      return false;
    }
    destination.insert(destination.end(),
                       std::make_move_iterator(parsed.rules.begin()),
                       std::make_move_iterator(parsed.rules.end()));
  }
  return true;
}

static std::string fetchContextName(FetchContext context) {
  switch (context) {
  case FetchContext::PublicRequest:
    return "public_request";
  case FetchContext::TrustedConfig:
  default:
    return "trusted_config";
  }
}

static const std::string *selectedTargetBase(
    const ParsedSubRequest &parsed, const EffectiveSubPolicy &policy) {
  if (parsed.target == "sssub")
    return &policy.sssub_base;
  if (policy.generator.nodelist)
    return nullptr;
  switch (hash_(parsed.target)) {
  case "clash"_hash:
  case "clashr"_hash:
    return &policy.clash_base;
  case "surge"_hash:
    return &policy.surge_base;
  case "surfboard"_hash:
    return &policy.surfboard_base;
  case "stash"_hash:
    return &policy.stash_base;
  case "mellow"_hash:
    return &policy.mellow_base;
  case "quan"_hash:
    return &policy.quan_base;
  case "quanx"_hash:
    return &policy.quanx_base;
  case "loon"_hash:
    return &policy.loon_base;
  case "singbox"_hash:
    return &policy.singbox_base;
  default:
    return nullptr;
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

static const ResolvedConversionResource *resolveOrPlanDependency(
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
  FetchContext rulesetFetchContext = FetchContext::TrustedConfig;
  bool configLoadSuccess = false;
  string_array rulePrependSources, ruleAppendSources;
  FetchContext externalRuleFetchContext = FetchContext::TrustedConfig;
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

  // An accepted base override sets the fetch context for the whole plan.
  // The target-specific template is selected after applying the overrides.
  auto applyExternalConfig = [&](const ExternalConfig &extconf,
                                 FetchContext context) {
    const bool requested_config = context == FetchContext::PublicRequest;
    rulePrependSources = extconf.rule_prepend_sources;
    ruleAppendSources = extconf.rule_append_sources;
    externalRuleFetchContext = extconf.rule_sources_context;
    if (!policy.generator.nodelist) {
      if (checkExternalBase(extconf.sssub_rule_base, policy.sssub_base,
                            context))
        plan.base_fetch_context = context;
      if (!parsed.target_descriptor->simpleSubscription()) {
        if (checkExternalBase(extconf.clash_rule_base, policy.clash_base,
                              context))
          plan.base_fetch_context = context;
        if (checkExternalBase(extconf.surge_rule_base, policy.surge_base,
                              context))
          plan.base_fetch_context = context;
        if (checkExternalBase(extconf.surfboard_rule_base,
                              policy.surfboard_base, context))
          plan.base_fetch_context = context;
        if (parsed.target_descriptor->kind == TargetKind::Stash &&
            checkExternalBase(extconf.stash_rule_base, policy.stash_base,
                              context))
          plan.base_fetch_context = context;
        if (checkExternalBase(extconf.mellow_rule_base, policy.mellow_base,
                              context))
          plan.base_fetch_context = context;
        if (checkExternalBase(extconf.quan_rule_base, policy.quan_base,
                              context))
          plan.base_fetch_context = context;
        if (checkExternalBase(extconf.quanx_rule_base, policy.quanx_base,
                              context))
          plan.base_fetch_context = context;
        if (checkExternalBase(extconf.loon_rule_base, policy.loon_base,
                              context))
          plan.base_fetch_context = context;
        if (checkExternalBase(extconf.singbox_rule_base, policy.singbox_base,
                              context))
          plan.base_fetch_context = context;

        if (!extconf.surge_ruleset.empty()) {
          policy.custom_rulesets = extconf.surge_ruleset;
          rulesetFetchContext = context;
        }
        if (!extconf.custom_proxy_group.empty())
          policy.custom_proxy_groups = extconf.custom_proxy_group;
        policy.generator.enable_rule_generator =
            extconf.enable_rule_generator;
        policy.generator.overwrite_original_rules =
            extconf.overwrite_original_rules;
      }
    }
    if (!extconf.rename.empty()) {
      policy.generator.rename_array = extconf.rename;
      policy.generator.rename_for_providers = true;
      if (requested_config)
        policy.requested_remote_node_rename = true;
    }
    if (settings.emojiEnabled && !extconf.emoji.empty())
      policy.generator.emoji_array = extconf.emoji;
    if (!extconf.include.empty()) {
      policy.include_remarks = extconf.include;
      if (requested_config)
        policy.requested_remote_node_filter = true;
    }
    if (!extconf.exclude.empty()) {
      policy.exclude_remarks = extconf.exclude;
      if (requested_config)
        policy.requested_remote_node_filter = true;
    }
    if (requested_config && settings.emojiEnabled &&
        (extconf.add_emoji.get(false) ||
         extconf.remove_old_emoji.get(false)))
      policy.requested_remote_node_transform = true;
    parsed.add_emoji.define(extconf.add_emoji);
    parsed.remove_emoji.define(extconf.remove_old_emoji);
  };

  // A resumed conversion already chose a candidate, including any
  // fallback. Reuse its template variables along with the parsed rules.
  if (resolved_config) {
    policy.template_arguments = resolved_config->template_arguments;
    applyExternalConfig(resolved_config->config,
                        resolved_config->context);
    configLoadSuccess = true;
    plan.config_load_success = true;
    parsed.explain.external_config_loaded = true;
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
      ExternalConfigLoadResult loaded =
          loadExternalConfig(candidate.path, extconf, candidate.context);
      bool effective =
          loaded.ok() && hasEffectiveExternalConfig(
                             extconf, policy.template_arguments,
                             tpl_args_base, parsed.target);
      bool selected_base_valid =
          effective && validateSelectedExternalBase(
                           extconf, parsed.target,
                           parsed.target_descriptor->simpleSubscription(),
                           policy.generator.nodelist,
                           candidate.context);
      if (loaded.ok() && effective && selected_base_valid) {
        applyExternalConfig(extconf, candidate.context);
        configLoadSuccess = true;
        plan.config_load_success = true;
        parsed.explain.external_config_loaded = true;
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

  if (!configLoadSuccess) {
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

  const size_t externalRuleSourceCount =
      rulePrependSources.size() + ruleAppendSources.size();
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

    if (!dependency_resolution) {
      std::string external_rule_error;
      if (!fetchExternalRuleSources(rulePrependSources, "ruleprepend",
                                    externalRuleFetchContext,
                                    policy.execution().rule_prepend,
                                    external_rule_error) ||
          !fetchExternalRuleSources(ruleAppendSources, "ruleappend",
                                    externalRuleFetchContext,
                                    policy.execution().rule_append,
                                    external_rule_error)) {
        response.status_code = 400;
        return external_rule_error;
      }
    } else {
      const ProxyPolicy ruleset_proxy =
          parseProxy(settings.proxyRuleset, settings.proxyBypass);
      const string_icase_map no_cache_headers = {
          {"Cache-Control", "no-cache, no-store, max-age=0"},
          {"Pragma", "no-cache"}};
      auto resolve_external_rules = [&](const string_array &sources,
                                        ConversionResourceKind kind,
                                        const std::string &field_name,
                                        string_array &destination)
          -> std::string {
        for (size_t index = 0; index < sources.size(); ++index) {
          const std::string source_identifier =
              field_name + " source #" + std::to_string(index + 1);
          const std::string lower_source = toLower(sources[index]);
          if (!startsWith(lower_source, "http://") &&
              !startsWith(lower_source, "https://")) {
            return "Invalid external rule source " + source_identifier +
                   ": only remote HTTP(S) URLs are supported; local paths "
                   "and data URLs are not allowed.\n外部规则来源 " +
                   source_identifier +
                   " 无效：仅支持远程 HTTP(S) URL，不允许本地路径或 data "
                   "URL。";
          }
          AsyncConversionResourceRequest request;
          request.kind = kind;
          request.source_index = index;
          request.url = sources[index];
          request.proxy = ruleset_proxy;
          request.request_headers = no_cache_headers;
          request.cache_ttl = 0;
          request.context = externalRuleFetchContext;
          const ResolvedConversionResource *resource =
              resolveOrPlanDependency(dependency_resolution,
                                      std::move(request));
          if (!resource)
            continue;
          if (!resource->payload ||
              resource->failure != AsyncFetchFailure::None ||
              resource->payload->status_code < 200 ||
              resource->payload->status_code >= 300 ||
              resource->payload->content.empty()) {
            writeLog(LOG_LEVEL_WARNING,
                     "外部规则来源 " + source_identifier +
                         " 拉取失败、HTTP 状态异常或内容为空，已跳过。");
            continue;
          }
          ExternalRuleParseResult parsed_rules = parseExternalClashRules(
              resource->payload->content, source_identifier,
              ClashRuleTypes);
          if (!parsed_rules.ok)
            return std::move(parsed_rules.error);
          if (parsed_rules.rules.empty())
            return "Invalid external rule source " + source_identifier +
                   ": no usable rules were found.\n外部规则来源 " +
                   source_identifier + " 无效：未找到可用规则。";
          destination.insert(
              destination.end(),
              std::make_move_iterator(parsed_rules.rules.begin()),
              std::make_move_iterator(parsed_rules.rules.end()));
        }
        return {};
      };
      std::string external_rule_error = resolve_external_rules(
          rulePrependSources, ConversionResourceKind::RulePrepend,
          "ruleprepend", policy.execution().rule_prepend);
      if (external_rule_error.empty())
        external_rule_error = resolve_external_rules(
            ruleAppendSources, ConversionResourceKind::RuleAppend,
            "ruleappend", policy.execution().rule_append);
      if (!external_rule_error.empty()) {
        response.status_code = 400;
        return external_rule_error;
      }
    }
  }

  if (policy.generator.enable_rule_generator &&
      !policy.generator.nodelist && !parsed.target_descriptor->simpleSubscription()) {
    // Local rulesets have a deterministic operator/request-selected path.
    // Reject unavailable files instead of returning a partial configuration;
    // retain the historical handling of remote fetch failures and empty files.
    for (size_t index = 0; index < policy.custom_rulesets.size(); ++index) {
      std::string path = policy.custom_rulesets[index].Url;
      if (path.find("[]") != std::string::npos)
        continue;
      for (const auto &type : RulesetTypes) {
        if (startsWith(path, type.first)) {
          path.erase(0, type.first.size());
          break;
        }
      }
      if (isLink(path) || startsWith(path, "data:"))
        continue;
      const bool trusted = isTrustedLocalResourcePath(path);
      const bool allowed =
          (trusted || isInScope(path)) &&
          (!isPublicFetchRestricted(rulesetFetchContext) || trusted);
      if (allowed && fileExist(path, !trusted) && fileReadable(path, !trusted))
        continue;

      response.status_code = plan.user_provided_external_config ? 400 : 500;
      response.content_type = "text/plain; charset=utf-8";
      response.headers["Cache-Control"] = "private, no-store";
      writeLog(LOG_LEVEL_WARNING,
               "RULESET_LOCAL_SOURCE_UNAVAILABLE source_index=" +
                   std::to_string(index + 1) + " reason=" +
                   (allowed ? "missing_or_unreadable" : "outside_allowed_scope") +
                   " context=" + fetchContextName(rulesetFetchContext));
      return "Local ruleset source #" + std::to_string(index + 1) +
             " is missing, unreadable, or outside the allowed local "
             "directories. Check the file path and base_path; no partial "
             "configuration was generated.\n本地规则集来源 #" +
             std::to_string(index + 1) +
             " 不存在、不可读或超出允许的本地目录。请检查文件路径和 "
             "base_path；本次未生成不完整的配置。";
    }
    auto refresh_mode = RulesetRefreshMode::FetchAll;
    if (parsed.target_descriptor->kind == TargetKind::Stash)
      refresh_mode = RulesetRefreshMode::PreferNativeStashProviders;
    else if (parsed.target_descriptor->mihomo() &&
             (!policy.generator.managed_config_prefix.empty() || policy.generator.clash_script))
      refresh_mode = policy.generator.clash_classical_ruleset && !policy.generator.managed_config_prefix.empty()
                         ? RulesetRefreshMode::PreferClashClassicalProviders
                         : RulesetRefreshMode::PreferClashProviders;
    // Cached rulesets below are addressed by position. Matching the count
    // alone would pair reordered or replaced rules with the wrong content.
    const bool reuse_cached_rulesets =
        !settings.updateRulesetOnRequest && policy.custom_rulesets == settings.customRulesets &&
        settings.rulesetsContent.size() == policy.custom_rulesets.size();
    if (!dependency_resolution) {
      if (reuse_cached_rulesets && refresh_mode != RulesetRefreshMode::PreferNativeStashProviders)
        plan.ruleset_content = settings.rulesetsContent;
      else
        refreshRulesets(policy.custom_rulesets, plan.ruleset_content, rulesetFetchContext,
                        refresh_mode, reuse_cached_rulesets ? &settings.rulesetsContent : nullptr);
    } else {
      plan.ruleset_content.clear();
      plan.ruleset_content.reserve(policy.custom_rulesets.size());
      const ProxyPolicy ruleset_proxy =
          parseProxy(settings.proxyRuleset, settings.proxyBypass);
      for (size_t index = 0; index < policy.custom_rulesets.size(); ++index) {
        if (reuse_cached_rulesets) {
          RulesetContent content = settings.rulesetsContent[index];
          content.delivery = rulesetDelivery(refresh_mode, content.rule_type, content.rule_path, content.options);
          if (content.delivery == RulesetDelivery::ServerFetched && !content.resolved_content) {
            AsyncConversionResourceRequest request;
            request.kind = ConversionResourceKind::Ruleset;
            request.source_index = index;
            request.url = content.rule_path;
            request.proxy = ruleset_proxy;
            request.cache_ttl = static_cast<unsigned int>(
                std::max(0, settings.cacheRuleset));
            request.context = rulesetFetchContext;
            request.preloaded_content = content.rule_content;
            const ResolvedConversionResource *resource =
                resolveOrPlanDependency(dependency_resolution,
                                        std::move(request));
            content.resolved_content = std::make_shared<const std::string>(
                resource && resource->payload &&
                        resource->failure == AsyncFetchFailure::None
                    ? resource->payload->content
                    : std::string());
          }
          plan.ruleset_content.emplace_back(std::move(content));
          continue;
        }
        const RulesetConfig &configured = policy.custom_rulesets[index];
        RulesetContent content;
        content.rule_group = configured.Group;
        content.rule_path_typed = configured.Url;
        content.update_interval = configured.Interval;
        content.options = configured.Options;

        const size_t inline_position = configured.Url.find("[]");
        if (inline_position != std::string::npos) {
          content.rule_type = RULESET_SURGE;
          content.resolved_content = std::make_shared<const std::string>(
              configured.Url.substr(inline_position));
          plan.ruleset_content.emplace_back(std::move(content));
          continue;
        }

        content.rule_path = configured.Url;
        auto type = std::find_if(
            RulesetTypes.begin(), RulesetTypes.end(),
            [&](const auto &entry) {
              return startsWith(content.rule_path, entry.first);
            });
        if (type != RulesetTypes.end()) {
          content.rule_path.erase(0, type->first.size());
          content.rule_type = type->second;
        } else {
          content.rule_type = RULESET_SURGE;
        }
        if (content.options.no_resolve &&
            content.rule_type != RULESET_CLASH_IPCIDR) {
          writeLog(LOG_LEVEL_WARNING,
                   "规则集选项 no-resolve 仅适用于 clash-ipcidr，已对策略组 '" +
                       content.rule_group + "' 安全忽略。");
        }
        content.delivery = rulesetDelivery(refresh_mode, content.rule_type, content.rule_path, content.options);
        if (content.delivery == RulesetDelivery::ServerFetched) {
          AsyncConversionResourceRequest request;
          request.kind = ConversionResourceKind::Ruleset;
          request.source_index = index;
          request.url = content.rule_path;
          request.proxy = ruleset_proxy;
          request.cache_ttl = static_cast<unsigned int>(
              std::max(0, settings.cacheRuleset));
          request.context = rulesetFetchContext;
          const ResolvedConversionResource *resource =
              resolveOrPlanDependency(dependency_resolution,
                                      std::move(request));
          content.resolved_content = std::make_shared<const std::string>(
              resource && resource->payload &&
                      resource->failure == AsyncFetchFailure::None
                  ? resource->payload->content
                  : std::string());
        }
        plan.ruleset_content.emplace_back(std::move(content));
      }
    }
  }

  // Only the selected target needs a base. Record unresolved work here
  // so a resumed generation can consume it without another fetch.
  if (dependency_resolution) {
    const std::string *base = selectedTargetBase(parsed, policy);
    plan.base_path = base ? *base : std::string();
    plan.resolved_base_content.clear();
    if (base && !base->empty()) {
      AsyncConversionResourceRequest request;
      request.kind = ConversionResourceKind::Base;
      request.source_index = 0;
      request.url = *base;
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
    }
  }
  parsed.explain.rule_generator_enabled =
      policy.generator.enable_rule_generator;
  parsed.explain.base_fetch_context =
      fetchContextName(plan.base_fetch_context);
  parsed.explain.ruleset_fetch_context =
      fetchContextName(rulesetFetchContext);
  parsed.explain.ruleset_count = plan.ruleset_content.size();
  parsed.explain.custom_group_count = policy.custom_proxy_groups.size();

  if (settings.emojiEnabled) {
    // Provider rewrites are opt-in per request. Server-side nodes can
    // still inherit the configured default when emoji is omitted.
    policy.generator.provider_emoji_enabled = parsed.emoji.get(false);
    if (!parsed.emoji.is_undef()) {
      parsed.add_emoji.set(parsed.emoji);
      parsed.remove_emoji.set(true);
    }
    policy.generator.add_emoji = parsed.add_emoji.get(settings.addEmoji);
    policy.generator.remove_emoji =
        parsed.remove_emoji.get(settings.removeEmoji);
    if (policy.generator.add_emoji && policy.generator.emoji_array.empty())
      policy.generator.emoji_array = settings.emojis;
  }
  if (!parsed.renames.empty()) {
    policy.generator.rename_array =
        INIBinding::from<RegexMatchConfig>::from_ini(
            split(parsed.renames, "`"), "@");
    policy.generator.rename_for_providers = true;
  } else if (policy.generator.rename_array.empty())
    policy.generator.rename_array = settings.renames;

  if (!parsed.include_remark.empty() && regValid(parsed.include_remark))
    policy.include_remarks = string_array{parsed.include_remark};
  if (!parsed.exclude_remark.empty() && regValid(parsed.exclude_remark))
    policy.exclude_remarks = string_array{parsed.exclude_remark};

  return "";
}

} // namespace subscription
