#include "conversion_stages.h"

#include <algorithm>
#include <iterator>
#include <utility>

#include "generator/config/external_rules.h"
#include "handler/interfaces.h"
#include "handler/multithread.h"
#include "handler/settings_view.h"
#include "handler/webget.h"
#include "policy/document.h"
#include "policy/rule_plan.h"
#include "policy/rule_projection.h"
#include "utils/file.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/redact.h"

extern string_array ClashRuleTypes;

namespace subscription {
namespace {

void resolveRuleContent(RulesetContent &content, size_t index,
                        const ProxyPolicy &proxy, int cache_ttl,
                        FetchContext context,
                        ConversionDependencyResolution *resolution) {
  if (content.delivery != RulesetDelivery::ServerFetched ||
      content.resolved_content)
    return;

  AsyncConversionResourceRequest request;
  request.kind = ConversionResourceKind::Ruleset;
  request.source_index = index;
  request.url = content.rule_path;
  request.proxy = proxy;
  request.cache_ttl = static_cast<unsigned int>(std::max(0, cache_ttl));
  request.context = context;
  request.preloaded_content = content.rule_content;
  const auto *resource = resolveOrPlanDependency(resolution, std::move(request));
  // Keep a resolved empty payload on failure. Generators must never retry a
  // failed fetch through the synchronous future on a resumed flow.
  content.resolved_content = std::make_shared<const std::string>(
      resource && resource->payload && resource->failure == AsyncFetchFailure::None
          ? resource->payload->content
          : std::string());
}

// Only the existing renderers and their /getruleset links use legacy spelling.
// Keep explicitly typed Surge sources distinct from untyped sources.
std::string typedRuleUrl(const PlannedRule &rule) {
  if (!rule.legacy_url.empty())
    return std::string(rule.legacy_url);
  if (rule.format)
    for (const auto &[prefix, type] : RulesetTypes)
      if (type == *rule.format)
        return prefix + rule.path;
  return rule.path;
}

void bindRules(RulePlan rules, const Settings &settings, FetchContext context,
               const std::vector<RulesetContent> *cached,
               std::vector<RulesetContent> &contents,
               ConversionDependencyResolution *resolution) {
  contents.clear();
  contents.reserve(rules.size());
  const ProxyPolicy proxy = parseProxy(settings.proxyRuleset, settings.proxyBypass);
  for (size_t index = 0; index < rules.size(); ++index) {
    PlannedRule &rule = rules[index];
    if (resolution && cached) {
      // Even a cached inline rule can carry a future. Its empty URL and
      // original slot identify that future on the blocking I/O lane.
      auto &content = contents.emplace_back((*cached)[index]);
      content.delivery = rule.delivery;
      resolveRuleContent(content, index, proxy, settings.cacheRuleset, context,
                         resolution);
      continue;
    }

    if (!rule.isInline() && rule.options.no_resolve &&
        rule.type() != RULESET_CLASH_IPCIDR)
      writeLog(LOG_LEVEL_WARNING,
               "规则集选项 no-resolve 仅适用于 clash-ipcidr，已对策略组 '" +
                   rule.group + "' 安全忽略。");

    const std::string_view literal = rule.kind == RuleSourceKind::Final
                                         ? "FINAL" : rule.legacy_inline;
    if (!resolution) {
      if (rule.isInline())
        writeLog(LOG_LEVEL_INFO, "正在添加规则：'" +
                 std::string(literal) + "," + rule.group + "'。");
      else
        writeLog(LOG_LEVEL_INFO, "正在更新规则集 URL：'" +
                 summarizeUrlForLog(rule.path) + "'，策略组：'" + rule.group + "'。");
      if (cached && rule.delivery == RulesetDelivery::ServerFetched) {
        contents.push_back((*cached)[index]);
        continue;
      }
    }

    auto &content = contents.emplace_back();
    content.rule_group = rule.group;
    content.rule_type = rule.type();
    content.options = rule.options;
    content.delivery = rule.delivery;
    if (rule.isInline()) {
      std::string text = "[]";
      text += literal;
      if (resolution) {
        // Legacy inline markers may have leading text in the original URL.
        content.rule_path_typed = rule.kind == RuleSourceKind::Final
                                      ? std::string_view(text) : rule.legacy_url;
        content.update_interval = rule.interval;
        content.resolved_content = std::make_shared<const std::string>(std::move(text));
      } else {
        // The synchronous inline representation has no typed URL or TTL.
        content.rule_content = makeReadyStringFuture(std::move(text));
      }
      continue;
    }
    content.rule_path_typed = typedRuleUrl(rule);
    content.update_interval = rule.interval;
    content.rule_path = std::move(rule.path);
    if (resolution) {
      resolveRuleContent(content, index, proxy, settings.cacheRuleset, context,
                         resolution);
    } else if (content.delivery == RulesetDelivery::ServerFetched) {
      content.rule_content = fetchFileAsync(
          content.rule_path, proxy, settings.cacheRuleset, true,
          settings.asyncFetchRuleset, context);
    }
  }
}

} // namespace

std::string resolveRuleResources(
    const Settings &settings, TargetKind target, PolicyView policy,
    FetchContext context, ExternalConfigFetchPlan &plan, Response &response,
    ConversionDependencyResolution *resolution) {
  const auto &spec = policy.spec;
  const auto mode = ruleRefreshMode(target, policy.target);
  auto rules = spec.document ? planRules(spec.document->rules, mode)
                             : planRules(spec.custom_rulesets, mode);

  // /sub validates all local paths before dispatching any ruleset fetch.
  // Preload and /getruleset keep their own entry-point semantics.
  for (size_t index = 0; index < rules.size(); ++index) {
    const auto &rule = rules[index];
    const auto &path = rule.path;
    if (rule.isInline() || isLink(path) || startsWith(path, "data:"))
      continue;
    if (spec.document && isClashRuleset(rule.type()) &&
        (mode == RulesetRefreshMode::PreferClashProviders ||
         mode == RulesetRefreshMode::PreferClashClassicalProviders)) {
      response.status_code = 400;
      return "Local Clash rule sources require inline expansion (expand=true).\n"
             "本地 Clash 格式的规则集需要使用 expand=true 内联展开。";
    }
    const bool trusted = isTrustedLocalResourcePath(path);
    const bool allowed =
        (trusted || isInScope(path)) &&
        (!isPublicFetchRestricted(context) || trusted);
    if (allowed && fileExist(path, !trusted) && fileReadable(path, !trusted))
      continue;

    response.status_code = plan.user_provided_external_config ? 400 : 500;
    response.content_type = "text/plain; charset=utf-8";
    response.headers["Cache-Control"] = "private, no-store";
    writeLog(LOG_LEVEL_WARNING,
             "RULESET_LOCAL_SOURCE_UNAVAILABLE source_index=" +
                 std::to_string(index + 1) + " reason=" +
                 (allowed ? "missing_or_unreadable" : "outside_allowed_scope") +
                 " context=" + fetchContextName(context));
    return "Local ruleset source #" + std::to_string(index + 1) +
           " is missing, unreadable, or outside the allowed local "
           "directories. Check the file path and base_path; no partial "
           "configuration was generated.\n本地规则集来源 #" +
           std::to_string(index + 1) +
           " 不存在、不可读或超出允许的本地目录。请检查文件路径和 "
           "base_path；本次未生成不完整的配置。";
  }

  // A cached slot is meaningful only for an identical ordered source list.
  // Global preload uses TrustedConfig. Explicit policy sources are public
  // inputs even when the same URLs occur in the operator's configuration.
  const bool reuse = !spec.document && !settings.updateRulesetOnRequest &&
                     spec.custom_rulesets == settings.customRulesets &&
                     settings.rulesetsContent.size() == rules.size();
  const auto *cached = reuse ? &settings.rulesetsContent : nullptr;
  if (resolution) {
    bindRules(std::move(rules), settings, context, cached,
              plan.ruleset_content, resolution);
  } else if (cached && mode != RulesetRefreshMode::PreferNativeStashProviders) {
    plan.ruleset_content = *cached;
  } else {
    RequestStageTimer timer(RequestStage::Rules);
    bindRules(std::move(rules), settings, context, cached,
              plan.ruleset_content, nullptr);
  }
  return {};
}

std::string resolveExternalRules(
    const Settings &settings, FetchContext context, const string_array &sources,
    ConversionResourceKind kind, string_array &destination,
    ConversionDependencyResolution *resolution) {
  const std::string field = kind == ConversionResourceKind::RulePrepend
                                ? "ruleprepend" : "ruleappend";
  const ProxyPolicy proxy = parseProxy(settings.proxyRuleset, settings.proxyBypass);
  const string_icase_map headers = {
      {"Cache-Control", "no-cache, no-store, max-age=0"},
      {"Pragma", "no-cache"}};

  for (size_t index = 0; index < sources.size(); ++index) {
    const std::string id = field + " source #" + std::to_string(index + 1);
    const std::string lower = toLower(sources[index]);
    if (!lower.starts_with("http://") && !lower.starts_with("https://"))
      return "Invalid external rule source " + id +
             ": only remote HTTP(S) URLs are supported; local paths and data "
             "URLs are not allowed.\n外部规则来源 " + id +
             " 无效：仅支持远程 HTTP(S) URL，不允许本地路径或 data URL。";

    int status = 0;
    std::string body;
    const std::string *content = &body;
    if (resolution) {
      AsyncConversionResourceRequest request;
      request.kind = kind;
      request.source_index = index;
      request.url = sources[index];
      request.proxy = proxy;
      request.request_headers = headers;
      request.cache_ttl = 0;
      request.context = context;
      const auto *resource = resolveOrPlanDependency(resolution, std::move(request));
      if (!resource)
        continue;
      if (resource->payload && resource->failure == AsyncFetchFailure::None) {
        status = resource->payload->status_code;
        content = &resource->payload->content;
      }
    } else {
      FetchArgument request{HTTP_GET, sources[index], proxy, nullptr,
                            &headers, nullptr, 0, false, context};
      FetchResult result{&status, &body, nullptr, nullptr};
      webGet(request, result);
    }

    if (status < 200 || status >= 300 || content->empty()) {
      writeLog(LOG_LEVEL_WARNING, "外部规则来源 " + id +
                   " 拉取失败、HTTP 状态异常或内容为空，已跳过。");
      continue;
    }
    auto parsed = parseExternalClashRules(*content, id, ClashRuleTypes);
    if (!parsed.ok)
      return std::move(parsed.error);
    if (parsed.rules.empty())
      return "Invalid external rule source " + id +
             ": no usable rules were found.\n外部规则来源 " + id +
             " 无效：未找到可用规则。";
    destination.insert(destination.end(),
                       std::make_move_iterator(parsed.rules.begin()),
                       std::make_move_iterator(parsed.rules.end()));
  }
  return {};
}

} // namespace subscription

void refreshRulesets(RulesetConfigs &configs, std::vector<RulesetContent> &contents,
                     FetchContext context, RulesetRefreshMode mode,
                     const std::vector<RulesetContent> *reusable_content) {
  RequestStageTimer timer(RequestStage::Rules);
  // A caller can refresh in place. Clearing the destination invalidates
  // those slots, so they cannot serve as cached inputs.
  if (reusable_content == &contents ||
      (reusable_content && reusable_content->size() != configs.size()))
    reusable_content = nullptr;
  subscription::bindRules(subscription::planRules(configs, mode),
                          effectiveSettings(), context, reusable_content,
                          contents, nullptr);
}
