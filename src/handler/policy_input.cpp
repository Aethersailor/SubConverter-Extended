#include "policy_input.h"

#include <utility>

#include "generator/config/nodemanip.h"
#include "handler/import_lines.h"
#include "handler/legacy_policy.h"
#include "handler/multithread.h"
#include "policy/group_plan.h"
#include "policy/rule_plan.h"
#include "policy/rule_projection.h"
#include "utils/bounded_output.h"
#include "utils/file.h"
#include "utils/network.h"

namespace subscription {

std::string readLocalPolicy(const std::string &path, FetchContext context) {
  const bool trusted = isTrustedLocalResourcePath(path);
  if ((!trusted && isPublicFetchRestricted(context)) || !fileExist(path, !trusted))
    return {};
  try {
    return fileGetBounded(path, kMaxPolicyBytes, !trusted);
  } catch (const BoundedOutputExceeded &) {
    return {};
  }
}

ExternalConfigLoadResult loadExternalPolicy(const std::string &path, FetchContext context,
                                           const Settings &settings, ExternalConfig &config) {
  const auto proxy = parseProxy(settings.proxyConfig, settings.proxyBypass);
  PolicyReader reader;
  std::string source = path;
  for (;;) {
    const auto content = isLink(source)
        ? fetchFile(source, proxy, settings.cacheConfig, false, context)
        : readLocalPolicy(source, context);
    if (content.empty())
      return {ExternalConfigLoadStatus::FetchFailed};

    PolicyDocument document;
    switch (reader.read(path, content, settings.maxAllowedRulesets, document)) {
    case PolicyReadStatus::Invalid:
      return {ExternalConfigLoadStatus::ParseFailed};
    case PolicyReadStatus::NeedsParent:
      source = reader.pending().parent;
      break;
    case PolicyReadStatus::Complete:
      config.document = std::make_shared<const PolicyDocument>(std::move(document));
      return {ExternalConfigLoadStatus::Success};
    }
  }
}

static PolicyIssue groupPlanError(GroupPlanError error) {
  switch (error) {
  case GroupPlanError::None:
    return {};
  case GroupPlanError::GlobalConflict:
    return {"global-conflict",
            "The generated sing-box GLOBAL group already uses this name.\n"
            "组名与自动生成的 sing-box GLOBAL 组冲突。"};
  case GroupPlanError::ReservedName:
    return {"reserved-group-name",
            "The group name is reserved by the target client.\n"
            "组名与客户端内置策略名冲突。"};
  case GroupPlanError::UnsupportedType:
    return {"unsupported-group",
            "An unsupported policy group cannot be exported to this target.\n"
            "目标客户端不支持策略中的组类型。"};
  case GroupPlanError::MappingDisallowed:
    return {"mapping-disallowed",
            "This policy disallows the required group type mapping.\n"
            "此策略禁止目标客户端所需的策略组兼容映射。"};
  case GroupPlanError::ProbeLoss:
    return {"probe-loss",
            "The target cannot preserve the required group probe settings.\n"
            "目标客户端不能完整保留策略组的探测设置。"};
  case GroupPlanError::EndpointReference:
    return {"endpoint-reference",
            "Mellow cannot preserve references in endpoint groups.\n"
            "Mellow 端点组不支持引用策略组或内置动作。"};
  case GroupPlanError::RejectMember:
    return {"reject-member",
            "REJECT is not a selectable sing-box outbound.\n"
            "REJECT 不是可选择的 sing-box 出站。"};
  case GroupPlanError::DanglingReference:
    return {"dangling-reference",
            "Skipping unsupported groups would leave an invalid policy.\n"
            "跳过不支持的策略组后，策略将为空或含有无效引用。"};
  case GroupPlanError::RejectDestination:
    return {"reject-destination",
            "REJECT is not a sing-box route destination.\n"
            "REJECT 不是可引用的 sing-box 路由出站。"};
  }
  return {};
}

PolicyIssue applyPolicyDocument(const PolicyDocument &document,
                                const Settings &settings, ParsedSubRequest &request,
                                EffectiveSubPolicy &policy, PolicyResources &resources) {
  const auto &limits = document.requirements;
  const auto target = policy.contextFor(request, settings);
  const auto *options = document.targetFor(target.client.kind);
  if (options) {
    if (options->minimum_version && target.version < options->minimum_version)
      return {"minimum-version",
            "The requested client version is below the policy minimum.\n"
            "客户端版本低于策略要求的最低版本。"};
    policy.prefer_native = options->prefer_native;
    if (!options->health_url.empty()) {
      policy.output.provider_health_check_url = options->health_url;
      policy.provider_health_interval = options->health_interval;
    }
  }

  // Import discovery runs before subscription execution in force_max. Reject
  // those sources here, before the flow can enqueue a single import request.
  if (limits.deny_subscription_fetch &&
      (import_lines::hasMarker(request.url) ||
       (request.enable_insert.get(false) && import_lines::hasMarker(settings.insertUrls))))
    return {"subscription-fetch-denied",
            "Subscription imports are disabled by this policy.\n"
            "此策略禁止后端导入订阅来源。"};

  if (limits.deny_subscription_fetch && request.enable_insert.get(false) &&
      insertRequiresSubscriptionFetch(settings.insertUrls, target.client.parserMode()))
    return {"subscription-fetch-denied",
            "This policy disallows server-side subscription downloads.\n"
            "此策略禁止由后端下载订阅。"};

  if (limits.deny_subscription_fetch || settings.generatorMode) {
    // A base can use Inja's fetch callback. Keep private subscription inputs
    // out of both its request variables and the derived request._args.
    for (const char *key : {"url", "config", "profile_data", "provider_headers"})
      policy.template_arguments.request_params.erase(key);
  }
  const auto kind = target.client.kind;
  if (target.policy.target.nodelist &&
      (kind == TargetKind::Stash || kind == TargetKind::Mellow))
    return {"list-unsupported",
            "This policy target does not support list output.\n"
            "该策略目标不支持仅输出节点列表。"};
  policy.configured_rule_count = document.rules.size();
  if (target.client.simpleSubscription() || target.policy.target.nodelist) {
    if (!policy.groups)
      policy.groups = std::make_shared<const GroupPlan>(ProxyGroupConfigs{}, kind);
    policy.output.enable_rule_generator = false;
    return {};
  }

  if (options && !options->base.empty()) {
    // The selected base has already passed validateSelectedExternalBase.
    policy.base_template = options->base;
    resources.base_context = FetchContext::PublicRequest;
  }

  if (!policy.groups) {
    auto result = planDocumentGroups(policy.document, kind, target.version,
                                     settings.singBoxAddClashModes);
    if (result.error != GroupPlanError::None) {
      auto issue = groupPlanError(result.error);
      issue.group_index = result.group_index;
      issue.rule_index = result.rule_index;
      return issue;
    }
    policy.groups = std::move(result.groups);
  }

  policy.output.enable_rule_generator = !document.rules.empty();
  policy.output.overwrite_original_rules = false;
  if (!policy.rules && target.generateRules()) {
    const auto mode = ruleRefreshMode(kind, target.policy.target);
    policy.rules = std::make_shared<const RulePlan>(planRules(document, mode));
  }
  if (kind == TargetKind::Stash && policy.rules) {
    const auto &rules = policy.rules->entries;
    for (size_t i = 0; i < rules.size(); ++i) {
      const auto &rule = rules[i];
      if (rule.delivery == RulesetDelivery::NativeStashProvider &&
          stashProviderFormat(rule.type(), rule.source, rule.options) == StashFormat::Unsupported)
        return {"unsupported-rule-format",
                "Stash does not support this rule type and file format combination.\n"
                "Stash 不支持此规则类型和文件格式的组合。", std::nullopt, i};
    }
  }
  resources.ruleset_context = FetchContext::PublicRequest;
  return {};
}

} // namespace subscription
