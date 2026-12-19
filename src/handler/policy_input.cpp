#include "policy_input.h"

#include <algorithm>
#include <unordered_set>
#include <utility>

#include "handler/import_lines.h"
#include "handler/legacy_policy.h"
#include "policy/group_projection.h"
#include "policy/rule_plan.h"
#include "utils/bounded_output.h"
#include "utils/file.h"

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

ExternalConfigLoadResult parseExternalPolicy(const std::string &content,
                                             const Settings &settings,
                                             ExternalConfig &config) {
  if (content.empty())
    return {ExternalConfigLoadStatus::FetchFailed};
  if (content.size() > kMaxPolicyBytes)
    return {ExternalConfigLoadStatus::ParseFailed};

  // Structured documents bypass Inja, import expansion and the legacy
  // parsed-template cache. The ordinary fetch cache still applies.
  auto document = parsePolicyDocument(content, settings.maxAllowedRulesets);
  if (!document)
    return {ExternalConfigLoadStatus::ParseFailed};
  config.document = std::make_shared<const PolicyDocument>(std::move(*document));
  return {ExternalConfigLoadStatus::Success};
}

const PolicyTarget *policyTarget(const PolicyDocument &document, TargetKind kind) {
  if (kind == TargetKind::ClashR)
    kind = TargetKind::Clash;
  auto found = document.targets.find(kind);
  return found == document.targets.end() ? nullptr : &found->second;
}

static std::string planDocumentGroups(const Settings &settings,
                                      const TargetPlan &target,
                                      EffectiveSubPolicy &policy) {
  const auto &document = *policy.document;
  const auto kind = target.client.kind;
  const auto &limits = document.requirements;
  GroupAdjustments changes;
  std::unordered_set<std::string> skipped;
  std::vector<PlannedGroup> selected;
  selected.reserve(document.groups.size());
  for (const auto &[group, members] : document.groups) {
    if (kind == TargetKind::SingBox && settings.singBoxAddClashModes &&
        group.Name == "GLOBAL")
      return "The generated sing-box GLOBAL group already uses this name.\n"
             "组名与自动生成的 sing-box GLOBAL 组冲突。";
    const auto projection = projectGroup(kind, group.Type, target.version);
    if (projection.action == GroupAction::Skip || projection.action == GroupAction::Reject) {
      if (limits.reject_unsupported_groups)
        return "An unsupported policy group cannot be exported to this target.\n"
               "目标客户端不支持策略中的组类型。";
      skipped.insert(group.Name);
      continue;
    }
    if (projection.action == GroupAction::Mapped) {
      if (limits.reject_approximate)
        return "This policy disallows the required group type mapping.\n"
               "此策略禁止目标客户端所需的策略组兼容映射。";
      ++changes.mapped;
    }
    if (losesProbeOptions(kind, group)) {
      if (limits.reject_approximate)
        return "The target cannot preserve the required group probe settings.\n"
               "目标客户端不能完整保留策略组的探测设置。";
      ++changes.adjusted_probes;
    }
    for (const auto &member : members) {
      if (member.kind != SelectorKind::Literal)
        continue;
      if (kind == TargetKind::Mellow)
        return "Mellow cannot preserve references in endpoint groups.\n"
               "Mellow 端点组不支持引用策略组或内置动作。";
      if (kind == TargetKind::SingBox && member.literalValue() == "REJECT")
        return "REJECT is not a selectable sing-box outbound.\n"
               "REJECT 不是可选择的 sing-box 出站。";
    }
    selected.push_back({group, projection, members});
  }

  // A skipped group must not leave a dangling reference or silently turn a
  // rule into DIRECT. References were resolved to display names by the parser.
  if (!skipped.empty()) {
    bool dangling = selected.empty();
    for (const auto &group : selected)
      for (const auto &member : group.selectors)
        if (member.kind == SelectorKind::Literal && skipped.contains(member.original))
          dangling = true;
    for (const auto &rule : document.rules)
      if (skipped.contains(rule.group))
        dangling = true;
    if (dangling)
      return "Skipping unsupported groups would leave an invalid policy.\n"
             "跳过不支持的策略组后，策略将为空或含有无效引用。";
    changes.skipped = skipped.size();
  }
  policy.groups = std::make_shared<const GroupPlan>(
      policy.document, std::move(selected), changes);
  return {};
}

std::string applyPolicyDocument(const PolicyDocument &document,
                                const Settings &settings, ParsedSubRequest &request,
                                EffectiveSubPolicy &policy, PolicyResources &resources) {
  const auto &limits = document.requirements;
  const auto target = policy.planFor(request, settings);
  const auto *options = policyTarget(document, target.client.kind);
  if (options) {
    if (options->minimum_version && target.version < options->minimum_version)
      return "The requested client version is below the policy minimum.\n"
             "客户端版本低于策略要求的最低版本。";
    policy.prefer_native = options->prefer_native;
    if (!options->health_url.empty()) {
      policy.generator.provider_health_check_url = options->health_url;
      policy.provider_health_interval = options->health_interval;
    }
  }

  policy.deny_subscription_fetch = limits.deny_subscription_fetch;
  policy.reject_unsupported_nodes = limits.reject_unsupported_nodes;
  // Import discovery runs before subscription execution in force_max. Reject
  // those sources here, before the flow can enqueue a single import request.
  if (limits.deny_subscription_fetch &&
      (import_lines::hasMarker(request.url) ||
       (request.enable_insert.get(false) && import_lines::hasMarker(settings.insertUrls))))
    return "Subscription imports are disabled by this policy.\n"
           "此策略禁止后端导入订阅来源。";

  if (limits.deny_subscription_fetch) {
    // A base can use Inja's fetch callback. Keep private subscription inputs
    // out of both its request variables and the derived request._args.
    for (const char *key : {"url", "config", "profile_data", "provider_headers"})
      policy.template_arguments.request_params.erase(key);
  }
  const auto kind = target.client.kind;
  if (target.policy.target.nodelist &&
      (kind == TargetKind::Stash || kind == TargetKind::Mellow))
    return "This policy target does not support list output.\n"
           "该策略目标不支持仅输出节点列表。";
  policy.configured_rule_count = document.rules.size();
  if (target.client.simpleSubscription() || target.policy.target.nodelist) {
    if (!policy.groups)
      policy.groups = std::make_shared<const GroupPlan>(ProxyGroupConfigs{}, kind);
    policy.generator.enable_rule_generator = false;
    return {};
  }

  if (options && !options->base.empty()) {
    // The selected base has already passed validateSelectedExternalBase.
    policy.base_template = options->base;
    resources.base_context = FetchContext::PublicRequest;
  }

  if (!policy.groups) {
    auto error = planDocumentGroups(settings, target, policy);
    if (!error.empty())
      return error;
  }

  // A document owns its ordered lists. Missing rules do not opt a public
  // request into the operator's default rule sources.
  if (kind == TargetKind::SingBox &&
      std::any_of(document.rules.begin(), document.rules.end(),
                  [](const PolicyRule &rule) { return rule.group == "REJECT"; }))
    return "REJECT is not a sing-box route destination.\n"
           "REJECT 不是可引用的 sing-box 路由出站。";
  policy.generator.enable_rule_generator = !document.rules.empty();
  policy.generator.overwrite_original_rules = false;
  if (!policy.rules && target.generateRules()) {
    const auto mode = ruleRefreshMode(kind, target.policy.target);
    policy.rules = std::make_shared<const RulePlan>(planRules(document.rules, mode));
  }
  resources.ruleset_context = FetchContext::PublicRequest;
  return {};
}

} // namespace subscription
