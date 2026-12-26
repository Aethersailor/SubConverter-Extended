#ifndef SUBCONVERTER_CONVERSION_STAGES_H
#define SUBCONVERTER_CONVERSION_STAGES_H

#include <limits>
#include <optional>
#include "conversion_pipeline.h"
#include "conversion_request.h"
#include "policy/source_plan.h"

namespace subscription {

// Execution storage for one attempt. No script handle, live provider or
// downloaded rule belongs to the immutable policy or survives a replay.
struct ExecutionState {
  extra_settings exporter;
  std::optional<TargetPlan> target;
  bool user_provided_external_config = false;
  bool structured = false;
  std::vector<RulesetContent> ruleset_content;
  std::string resolved_base_content;
};

struct ConversionDependencyResolution {
  std::vector<AsyncConversionResourceRequest> *requests = nullptr;
  const AsyncConversionResourceBatchResult *resolved = nullptr;
};

const ResolvedConversionResource *resolveOrPlanDependency(
    ConversionDependencyResolution *resolution,
    AsyncConversionResourceRequest request);

std::string fetchContextName(FetchContext context);

std::string resolveRuleResources(
    const Settings &settings, const RulePlan &rules,
    FetchContext context,
    ExecutionState &plan, Response &response,
    ConversionDependencyResolution *resolution);

std::string resolveExternalRules(
    const Settings &settings, FetchContext context, const string_array &sources,
    ConversionResourceKind kind, string_array &destination,
    ConversionDependencyResolution *resolution);

struct ResolvedExternalConfigSelection {
  ExternalConfig config;
  std::shared_ptr<const GroupPlan> groups;
  std::shared_ptr<const RulePlan> rules;
  template_args template_arguments;
  FetchContext context = FetchContext::TrustedConfig;
  bool fallback = false;
};

struct SubscriptionNodeState {
  std::vector<Proxy> nodes;
  std::string subscription_info;
  std::unique_ptr<const SourceDeliveryPlan> pending_sources;
};

struct SubscriptionResolutionView {
  ResolvedSubscriptionLookup lookup;
  std::vector<UnresolvedSubscriptionSource> *missing = nullptr;
  const string_map *resolved_imports = nullptr;
  std::vector<UnresolvedImportSource> *missing_imports = nullptr;
  bool require_resolved = false;
};

using SubStageResponse = ConversionPipelineStepResult;

struct TargetGenerationState {
  std::string output;
  std::string managed_url;
  bool managed_url_from_profile_data = false;
  bool managed_url_used = false;
};

struct PendingUpload {
  std::string name;
  std::string path;
  bool write_manage_url = false;
};

struct ExternalConfigCandidate {
  std::string path;
  FetchContext context;
  bool fallback;
};

std::vector<ExternalConfigCandidate> externalConfigCandidates(
    const ParsedSubRequest &parsed, const Settings &settings);

bool hasEffectiveExternalConfig(const ExternalConfig &extconf,
                                const template_args &tpl_args,
                                const string_map &tpl_args_base,
                                const TargetDescriptor &target);

bool validateSelectedExternalBase(const ExternalConfig &extconf,
                                  const TargetDescriptor &target,
                                  bool nodelist,
                                  FetchContext context);

void prepareTargetTemplateArguments(
    const ParsedSubRequest &parsed, EffectiveSubPolicy &policy);

std::string buildExternalConfigFetchPlan(
    Response &response, const Settings &settings, ParsedSubRequest &parsed,
    EffectiveSubPolicy &policy, ExecutionState &plan,
    const ResolvedExternalConfigSelection *resolved_config = nullptr,
    ConversionDependencyResolution *dependency_resolution = nullptr);

SubStageResponse processSubscriptionNodes(
    Request &request, Response &response, const Settings &settings,
    ParsedSubRequest &parsed, EffectiveSubPolicy &policy,
    ExecutionState &execution, SubscriptionNodeState &state,
    const SubscriptionResolutionView *resolution = nullptr);

uint64_t forceMaxGenerationWorkingEstimate(
    const std::vector<Proxy> &nodes,
    const GroupPlan &group_plan,
    const std::vector<RulesetContent> &rulesets,
    const std::string *base_content, bool nodelist,
    uint64_t &included_group_bytes) noexcept;

SubStageResponse dispatchTargetGenerator(
    Request &request, Response &response, const Settings &settings,
    ParsedSubRequest &parsed, EffectiveSubPolicy &policy,
    ExecutionState &fetch_plan,
    SubscriptionNodeState &subscription, TargetGenerationState &generation,
    const std::string *resolved_base_content = nullptr,
    std::vector<PendingUpload> *deferred_uploads = nullptr,
    size_t max_output_bytes = std::numeric_limits<size_t>::max());

std::string assembleSubResponse(
    Request &request, Response &response, const Settings &settings,
    ParsedSubRequest &parsed, EffectiveSubPolicy &policy,
    ExecutionState &fetch_plan, TargetGenerationState &generation,
    size_t max_output_bytes = std::numeric_limits<size_t>::max());

} // namespace subscription

#endif
