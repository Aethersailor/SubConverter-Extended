#include "subscription_flow.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <exception>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <utility>

#include "conversion_stages.h"
#include "handler/legacy_policy.h"
#include "handler/webget.h"
#include "policy/document.h"
#include "policy/rule_plan.h"
#include "import_lines.h"
#include "runtime/runtime_coordinator.h"
#include "script/script_quickjs.h"
#include "utils/bounded_output.h"
#include "utils/defer.h"
#include "utils/logger.h"
#include "utils/redact.h"
#include "utils/regexp.h"
#include "utils/resource_control.h"
#include "utils/stl_extra.h"
#include "utils/string.h"

namespace subscription {
namespace {

class ForceMaxFlowState
    : public std::enable_shared_from_this<ForceMaxFlowState> {
public:
  ForceMaxFlowState(
      Request request, std::shared_ptr<const PreparedSubRequest> prepared,
      bool track_statistics, bool record_direct_statistics,
      ForceMaxFlowCompletion completion, OwnerAdmissionLease admission)
      : request_(std::move(request)), prepared_(std::move(prepared)),
        settings_(prepared_->settings),
        track_statistics_(track_statistics),
        record_direct_statistics_(record_direct_statistics),
        completion_(std::move(completion)),
        working_admission_(std::move(admission)) {
    const ResourceControlSnapshot resources = resourceControlSnapshot();
    const uint64_t maximum_download =
        settings_ && settings_->maxAllowedDownloadSize > 0
            ? static_cast<uint64_t>(settings_->maxAllowedDownloadSize)
            : 0;
    working_reservation_bytes_ = forceMaxOwnerWorkingReservation(
        resources.calculated_force_max_budget,
        request_.context ? request_.context->estimatedBytes() : 0,
        maximum_download);
    working_limit_bytes_ = resources.calculated_force_max_budget.owner_active_bytes;
    working_source_charge_bytes_ = working_reservation_bytes_;
  }

  bool start() {
    return startAttempt();
  }

private:
  struct AttemptCandidate {
    Response response;
    std::string body;
    uint64_t rule_conversions = 0;
    std::vector<PendingUpload> uploads;
  };

  bool startAttempt() {
    const uint64_t terminal_before =
        terminal_deliveries_.load(std::memory_order_acquire);
    ComputeExecutor *executor = globalComputeExecutor();
    if (!executor || !settings_ || !request_.context)
      return false;
    const ResourceControlSnapshot resources = resourceControlSnapshot();
    const ForceMaxBudget &budget =
        resources.calculated_force_max_budget;
    const RuntimeCoordinatorSnapshot coordinator =
        runtimeCoordinatorSnapshot();
    if (resources.effective_mode != "force_max" || !budget.valid ||
        !coordinator.force_max || !coordinator.prepared ||
        !coordinator.ready || coordinator.stopping ||
        coordinator.generation == 0)
      return false;
    const uint64_t flows = std::max<uint64_t>(1, budget.active_flows);
    const ConversionFlowBudget flow_budget{
        std::max<uint64_t>(8, budget.flow_queue_entries / flows),
        std::max<uint64_t>(UINT64_C(64) * 1024,
                           budget.flow_queue_bytes / flows)};
    try {
      auto self = shared_from_this();
      flow_ = ConversionFlow::create(
          *executor, flow_budget, settings_, request_.context,
          [self](ConversionFlowTerminal terminal) mutable {
            self->terminal(std::move(terminal));
          });
      if (!flow_)
        return terminal_deliveries_.load(std::memory_order_acquire) !=
               terminal_before;
      // Once a flow exists it owns terminal delivery. start() may return false
      // after a synchronous scheduler rejection, but that rejection already
      // invokes terminal(); reporting false to the caller would publish a
      // second completion for the same request.
      (void)flow_->start(
          [self](ConversionFlow &flow) { self->parse(flow); });
      return true;
    } catch (...) {
      flow_.reset();
      return terminal_deliveries_.load(std::memory_order_acquire) !=
             terminal_before;
    }
  }

  void resetAttemptState() {
    parsed_.reset();
    policy_.reset();
    fetch_plan_.reset();
    subscription_.reset();
    generation_.reset();
    response_ = {};
    rule_stats_ = {};
    template_local_base_.clear();
    config_candidates_.clear();
    config_candidate_index_ = 0;
    selected_config_.reset();
    missing_subscriptions_.clear();
    resolved_keys_.clear();
    resolved_subscriptions_ = {};
    resolved_dependencies_ = {};
    planned_imports_.clear();
    missing_imports_.clear();
    resolved_imports_.clear();
    import_resolution_rounds_ = 0;
    resolved_base_content_.clear();
    working_source_charge_bytes_ = forceMaxOwnerWaitReservation(
        request_.context->estimatedBytes()) + first_failure_charge_bytes_;
    (void)working_admission_.resize(working_source_charge_bytes_);
    working_reservation_bytes_ = working_source_charge_bytes_;
    generation_structure_charge_bytes_ = 0;
    pending_source_bytes_ = 0;
    external_config_charge_bytes_ = 0;
    pending_uploads_.clear();
    upload_index_ = 0;
    upload_failed_ = false;
    selected_body_.clear();
    quickjs_stage_ = {};
    quickjs_body_.clear();
    quickjs_generated_ = false;
    working_capacity_exceeded_ = false;
    finalized_ = false;
  }

  void failOrCancel(ConversionFlow &flow,
                    std::exception_ptr error) noexcept {
    if (!error) {
      (void)flow.fail({});
      return;
    }
    try {
      std::rethrow_exception(error);
    } catch (const BoundedOutputExceeded &) {
      working_capacity_exceeded_ = true;
      finishWorkingCapacity(flow);
      return;
    } catch (const SchedulerSubmitError &submit_error) {
      if (submit_error.status() == SchedulerSubmitStatus::Deadline) {
        flow.requestCancellation(RequestCancellationReason::Deadline);
        return;
      }
      if (submit_error.status() == SchedulerSubmitStatus::Stopping) {
        flow.requestCancellation(RequestCancellationReason::Shutdown);
        return;
      }
      if (submit_error.status() == SchedulerSubmitStatus::Cancelled) {
        RequestCancellationReason reason =
            request_.context->cancellationToken().reason();
        if (reason == RequestCancellationReason::None)
          reason = RequestCancellationReason::ClientDisconnected;
        flow.requestCancellation(reason);
        return;
      }
    } catch (...) {
    }
    (void)flow.fail(std::move(error));
  }

  bool handleAsyncFetchTerminal(ConversionFlow &flow,
                                AsyncFetchFailure failure) {
    switch (failure) {
    case AsyncFetchFailure::Capacity:
      working_capacity_exceeded_ = true;
      finishWorkingCapacity(flow);
      return true;
    case AsyncFetchFailure::Deadline:
      flow.requestCancellation(RequestCancellationReason::Deadline);
      return true;
    case AsyncFetchFailure::Shutdown:
      flow.requestCancellation(RequestCancellationReason::Shutdown);
      return true;
    case AsyncFetchFailure::Cancelled: {
      RequestCancellationReason reason =
          request_.context->cancellationToken().reason();
      if (reason == RequestCancellationReason::None)
        reason = RequestCancellationReason::ClientDisconnected;
      flow.requestCancellation(reason);
      return true;
    }
    case AsyncFetchFailure::None:
    case AsyncFetchFailure::SizeLimit:
    case AsyncFetchFailure::Dns:
    case AsyncFetchFailure::Tls:
    case AsyncFetchFailure::Proxy:
    case AsyncFetchFailure::Transport:
      return false;
    }
    return false;
  }

  bool handleExternalConfigTerminal(ConversionFlow &flow,
                                    ExternalConfigLoadStatus status) {
    switch (status) {
    case ExternalConfigLoadStatus::ResourceLimitExceeded:
      working_capacity_exceeded_ = true;
      finishWorkingCapacity(flow);
      return true;
    case ExternalConfigLoadStatus::Deadline:
      flow.requestCancellation(RequestCancellationReason::Deadline);
      return true;
    case ExternalConfigLoadStatus::Shutdown:
      flow.requestCancellation(RequestCancellationReason::Shutdown);
      return true;
    case ExternalConfigLoadStatus::Cancelled: {
      RequestCancellationReason reason =
          request_.context->cancellationToken().reason();
      if (reason == RequestCancellationReason::None)
        reason = RequestCancellationReason::ClientDisconnected;
      flow.requestCancellation(reason);
      return true;
    }
    case ExternalConfigLoadStatus::Success:
    case ExternalConfigLoadStatus::FetchFailed:
    case ExternalConfigLoadStatus::RenderFailed:
    case ExternalConfigLoadStatus::ParseFailed:
    case ExternalConfigLoadStatus::ImportFailed:
      return false;
    }
    return false;
  }

  bool handleTemplateTerminal(ConversionFlow &flow,
                              AsyncTemplateStatus status) {
    switch (status) {
    case AsyncTemplateStatus::ResourceLimitExceeded:
      working_capacity_exceeded_ = true;
      finishWorkingCapacity(flow);
      return true;
    case AsyncTemplateStatus::Deadline:
      flow.requestCancellation(RequestCancellationReason::Deadline);
      return true;
    case AsyncTemplateStatus::Shutdown:
      flow.requestCancellation(RequestCancellationReason::Shutdown);
      return true;
    case AsyncTemplateStatus::Cancelled: {
      RequestCancellationReason reason =
          request_.context->cancellationToken().reason();
      if (reason == RequestCancellationReason::None)
        reason = RequestCancellationReason::ClientDisconnected;
      flow.requestCancellation(reason);
      return true;
    }
    case AsyncTemplateStatus::Success:
    case AsyncTemplateStatus::FetchFailed:
    case AsyncTemplateStatus::RenderFailed:
      return false;
    }
    return false;
  }

  bool planImportSource(ConversionFlow &flow, std::string_view path,
                        FetchContext context) {
    if (path.empty()) {
      response_.status_code = 400;
      finishRawBody(flow, "Invalid request: missing subscription import path.\n"
                          "无效请求：订阅导入路径不能为空。");
      return false;
    }
    if (std::any_of(planned_imports_.begin(), planned_imports_.end(),
                    [&](const UnresolvedImportSource &source) {
                      return source.path == path && source.context == context;
                    }))
      return true;
    if (settings_->maxAllowedRulesets != 0 &&
        planned_imports_.size() >= settings_->maxAllowedRulesets) {
      response_.status_code = 400;
      finishRawBody(flow,
                    "Invalid request: subscription import fan-out exceeds "
                    "the configured resource limit.\n"
                    "无效请求：订阅导入扇出数量超过配置的资源限制。");
      return false;
    }
    planned_imports_.push_back({std::string(path), context});
    return true;
  }

  bool collectImportSources(ConversionFlow &flow, const std::string &value,
                            FetchContext context) {
    if (!import_lines::hasMarker(value))
      return true;
    for (const auto item : split(value, '|')) {
      const auto path = import_lines::path(item);
      if (path && !planImportSource(flow, *path, context))
        return false;
    }
    return true;
  }

  bool planRequestImports(
      ConversionFlow &flow,
      std::vector<AsyncConversionResourceRequest> &requests) {
    planned_imports_.clear();
    if (!collectImportSources(flow, parsed_->url, FetchContext::PublicRequest))
      return false;
    if (parsed_->enable_insert.get(false) &&
        !collectImportSources(flow, settings_->insertUrls,
                              FetchContext::TrustedConfig))
      return false;
    appendImportRequests(requests, planned_imports_);
    return true;
  }

  void appendImportRequests(
      std::vector<AsyncConversionResourceRequest> &requests,
      const std::vector<UnresolvedImportSource> &sources) const {
    if (sources.empty())
      return;
    const ProxyPolicy proxy =
        parseProxy(settings_->proxyConfig, settings_->proxyBypass);
    requests.reserve(requests.size() + sources.size());
    for (size_t index = 0; index < sources.size(); ++index) {
      AsyncConversionResourceRequest request;
      request.kind = ConversionResourceKind::SubscriptionImport;
      request.source_index = index;
      request.url = sources[index].path;
      request.proxy = proxy;
      request.cache_ttl = static_cast<unsigned int>(
          std::max(0, settings_->cacheConfig));
      request.context = sources[index].context;
      requests.emplace_back(std::move(request));
    }
  }

  bool collectResolvedImports(
      const AsyncConversionResourceBatchResult &result,
      const std::vector<UnresolvedImportSource> &sources,
      std::string &error) {
    for (const ResolvedConversionResource &resource : result.resources) {
      if (resource.kind != ConversionResourceKind::SubscriptionImport ||
          resource.source_index >= sources.size())
        continue;
      const UnresolvedImportSource &source =
          sources[resource.source_index];
      if (!resource.payload ||
          resource.failure != AsyncFetchFailure::None ||
          resource.payload->content.empty()) {
        error = "Invalid request: an imported subscription source could not "
                "be resolved.\n"
                "无效请求：无法解析导入的订阅来源。";
        return false;
      }
      resolved_imports_[resolvedImportKey(source.path, source.context)] =
          resource.payload->content;
    }
    for (const UnresolvedImportSource &source : sources) {
      if (resolved_imports_.find(
              resolvedImportKey(source.path, source.context)) ==
          resolved_imports_.end()) {
        error = "Invalid request: an imported subscription source was not "
                "returned by the bounded resolver.\n"
                "无效请求：有导入的订阅来源未由有界解析器返回。";
        return false;
      }
    }
    return true;
  }

  void resolveMissingImports(ConversionFlow &flow) {
    const size_t scan_from = planned_imports_.size();
    for (const auto &source : missing_imports_)
      if (!planImportSource(flow, source.path, source.context))
        return;
    missing_imports_.clear();
    // Only a late discovery can leave partially parsed nodes and providers.
    if (!rebuildPolicy(flow))
      return;
    resolveImportBatch(flow, scan_from);
  }

  void resolveImportBatch(ConversionFlow &flow, size_t scan_from) {
    if (++import_resolution_rounds_ > import_lines::maxNestedDepth) {
      response_.status_code = 400;
      finishRawBody(flow,
                    "Invalid request: nested subscription imports exceed "
                    "the supported resolution depth.\n"
                    "无效请求：订阅导入嵌套超过支持的解析深度。");
      return;
    }
    std::vector<UnresolvedImportSource> sources(
        planned_imports_.begin() + scan_from, planned_imports_.end());
    std::vector<AsyncConversionResourceRequest> requests;
    appendImportRequests(requests, sources);
    auto self = shared_from_this();
    if (!resolveConversionResourcesOnFlow(
            flow, std::move(requests), settings_, request_.context,
            [self, scan_from, sources = std::move(sources)](
                ConversionFlow &resumed,
                AsyncConversionResourceBatchResult result) mutable {
              if (self->handleAsyncFetchTerminal(
                      resumed, result.terminal_failure))
                return;
              for (const ResolvedConversionResource &resource :
                   result.resources) {
                if (self->handleAsyncFetchTerminal(resumed,
                                                   resource.failure))
                  return;
              }
              if (!self->chargeResolvedResources(result)) {
                self->finishWorkingCapacity(resumed);
                return;
              }
              std::string error;
              if (!self->collectResolvedImports(result, sources, error)) {
                self->response_.status_code = 400;
                self->finishRawBody(resumed, std::move(error));
                return;
              }
              self->ensureImportClosure(resumed, scan_from);
            }))
      throw std::runtime_error("failed to resolve subscription imports");
  }

  void ensureImportClosure(ConversionFlow &flow, size_t scan_from = 0) {
    // collectResolvedImports validated this batch. Appending its children can
    // reallocate planned_imports_, so retain only the context and map view.
    const size_t batch_end = planned_imports_.size();
    for (size_t index = scan_from; index < batch_end; ++index) {
      const auto context = planned_imports_[index].context;
      const auto key = resolvedImportKey(planned_imports_[index].path, context);
      import_lines::Lines lines(resolved_imports_.at(key), true);
      while (const auto line = lines.next()) {
        const auto path = import_lines::path(*line);
        if (path && !planImportSource(flow, *path, context))
          return;
      }
    }
    if (batch_end < planned_imports_.size()) {
      resolveImportBatch(flow, batch_end);
      return;
    }
    beginSubscriptionPlanning(flow);
  }

  void releaseResolvedDependencyPayloads() {
    resolved_dependencies_ = {};
  }

  uint64_t remainingWorkingBytes() const noexcept {
    return working_limit_bytes_ > working_source_charge_bytes_
               ? working_limit_bytes_ -
                     working_source_charge_bytes_
               : 0;
  }

  size_t remainingWorkingSizeBytes() const noexcept {
    return static_cast<size_t>(std::min<uint64_t>(
        remainingWorkingBytes(), std::numeric_limits<size_t>::max()));
  }

  size_t remainingOutputBytes() const noexcept {
    // BoundedOutputSink uses an allocator-capped staging string and preserves
    // the existing std::string generator API with one final copy. Give each
    // side half of the remaining request envelope so both buffers can coexist
    // during that ABI conversion without exceeding the reservation.
    return remainingWorkingSizeBytes() / 2;
  }

  bool prepareGenerationWorkingBudget() noexcept {
    if (generation_structure_charge_bytes_ != 0)
      return true;
    const std::string *base =
        fetch_plan_ && fetch_plan_->target->base.required
            ? &resolved_base_content_
            : nullptr;
    uint64_t included_group_bytes = 0;
    const uint64_t gross = forceMaxGenerationWorkingEstimate(
        subscription_->nodes, *policy_->groups,
        fetch_plan_->ruleset_content, base, policy_->view().target.nodelist,
        included_group_bytes);
    if (gross == UINT64_MAX) {
      working_capacity_exceeded_ = true;
      return false;
    }
    // preparePlan has charged the retained input. Split the remaining space
    // between new generator allocations and output. The input is neither a
    // new allocation nor an output buffer, even for a very large group.
    const auto prepaid = std::min(included_group_bytes, external_config_charge_bytes_);
    const uint64_t estimate = gross - prepaid;
    const uint64_t structural_partition = remainingWorkingBytes() / 2;
    uint64_t script_native_limit = 0;
    bool group_script = false;
    if (policy_->view().target.nodes.authorized) {
      for (const ProxyGroupConfig &group : policy_->groups->configs()) {
        if (std::any_of(group.Proxies.begin(), group.Proxies.end(),
                        [](const std::string &rule) {
                          return startsWith(rule, "script:");
                        })) {
          group_script = true;
          break;
        }
      }
    }
    if (group_script && estimate < structural_partition) {
      const ResourceControlSnapshot resources = resourceControlSnapshot();
      script_native_limit = std::min<uint64_t>(
          resources.calculated_force_max_budget
              .quickjs_heap_bytes_per_worker,
          structural_partition - estimate);
    }
    if (estimate > structural_partition ||
        (group_script && script_native_limit == 0)) {
      working_capacity_exceeded_ = true;
      return false;
    }
    uint64_t persistent = forceMaxOwnerWaitReservation(request_.context->estimatedBytes());
    auto retain = [&](uint64_t bytes) {
      if (bytes > working_limit_bytes_ || persistent > working_limit_bytes_ - bytes)
        return false;
      persistent += bytes;
      return true;
    };
    if (!retain(first_failure_charge_bytes_) ||
        !retain(external_config_charge_bytes_) ||
        (parsed_->explain.policy_outcomes &&
         !retain(parsed_->explain.policy_outcomes->inputBytes())) ||
        !retain(fetch_plan_->resolved_base_content.capacity()) ||
        !retain(estimate)) return false;
    for (const auto &[key, content] : resolved_imports_) {
      if (!retain(key.capacity()) || !retain(content.capacity())) return false;
    }
    // Parser staging and fetched payloads have been released. Replace their
    // transient estimates with the retained graph and generation allowance.
    if (!working_admission_.resize(persistent)) return false;
    working_source_charge_bytes_ = working_reservation_bytes_ = persistent;
    fetch_plan_->exporter.force_max_group_script_limited = group_script;
    fetch_plan_->exporter.force_max_group_script_remaining_bytes =
        static_cast<size_t>(std::min<uint64_t>(
            script_native_limit, std::numeric_limits<size_t>::max()));
    generation_structure_charge_bytes_ = estimate;
    return true;
  }

  bool chargeWorkingBytes(uint64_t bytes,
                          uint64_t expansion = 1) noexcept {
    uint64_t charge = 0;
    if ((bytes != 0 && expansion > UINT64_MAX / bytes) ||
        (charge = bytes * expansion) > remainingWorkingBytes() ||
        !working_admission_.resize(working_source_charge_bytes_ + charge)) {
      working_capacity_exceeded_ = true;
      return false;
    }
    working_source_charge_bytes_ += charge;
    working_reservation_bytes_ = working_source_charge_bytes_;
    return true;
  }

  void finishWorkingCapacity(ConversionFlow &flow) {
    if (request_.context)
      request_.context->suggestFailure(
          RequestFailureAttribution::Capacity);
    response_.status_code = 503;
    response_.content_type = "text/plain; charset=utf-8";
    response_.headers = {{"Cache-Control", "private, no-store"},
                         {"Retry-After", "1"}};
    finishRawBody(
        flow,
        "Service temporarily unavailable: conversion working set exceeds "
        "the reserved memory envelope.\n"
        "服务暂时不可用：转换工作集超出已预留的内存包络。\n");
  }

  bool chargeResolvedResources(
      const AsyncConversionResourceBatchResult &result) noexcept {
    for (const ResolvedConversionResource &resource : result.resources) {
      if (resource.payload &&
          !chargeWorkingBytes(resource.payload->content.size(), 4))
        return false;
    }
    return true;
  }

  bool chargeResolvedSubscriptions(
      const AsyncSubscriptionBatchResult &result) noexcept {
    for (const AsyncSubscriptionSlot &slot : result.slots) {
      if (slot.payload &&
          !chargeWorkingBytes(slot.payload->content.size(), 4))
        return false;
    }
    return true;
  }

  SubStageResponse processSources(const Settings &settings,
                                  const SubscriptionResolutionView &resolution) {
    auto result = processSubscriptionNodes(request_, response_, settings, *parsed_,
                                           *policy_, *fetch_plan_, *subscription_, &resolution);
    // A plan is retained only across a real wait. Return its reservation
    // before measuring the space available to the generator.
    if (subscription_->pending_sources) {
      if (!pending_source_bytes_) {
        pending_source_bytes_ = subscription_->pending_sources->retainedBytes();
        if (!chargeWorkingBytes(pending_source_bytes_))
          throw BoundedOutputExceeded();
      }
    } else if (pending_source_bytes_) {
      working_source_charge_bytes_ -= pending_source_bytes_;
      pending_source_bytes_ = 0;
      (void)working_admission_.resize(working_source_charge_bytes_);
      working_reservation_bytes_ = working_source_charge_bytes_;
    }
    return result;
  }

  bool requiresQuickJsLane() const {
#ifdef NO_JS_RUNTIME
    return false;
#else
    // A capacity rejection can reach retry diagnostics before target
    // compilation. No script-bearing stage has run at that point.
    if (!parsed_ || !policy_ || !fetch_plan_ || !fetch_plan_->target)
      return false;
    const auto &target = *fetch_plan_->target;
    if (target.transforms.requiresScriptLane())
      return true;
    if (target.transforms.nodes.authorized && policy_->groups) {
      for (const ProxyGroupConfig &group : policy_->groups->configs())
        if (std::any_of(group.Proxies.begin(), group.Proxies.end(),
                        [](const std::string &rule) {
                          return startsWith(regTrim(rule), "script:");
                        }))
          return true;
      if (parsed_->url.find("script:") != std::string::npos ||
          (parsed_->enable_insert.get(false) &&
           settings_->insertUrls.find("script:") != std::string::npos))
        return true;
      for (const auto &[_, content] : resolved_imports_)
        if (content.find("script:") != std::string::npos)
          return true;
    }
    return false;
#endif
  }

#ifndef NO_JS_RUNTIME
  void executeQuickJsPass(qjs::Context &context) {
    ScopedBoundedOutputReservation memory([this](uint64_t bytes) {
      return chargeWorkingBytes(bytes);
    });
    Settings lane_settings = *settings_;
    SettingsSnapshot lane_snapshot =
        std::make_shared<const Settings>(std::move(lane_settings));
    ScopedSettingsView lane_view(lane_snapshot);
    auto &generator = fetch_plan_->exporter;
    generator.js_runtime = nullptr;
    generator.js_context = &context;
    defer(generator.js_context = nullptr;)
    try {
      missing_subscriptions_.clear();
      missing_imports_.clear();
      SubscriptionResolutionView resolution;
      // Script links can compute their source URL dynamically. Execute the
      // whole script-bearing parse/generate transaction once on this bounded
      // lane; any synchronous source wait is isolated here and never occupies
      // a main compute worker. Re-entering the lane would replay arbitrary
      // script side effects, so this pass is deliberately non-resumable.
      resolution.require_resolved = false;
      resolution.missing = nullptr;
      resolution.resolved_imports = &resolved_imports_;
      resolution.missing_imports = &missing_imports_;
      quickjs_stage_ = processSources(*lane_snapshot, resolution);
      quickjs_generated_ = false;
      if (!missing_imports_.empty() || quickjs_stage_.complete)
        return;
      pending_uploads_.clear();
      if (!prepareGenerationWorkingBudget()) {
        quickjs_capacity_exceeded_ = true;
        return;
      }
      quickjs_stage_ = dispatchTargetGenerator(
          request_, response_, *lane_snapshot, *parsed_, *policy_,
          *fetch_plan_, *subscription_, *generation_,
          !fetch_plan_->target->base.required ? nullptr : &resolved_base_content_,
          &pending_uploads_, remainingOutputBytes());
      if (!quickjs_stage_.complete) {
        quickjs_body_ = assembleSubResponse(
            request_, response_, *lane_snapshot, *parsed_, *policy_,
            *fetch_plan_, *generation_, remainingOutputBytes());
        quickjs_generated_ = true;
      }
    } catch (const BoundedOutputExceeded &) {
      quickjs_capacity_exceeded_ = true;
    }
  }

  void startQuickJsPass(ConversionFlow &flow) {
    QuickJsLane *lane = globalQuickJsLane();
    if (!lane)
      throw std::runtime_error("force max QuickJS lane unavailable");
    QuickJsTaskOptions options;
    options.bytes = request_.context->estimatedBytes();
    options.deadline = request_.context->deadline();
    options.settings = settings_;
    options.request_context = request_.context;
    quickjs_stage_ = {};
    quickjs_body_.clear();
    quickjs_generated_ = false;
    quickjs_capacity_exceeded_ = false;
    auto self = shared_from_this();
    if (!runQuickJsOnFlow(
            flow, *lane, std::move(options),
            [self](qjs::Context &context) {
              self->executeQuickJsPass(context);
            },
            [self](ConversionFlow &resumed, QuickJsTaskResult result) {
              self->quickJsPassReady(resumed, result);
            }))
      throw std::runtime_error("failed to submit force max QuickJS pass");
  }

  void quickJsPassReady(ConversionFlow &flow, QuickJsTaskResult result) {
    if (result.status != QuickJsTaskStatus::Success) {
      if (result.status == QuickJsTaskStatus::Capacity) {
        working_capacity_exceeded_ = true;
        finishWorkingCapacity(flow);
        return;
      }
      if (result.status == QuickJsTaskStatus::Cancelled ||
          result.status == QuickJsTaskStatus::Deadline ||
          result.status == QuickJsTaskStatus::Shutdown) {
        flow.requestCancellation(
            result.status == QuickJsTaskStatus::Deadline
                ? RequestCancellationReason::Deadline
                : (result.status == QuickJsTaskStatus::Shutdown
                       ? RequestCancellationReason::Shutdown
                       : RequestCancellationReason::ClientDisconnected));
        return;
      }
      throw std::runtime_error("force max QuickJS pass failed");
    }
    if (quickjs_capacity_exceeded_) {
      working_capacity_exceeded_ = true;
      finishWorkingCapacity(flow);
      return;
    }
    if (!missing_imports_.empty())
      throw std::runtime_error(
          "QuickJS transaction discovered an unresolved import");
    if (quickjs_stage_.complete) {
      finishRawBody(flow, std::move(quickjs_stage_.body));
      return;
    }
    if (!quickjs_generated_)
      throw std::runtime_error("force max QuickJS pass made no progress");
    if (flow.snapshot().phase != ConversionFlowPhase::Parsing &&
        !flow.setPhase(ConversionFlowPhase::Parsing))
      throw std::runtime_error("failed to enter QuickJS parse phase");
    if (!flow.setPhase(ConversionFlowPhase::Generating))
      throw std::runtime_error("failed to enter QuickJS generation phase");
    finishGeneratedBody(flow, std::move(quickjs_body_));
  }
#endif

  void parse(ConversionFlow &flow) {
    try {
      parsed_ = std::make_unique<ParsedSubRequest>();
      policy_ = std::make_unique<EffectiveSubPolicy>();
      fetch_plan_ = std::make_unique<ExecutionState>();
      fetch_plan_->exporter.rule_stats = track_statistics_ ? &rule_stats_ : nullptr;
      subscription_ = std::make_unique<SubscriptionNodeState>();
      generation_ = std::make_unique<TargetGenerationState>();
      response_ = {};
      {
        RequestStageTimer timer(request_.context, RequestStage::Parse);
        std::string error = prepareConversionRequest(
            request_, response_, *settings_, *parsed_, *policy_);
        if (!error.empty()) {
          finishRawBody(flow, std::move(error));
          return;
        }
      }
      template_local_base_ =
          policy_->template_arguments.local_vars;
      config_candidates_ = externalConfigCandidates(*parsed_, *settings_);
      config_candidate_index_ = 0;
      if (config_candidates_.empty()) {
        failExternalConfig(flow);
        return;
      }
      if (!flow.setPhase(
              ConversionFlowPhase::FetchingExternalConfig)) {
        throw std::runtime_error("failed to enter external config phase");
      }
      loadNextConfig(flow);
    } catch (...) {
      failOrCancel(flow, std::current_exception());
    }
  }

  void loadNextConfig(ConversionFlow &flow) {
    if (config_candidate_index_ >= config_candidates_.size()) {
      failExternalConfig(flow);
      return;
    }
    const ExternalConfigCandidate candidate =
        config_candidates_[config_candidate_index_++];
    template_args arguments = policy_->template_arguments;
    arguments.local_vars = template_local_base_;
    writeLog(candidate.fallback ? LOG_LEVEL_WARNING : LOG_LEVEL_INFO,
             candidate.fallback
                 ? "用户外部配置失败，显式尝试默认外部配置：" +
                       summarizeUrlForLog(candidate.path)
                 : "正在异步加载外部配置：" +
                       summarizeUrlForLog(candidate.path));
    auto self = shared_from_this();
    const bool started = resolveExternalConfigOnFlow(
        flow, candidate.path, candidate.context, settings_,
        request_.context, std::move(arguments),
        [self, candidate](ConversionFlow &resumed,
                          AsyncExternalConfigResult result) mutable {
          self->externalConfigReady(resumed, candidate,
                                    std::move(result));
        }, std::max<uint64_t>(1, remainingWorkingBytes() / 4), parsed_->dialect);
    if (!started)
      throw std::runtime_error("failed to start external config fetch");
  }

  void externalConfigReady(ConversionFlow &flow,
                           const ExternalConfigCandidate &candidate,
                           AsyncExternalConfigResult result) {
    try {
      if (handleExternalConfigTerminal(flow, result.status))
        return;
      const bool loaded =
          result.status == ExternalConfigLoadStatus::Success;
      const bool effective =
          loaded && hasEffectiveExternalConfig(
                        result.config, result.template_arguments,
                        template_local_base_, *parsed_->target_descriptor);
      const bool base_valid =
          effective && validateSelectedExternalBase(
                           result.config, *parsed_->target_descriptor,
                           policy_->view().target.nodelist,
                           candidate.context);
      if (!loaded || !effective || !base_valid) {
        writeLog(LOG_LEVEL_WARNING,
                 "异步外部配置不可用，继续候选：status=" +
                     std::to_string(static_cast<int>(result.status)) +
                     " effective=" +
                     std::string(effective ? "true" : "false") +
                     " base_valid=" +
                     std::string(base_valid ? "true" : "false"));
        loadNextConfig(flow);
        return;
      }
      if (!chargeWorkingBytes(result.working_source_bytes, 4)) {
        finishWorkingCapacity(flow);
        return;
      }
      external_config_charge_bytes_ += result.working_source_bytes * 4;
      if (result.config.document) {
        const auto retained = result.config.document->retainedBytes();
        if (!chargeWorkingBytes(retained)) {
          finishWorkingCapacity(flow);
          return;
        }
        external_config_charge_bytes_ += retained;
      }
      selected_config_.emplace();
      selected_config_->config = std::move(result.config);
      selected_config_->template_arguments =
          std::move(result.template_arguments);
      selected_config_->context = candidate.context;
      selected_config_->fallback = candidate.fallback;
      preparePlan(flow);
    } catch (...) {
      failOrCancel(flow, std::current_exception());
    }
  }

  void failExternalConfig(ConversionFlow &flow) {
    response_.status_code = parsed_ && !parsed_->external_config.empty()
                                ? 400
                                : 500;
    response_.content_type = "text/plain; charset=utf-8";
    response_.headers["Cache-Control"] = "private, no-store";
    finishRawBody(
        flow,
        response_.status_code == 400
            ? "Invalid request: selected external configuration could not "
              "be loaded or applied.\n"
              "无效请求：无法加载或应用用户选择的外部配置。"
            : "Server configuration error: default external configuration "
              "could not be loaded or applied.\n"
              "服务器配置错误：无法加载或应用默认外部配置。");
  }

  void preparePlan(ConversionFlow &flow) {
    try {
      // The document holds group IDs, but binding many short references can
      // expand one long display name into a much larger rule plan. Admit
      // those copies and the entry arrays before building either plan.
      const auto &config = selected_config_->config;
      const auto target = policy_->contextFor(*parsed_, *settings_);
      uint64_t reservation = sizeof(GroupPlan);
      if (config.document) {
        if (target.fullConfig()) {
          reservation += config.document->groups.size() * sizeof(PlannedGroup);
          reservation += RulePlan::minimumDocumentBytes(*config.document);
        }
      } else {
        const LegacyPolicyAdapter adapter{*settings_, *parsed_, *policy_};
        reservation = GroupPlan::minimumLegacyBytes(adapter.selectedGroups(config),
                                                      target.client.kind);
        if (config.enable_rule_generator && target.fullConfig())
          reservation += RulePlan::minimumLegacyBytes(adapter.selectedRules(config));
      }
      if (!chargeWorkingBytes(reservation)) {
        finishWorkingCapacity(flow);
        return;
      }

      std::vector<AsyncConversionResourceRequest> requests;
      ConversionDependencyResolution planning;
      planning.requests = &requests;
      {
        RequestStageTimer timer(request_.context, RequestStage::Rules);
        std::string error = buildExternalConfigFetchPlan(
            response_, *settings_, *parsed_, *policy_, *fetch_plan_,
            &*selected_config_, &planning);
        if (!error.empty()) {
          finishRawBody(flow, std::move(error));
          return;
        }
      }
      // Rebuilds refresh mutable resources and local path checks. Retain
      // the selected groups and rule inputs only once across suspensions.
      const uint64_t retained = policy_->groups->retainedBytes() +
                                (policy_->rules ? policy_->rules->retainedBytes() : 0);
      if (retained > reservation && !chargeWorkingBytes(retained - reservation)) {
        finishWorkingCapacity(flow);
        return;
      }
      external_config_charge_bytes_ += std::max(retained, reservation);
      selected_config_->rules = policy_->rules;
      selected_config_->groups = policy_->groups;
      if (!planRequestImports(flow, requests))
        return;
      if (!flow.setPhase(ConversionFlowPhase::FetchingRulesets))
        throw std::runtime_error("failed to enter dependency phase");
      if (requests.empty()) {
        // All inputs were available when the plan was built.
        beginSubscriptionPlanning(flow);
        return;
      }
      auto self = shared_from_this();
      if (!resolveConversionResourcesOnFlow(
              flow, std::move(requests), settings_, request_.context,
              [self](ConversionFlow &resumed,
                     AsyncConversionResourceBatchResult result) mutable {
                self->dependenciesReady(resumed, std::move(result));
              }))
        throw std::runtime_error("failed to start conversion dependencies");
    } catch (...) {
      failOrCancel(flow, std::current_exception());
    }
  }

  void dependenciesReady(ConversionFlow &flow,
                          AsyncConversionResourceBatchResult result) {
    try {
      if (handleAsyncFetchTerminal(flow, result.terminal_failure))
        return;
      for (const ResolvedConversionResource &resource : result.resources) {
        if (handleAsyncFetchTerminal(flow, resource.failure))
          return;
      }
      if (!chargeResolvedResources(result)) {
        finishWorkingCapacity(flow);
        return;
      }
      resolved_dependencies_ = std::move(result);
      std::string import_error;
      if (!collectResolvedImports(resolved_dependencies_, planned_imports_,
                                  import_error)) {
        response_.status_code = 400;
        finishRawBody(flow, std::move(import_error));
        return;
      }
      if (!rebuildPolicy(flow))
        return;
      if (fetch_plan_->target->base.required) {
        prepareTargetTemplateArguments(*parsed_, *policy_);
        auto self = shared_from_this();
        if (!renderTemplateOnFlow(
                flow, std::move(fetch_plan_->resolved_base_content),
                policy_->template_arguments, settings_->templatePath,
                fetch_plan_->target->base.context, settings_,
                request_.context,
                [self](ConversionFlow &resumed,
                       AsyncTemplateResult rendered) mutable {
                  self->baseReady(resumed, std::move(rendered));
                }, remainingWorkingBytes()))
          throw std::runtime_error("failed to start base template render");
        return;
      }
      ensureImportClosure(flow);
    } catch (...) {
      failOrCancel(flow, std::current_exception());
    }
  }

  void baseReady(ConversionFlow &flow, AsyncTemplateResult rendered) {
    try {
      if (handleTemplateTerminal(flow, rendered.status))
        return;
      if (fetch_plan_->structured &&
          (rendered.status == AsyncTemplateStatus::RenderFailed ||
           rendered.status == AsyncTemplateStatus::FetchFailed ||
           (fetch_plan_->target->base.context == FetchContext::PublicRequest &&
            rendered.output.empty()))) {
        response_.status_code = 400;
        finishRawBody(flow, "Invalid policy base template.\n策略基础模板无效。");
        return;
      }
      if (rendered.status == AsyncTemplateStatus::RenderFailed ||
          rendered.status == AsyncTemplateStatus::FetchFailed) {
        response_.status_code = 400;
        if (rendered.output.empty())
          rendered.output =
              "Invalid template: rendering failed.\n"
              "无效模板：模板渲染失败。\n"
              "Please check the template syntax and configured resources.\n"
              "请检查模板语法和已配置资源。";
        finishRawBody(flow, std::move(rendered.output));
        return;
      }
      if (!chargeWorkingBytes(rendered.output.size())) {
        finishWorkingCapacity(flow);
        return;
      }
      resolved_base_content_ = std::move(rendered.output);
      ensureImportClosure(flow);
    } catch (...) {
      failOrCancel(flow, std::current_exception());
    }
  }

  void beginSubscriptionPlanning(ConversionFlow &flow) {
    try {
      ScopedBoundedOutputReservation memory([this](uint64_t bytes) {
        return chargeWorkingBytes(bytes);
      });
      if (!flow.setPhase(ConversionFlowPhase::FetchingSubscriptions))
        throw std::runtime_error("failed to enter subscription phase");
      missing_subscriptions_.clear();
      SubscriptionResolutionView planning;
      planning.missing = &missing_subscriptions_;
      missing_imports_.clear();
      planning.resolved_imports = &resolved_imports_;
      planning.missing_imports = &missing_imports_;
      planning.require_resolved = true;
#ifndef NO_JS_RUNTIME
      if (requiresQuickJsLane()) {
        releaseResolvedDependencyPayloads();
        startQuickJsPass(flow);
        return;
      }
#endif
      const SubStageResponse planned = processSources(*settings_, planning);
      if (!missing_imports_.empty()) {
        resolveMissingImports(flow);
        return;
      }
      if (missing_subscriptions_.empty()) {
        releaseResolvedDependencyPayloads();
        if (planned.complete) {
          finishRawBody(flow, planned.body);
          return;
        }
        generate(flow);
        return;
      }
      fetchSubscriptions(flow);
    } catch (...) {
      failOrCancel(flow, std::current_exception());
    }
  }

  static bool sameSource(const UnresolvedSubscriptionSource &left,
                         const UnresolvedSubscriptionSource &right) {
    return left.url == right.url && left.context == right.context &&
           left.request_headers == right.request_headers;
  }

  void fetchSubscriptions(ConversionFlow &flow) {
    resolved_keys_.clear();
    for (UnresolvedSubscriptionSource &source : missing_subscriptions_) {
      if (std::find_if(resolved_keys_.begin(), resolved_keys_.end(),
                       [&](const UnresolvedSubscriptionSource &current) {
                         return sameSource(current, source);
                       }) == resolved_keys_.end())
        resolved_keys_.push_back(std::move(source));
    }
    if (settings_->maxAllowedRulesets != 0 &&
        resolved_keys_.size() > settings_->maxAllowedRulesets) {
      response_.status_code = 400;
      finishRawBody(flow,
                 "Invalid request: subscription fan-out exceeds the "
                 "configured resource limit.\n"
                 "无效请求：订阅扇出数量超过配置的资源限制。\n");
      return;
    }
    std::vector<AsyncSubscriptionRequest> requests;
    requests.reserve(resolved_keys_.size());
    for (size_t index = 0; index < resolved_keys_.size(); ++index) {
      const UnresolvedSubscriptionSource &source = resolved_keys_[index];
      AsyncSubscriptionRequest request;
      request.source_index = index;
      request.url = source.url;
      request.proxy = policy_->subscription_proxy;
      request.request_headers = source.request_headers;
      request.cache_ttl = static_cast<unsigned int>(
          std::max(0, settings_->cacheSubscription));
      request.context = source.context;
      requests.emplace_back(std::move(request));
    }
    auto self = shared_from_this();
    if (!resolveSubscriptionsOnFlow(
            flow, std::move(requests), settings_, request_.context,
            [self](ConversionFlow &resumed,
                   AsyncSubscriptionBatchResult result) mutable {
              self->subscriptionsReady(resumed, std::move(result));
            }))
      throw std::runtime_error("failed to start subscription fan-out");
  }

  bool rebuildPolicy(ConversionFlow &flow) {
    response_ = {};
    // Reuse the admitted inspector array across source waits. Only the
    // final pass will serialize it.
    auto outcomes = std::move(parsed_->explain.policy_outcomes);
    parsed_ = std::make_unique<ParsedSubRequest>();
    parsed_->explain.policy_outcomes = std::move(outcomes);
    policy_ = std::make_unique<EffectiveSubPolicy>();
    fetch_plan_ = std::make_unique<ExecutionState>();
    fetch_plan_->exporter.rule_stats = track_statistics_ ? &rule_stats_ : nullptr;
    auto pending = std::move(subscription_->pending_sources);
    subscription_ = std::make_unique<SubscriptionNodeState>();
    subscription_->pending_sources = std::move(pending);
    generation_ = std::make_unique<TargetGenerationState>();
    std::string error = prepareConversionRequest(
        request_, response_, *settings_, *parsed_, *policy_);
    if (error.empty()) {
      ConversionDependencyResolution resolved;
      resolved.resolved = &resolved_dependencies_;
      error = buildExternalConfigFetchPlan(
          response_, *settings_, *parsed_, *policy_, *fetch_plan_,
          &*selected_config_, &resolved);
    }
    if (error.empty())
      return true;
    // A resolved dependency can reveal an invalid user ruleset. Keep the
    // status, headers and diagnostic selected by the regular request path.
    finishRawBody(flow, std::move(error));
    return false;
  }

  bool lookupSubscription(
      const std::string &url, FetchContext context,
      const string_icase_map &headers, SharedOwnedWebGetAsyncPayload &payload) const {
    for (size_t index = 0;
         index < resolved_keys_.size() &&
         index < resolved_subscriptions_.slots.size(); ++index) {
      const UnresolvedSubscriptionSource &key = resolved_keys_[index];
      if (key.url != url || key.context != context ||
          key.request_headers != headers)
        continue;
      const AsyncSubscriptionSlot &slot =
          resolved_subscriptions_.slots[index];
      if (slot.failure == AsyncFetchFailure::None)
        payload = slot.payload;
      return true;
    }
    return false;
  }

  void subscriptionsReady(ConversionFlow &flow,
                           AsyncSubscriptionBatchResult result) {
    try {
      ScopedBoundedOutputReservation memory([this](uint64_t bytes) {
        return chargeWorkingBytes(bytes);
      });
      if (handleAsyncFetchTerminal(flow, result.terminal_failure))
        return;
      for (const AsyncSubscriptionSlot &slot : result.slots) {
        if (handleAsyncFetchTerminal(flow, slot.failure))
          return;
      }
      if (!chargeResolvedSubscriptions(result)) {
        finishWorkingCapacity(flow);
        return;
      }
      resolved_subscriptions_ = std::move(result);
      if (!flow.setPhase(ConversionFlowPhase::Parsing))
        throw std::runtime_error("failed to enter final parse phase");
      if (!rebuildPolicy(flow))
        return;
      std::vector<UnresolvedSubscriptionSource> missing;
      SubscriptionResolutionView resolved;
      resolved.require_resolved = true;
      resolved.missing = &missing;
      missing_imports_.clear();
      resolved.resolved_imports = &resolved_imports_;
      resolved.missing_imports = &missing_imports_;
      resolved.lookup =
          [self = shared_from_this()](
              const std::string &url, FetchContext context,
              const string_icase_map &headers, SharedOwnedWebGetAsyncPayload &payload) {
            return self->lookupSubscription(url, context, headers, payload);
          };
      const SubStageResponse parsed = processSources(*settings_, resolved);
      if (!missing_imports_.empty()) {
        resolveMissingImports(flow);
        return;
      }
      if (!missing.empty())
        throw std::runtime_error(
            "resolved subscription set was incomplete");
      releaseResolvedDependencyPayloads();
      resolved_subscriptions_ = {};
      resolved_keys_.clear();
      if (parsed.complete) {
        finishRawBody(flow, parsed.body);
        return;
      }
      generate(flow);
    } catch (...) {
      failOrCancel(flow, std::current_exception());
    }
  }

  void generate(ConversionFlow &flow) {
    try {
      ScopedBoundedOutputReservation memory([this](uint64_t bytes) {
        return chargeWorkingBytes(bytes);
      });
      if (flow.snapshot().phase != ConversionFlowPhase::Parsing &&
          !flow.setPhase(ConversionFlowPhase::Parsing))
        throw std::runtime_error("failed to enter parse phase");
      if (!flow.setPhase(ConversionFlowPhase::Generating))
        throw std::runtime_error("failed to enter generation phase");
      RequestStageTimer timer(request_.context, RequestStage::Serialize);
      if (!prepareGenerationWorkingBudget()) {
        finishWorkingCapacity(flow);
        return;
      }
      const SubStageResponse generated = dispatchTargetGenerator(
          request_, response_, *settings_, *parsed_, *policy_,
          *fetch_plan_, *subscription_, *generation_,
          !fetch_plan_->target->base.required ? nullptr
                                         : &resolved_base_content_,
          &pending_uploads_, remainingOutputBytes());
      if (generated.complete) {
        finishRawBody(flow, generated.body);
        return;
      }
      std::string body = assembleSubResponse(
          request_, response_, *settings_, *parsed_, *policy_,
          *fetch_plan_, *generation_, remainingOutputBytes());
      finishGeneratedBody(flow, std::move(body));
    } catch (const BoundedOutputExceeded &) {
      working_capacity_exceeded_ = true;
      finishWorkingCapacity(flow);
    } catch (...) {
      failOrCancel(flow, std::current_exception());
    }
  }

  bool hasRequestImports() const {
    return parsed_ && (import_lines::hasMarker(parsed_->url) ||
                       import_lines::hasMarker(settings_->insertUrls));
  }

  bool retrySafe() const {
    if (working_capacity_exceeded_ || retry_attempted_ || !prepared_->coalesce ||
        !settings_->coalesceRetryOn5xx || !parsed_)
      return false;
    if (parsed_->upload.get(false) || requiresQuickJsLane())
      return false;
    // Imported content can legitimately introduce a script source. Avoid a
    // speculative replay even when the initial request text itself is pure.
    return !hasRequestImports();
  }

  void requestRetry(ConversionFlow &flow, std::string body) {
    first_failure_.emplace();
    first_failure_->response = std::move(response_);
    first_failure_->body = std::move(body);
    first_failure_->rule_conversions = rule_stats_.rules;
    first_failure_->uploads = std::move(pending_uploads_);
    retry_attempted_ = true;
    retry_requested_ = true;
    writeLog(LOG_LEVEL_WARNING,
             request_.url + " force_max flow 首次转换返回 5xx，正在沿用绝对截止"
             "时间进行一次内部 flow 重试。");
    (void)flow.complete();
  }

  void selectAttemptBody(ConversionFlow &flow, std::string body) {
    if (response_.status_code >= 500 && retrySafe()) {
      if (!chargeWorkingBytes(body.capacity())) {
        working_capacity_exceeded_ = true;
      } else {
        first_failure_charge_bytes_ = body.capacity();
        requestRetry(flow, std::move(body));
        return;
      }
    }
    if (response_.status_code >= 500 && !retry_attempted_) {
      writeLog(LOG_LEVEL_INFO,
               "FORCE_MAX_RETRY_SKIPPED coalesce=" +
                   std::string(prepared_->coalesce ? "true" : "false") +
                   " enabled=" +
                   std::string(settings_->coalesceRetryOn5xx ? "true"
                                                             : "false") +
                   " upload=" +
                   std::string(parsed_ && parsed_->upload.get(false)
                                   ? "true" : "false") +
                   " quickjs=" +
                   std::string(parsed_ && requiresQuickJsLane()
                                   ? "true" : "false") +
                   " import=" +
                   std::string(hasRequestImports() ? "true" : "false"));
    }
    if (retry_attempted_ && response_.status_code >= 500 &&
        first_failure_) {
      response_ = std::move(first_failure_->response);
      body = std::move(first_failure_->body);
      rule_stats_.rules = first_failure_->rule_conversions;
      pending_uploads_ = std::move(first_failure_->uploads);
    }
    first_failure_.reset();
    if (first_failure_charge_bytes_ != 0) {
      working_source_charge_bytes_ -= std::min(
          working_source_charge_bytes_, first_failure_charge_bytes_);
      first_failure_charge_bytes_ = 0;
    }
    if (working_reservation_bytes_ != 0 &&
        body.capacity() > remainingWorkingBytes()) {
      working_capacity_exceeded_ = true;
      if (request_.context)
        request_.context->suggestFailure(
            RequestFailureAttribution::Capacity);
      response_.status_code = 503;
      response_.content_type = "text/plain; charset=utf-8";
      response_.headers = {{"Cache-Control", "private, no-store"},
                           {"Retry-After", "1"}};
      pending_uploads_.clear();
      body = "Service temporarily unavailable: generated response exceeds "
             "the reserved working-memory envelope.\n"
             "服务暂时不可用：生成结果超出已预留的工作内存包络。\n";
    }
    selected_body_ = std::move(body);
    upload_index_ = 0;
    if (pending_uploads_.empty()) {
      publishSelectedBody(flow);
      return;
    }
    if (!flow.setPhase(ConversionFlowPhase::Uploading))
      throw std::runtime_error("failed to enter upload phase");
    uploadNext(flow);
  }

  void finishRawBody(ConversionFlow &flow, std::string body) {
    pending_uploads_.clear();
    selectAttemptBody(flow, std::move(body));
  }

  void finishGeneratedBody(ConversionFlow &flow, std::string body) {
    selectAttemptBody(flow, std::move(body));
  }

  void uploadNext(ConversionFlow &flow) {
    if (upload_index_ >= pending_uploads_.size()) {
      if (upload_failed_)
        writeLog(LOG_LEVEL_WARNING,
                 "GIST_OPTIONAL_UPLOAD_FAILED "
                 "action=return-conversion-result");
      publishSelectedBody(flow);
      return;
    }
    const PendingUpload &pending = pending_uploads_[upload_index_];
    auto self = shared_from_this();
    if (!uploadGistOnFlow(
            flow, pending.name, pending.path, selected_body_,
            pending.write_manage_url, settings_, request_.context,
            [self](ConversionFlow &resumed,
                   AsyncUploadResult result) mutable {
              if (result.status != AsyncUploadStatus::Success)
                self->upload_failed_ = true;
              ++self->upload_index_;
              self->uploadNext(resumed);
            }))
      throw std::runtime_error("failed to start optional Gist upload");
  }

  void publishSelectedBody(ConversionFlow &flow) {
    if (finalized_)
      throw std::runtime_error("force max response finalized twice");
    finalized_ = true;
    std::string body;
    try {
      ScopedBoundedOutputReservation memory([this](uint64_t bytes) {
        return chargeWorkingBytes(bytes);
      });
      body = finalizeSubResponse(request_, response_, std::move(selected_body_),
                                 prepared_->age,
                                 remainingWorkingSizeBytes());
    } catch (const BoundedOutputExceeded &) {
      working_capacity_exceeded_ = true;
      if (request_.context)
        request_.context->suggestFailure(
            RequestFailureAttribution::Capacity);
      response_.status_code = 503;
      response_.content_type = "text/plain; charset=utf-8";
      response_.headers = {{"Cache-Control", "private, no-store"},
                           {"Retry-After", "1"}};
      body = "Service temporarily unavailable: finalized response exceeds "
             "the reserved working-memory envelope.\n"
             "服务暂时不可用：最终响应超出已预留的工作内存包络。\n";
    }
    // Generation is complete. Free its graphs before shrinking the owner;
    // hand the body's existing charge to the response without a second claim.
    parsed_.reset();
    policy_.reset();
    fetch_plan_.reset();
    subscription_.reset();
    generation_.reset();
    selected_config_.reset();
    template_local_base_.clear();
    resolved_imports_.clear();
    resolved_dependencies_ = {};
    resolved_subscriptions_ = {};
    resolved_keys_.clear();
    planned_imports_.clear();
    missing_imports_.clear();
    missing_subscriptions_.clear();
    std::string().swap(resolved_base_content_);
    quickjs_stage_ = {};
    std::string().swap(quickjs_body_);
    const uint64_t metadata_bytes = forceMaxOwnerWaitReservation(
        request_.context->estimatedBytes());
    const uint64_t final_bytes = metadata_bytes + body.capacity();
    if (working_admission_.resize(final_bytes)) {
      working_source_charge_bytes_ = working_reservation_bytes_ = final_bytes;
      response_.shared_body = tryMakeRetainedResponseBody(std::move(body), &working_admission_);
    }
    if (!response_.shared_body) {
      working_capacity_exceeded_ = true;
      if (request_.context)
        request_.context->setFinalFailureAttribution(
            RequestFailureAttribution::Capacity);
      response_.status_code = 503;
      response_.content_type = "text/plain; charset=utf-8";
      response_.headers = {{"Cache-Control", "private, no-store"},
                           {"Retry-After", "1"}};
      body = "Service temporarily unavailable: retained response byte "
             "capacity is full.\n"
             "服务暂时不可用：响应字节容量已满。\n";
    } else {
      body.clear();
    }
    if (record_direct_statistics_)
      recordTrackedSubRequest(track_statistics_, request_, response_,
                              rule_stats_.rules);
    output_.response = std::move(response_);
    output_.body = std::move(body);
    output_.rule_conversions = rule_stats_.rules;
    output_.capacity_rejected = working_capacity_exceeded_;
    if (flow.snapshot().phase != ConversionFlowPhase::Publishing)
      (void)flow.setPhase(ConversionFlowPhase::Publishing);
    (void)flow.complete();
  }

  void terminal(ConversionFlowTerminal terminal) noexcept {
    terminal_deliveries_.fetch_add(1, std::memory_order_acq_rel);
    if (terminal.state == ConversionFlowTerminalState::Failed &&
        terminal.error) {
      try {
        std::rethrow_exception(terminal.error);
      } catch (const std::exception &error) {
        writeLog(LOG_LEVEL_ERROR,
                 "FORCE_MAX_FLOW_FAILED detail=" +
                     summarizeSensitiveTextForLog(error.what()));
      } catch (...) {
        writeLog(LOG_LEVEL_ERROR,
                 "FORCE_MAX_FLOW_FAILED detail=unknown");
      }
    }
    flow_.reset();
    if (retry_requested_ &&
        terminal.state == ConversionFlowTerminalState::Completed) {
      retry_requested_ = false;
      resetAttemptState();
      if (startAttempt())
        return;
      terminal = {ConversionFlowTerminalState::Capacity,
                  RequestCancellationReason::None,
                  std::make_exception_ptr(std::runtime_error(
                      "force max retry flow could not start"))};
    }
    ForceMaxFlowCompletion completion = std::move(completion_);
    if (!completion)
      return;
    try {
      completion(std::move(output_), std::move(terminal));
    } catch (...) {
    }
  }

  Request request_;
  const std::shared_ptr<const PreparedSubRequest> prepared_;
  const SettingsSnapshot settings_;
  const bool track_statistics_;
  const bool record_direct_statistics_;
  ForceMaxFlowCompletion completion_;
  // Declared before payloads: their destructors free data before the final
  // shared admission reference releases its memory charge.
  OwnerAdmissionLease working_admission_;
  std::shared_ptr<ConversionFlow> flow_;
  std::unique_ptr<ParsedSubRequest> parsed_;
  std::unique_ptr<EffectiveSubPolicy> policy_;
  std::unique_ptr<ExecutionState> fetch_plan_;
  std::unique_ptr<SubscriptionNodeState> subscription_;
  std::unique_ptr<TargetGenerationState> generation_;
  Response response_;
  RuleConversionStats rule_stats_;
  string_map template_local_base_;
  std::vector<ExternalConfigCandidate> config_candidates_;
  size_t config_candidate_index_ = 0;
  std::optional<ResolvedExternalConfigSelection> selected_config_;
  std::vector<UnresolvedSubscriptionSource> missing_subscriptions_;
  std::vector<UnresolvedSubscriptionSource> resolved_keys_;
  AsyncSubscriptionBatchResult resolved_subscriptions_;
  AsyncConversionResourceBatchResult resolved_dependencies_;
  std::vector<UnresolvedImportSource> planned_imports_;
  std::vector<UnresolvedImportSource> missing_imports_;
  string_map resolved_imports_;
  unsigned int import_resolution_rounds_ = 0;
  std::string resolved_base_content_;
  std::vector<PendingUpload> pending_uploads_;
  size_t upload_index_ = 0;
  bool upload_failed_ = false;
  std::string selected_body_;
  std::optional<AttemptCandidate> first_failure_;
  bool retry_attempted_ = false;
  bool retry_requested_ = false;
  bool finalized_ = false;
  SubStageResponse quickjs_stage_;
  std::string quickjs_body_;
  bool quickjs_generated_ = false;
  bool quickjs_capacity_exceeded_ = false;
  uint64_t working_reservation_bytes_ = 0;
  uint64_t working_limit_bytes_ = 0;
  uint64_t working_source_charge_bytes_ = 0;
  uint64_t pending_source_bytes_ = 0;
  uint64_t generation_structure_charge_bytes_ = 0;
  uint64_t first_failure_charge_bytes_ = 0;
  uint64_t external_config_charge_bytes_ = 0;
  bool working_capacity_exceeded_ = false;
  std::atomic<uint64_t> terminal_deliveries_{0};
  ConversionOutput output_;
};

} // namespace

bool startForceMaxFlow(
    Request request, std::shared_ptr<const PreparedSubRequest> prepared,
    bool track_statistics, bool record_direct_statistics,
    ForceMaxFlowCompletion completion, OwnerAdmissionLease admission) {
  if (!prepared || !completion)
    return false;
  try {
    auto state = std::make_shared<ForceMaxFlowState>(
        std::move(request), std::move(prepared), track_statistics,
        record_direct_statistics, std::move(completion), std::move(admission));
    return state->start();
  } catch (const BoundedOutputExceeded &) {
    throw;
  } catch (...) {
    return false;
  }
}

} // namespace subscription
