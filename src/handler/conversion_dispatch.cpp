#include "conversion_dispatch.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <future>
#include <limits>
#include <optional>
#include <thread>

#include "conversion_stages.h"
#include "policy/document.h"
#include "settings.h"
#include "utils/bounded_executor.h"
#include "utils/logger.h"
#include "utils/resource_control.h"
#include "utils/string.h"
#include "utils/system.h"

namespace {

using Clock = RequestContext::Clock;
using Context = std::shared_ptr<RequestContext>;

std::atomic<WorkloadScheduler *> conversion_scheduler_instance{nullptr};
std::atomic<WorkloadScheduler *> compatibility_request_flow_instance{nullptr};
std::atomic<CpuPermitGate *> conversion_cpu_gate_instance{nullptr};
std::atomic<bool> conversion_shutdown_requested{false};
std::atomic<uint64_t> desired_cpu_permits{0};

CpuPermitGate &conversionCpuGate() {
  const uint64_t desired = desired_cpu_permits.load(std::memory_order_acquire);
  static CpuPermitGate gate(static_cast<std::size_t>(
      std::max<uint64_t>(1, desired != 0
                                ? desired
                                : static_cast<uint64_t>(std::max(
                                      1, effectiveSettings().maxConcurThreads)))));
  conversion_cpu_gate_instance.store(&gate, std::memory_order_release);
  uint64_t published_desired = 0;
  do {
    published_desired =
        desired_cpu_permits.load(std::memory_order_acquire);
    if (published_desired != 0)
      gate.setLimit(static_cast<std::size_t>(std::min<uint64_t>(
          published_desired, std::numeric_limits<std::size_t>::max())));
  } while (desired_cpu_permits.load(std::memory_order_acquire) !=
           published_desired);
  if (conversion_shutdown_requested.load(std::memory_order_acquire))
    gate.requestShutdown();
  return gate;
}

WorkloadScheduler makeScheduler(bool legacy) {
  const Settings &settings = effectiveSettings();
  const auto workers = std::min(
      static_cast<unsigned>(std::max(1, settings.maxConcurThreads)),
      std::max(1U, std::thread::hardware_concurrency()));
  if (!legacy) {
    const auto resources = resourceControlSnapshot();
    const auto &budget = resources.calculated_force_max_budget;
    if (resources.effective_mode == "force_max" && budget.valid)
      return WorkloadScheduler(workers,
          static_cast<std::size_t>(std::min<uint64_t>(budget.flow_queue_entries,
                                                      SIZE_MAX)),
          budget.flow_queue_bytes);
  }
  return WorkloadScheduler(workers, std::max(1, settings.maxPendingConns),
                           requestAdmissionSnapshot().max_bytes);
}

WorkloadScheduler &conversionScheduler() {
  static WorkloadScheduler scheduler = makeScheduler(false);
  conversion_scheduler_instance.store(&scheduler, std::memory_order_release);
  if (subscription::conversionShutdownRequested())
    scheduler.requestShutdown(true);
  return scheduler;
}

WorkloadScheduler &compatibilityRequestFlowScheduler() {
  static WorkloadScheduler scheduler = makeScheduler(true);
  compatibility_request_flow_instance.store(&scheduler, std::memory_order_release);
  if (subscription::conversionShutdownRequested())
    scheduler.requestShutdown(true);
  return scheduler;
}

SchedulerSubmitStatus ownerAdmissionSchedulerStatus(
    OwnerAdmissionStatus status) noexcept {
  switch (status) {
  case OwnerAdmissionStatus::Granted:
    return SchedulerSubmitStatus::Accepted;
  case OwnerAdmissionStatus::EntryLimit:
    return SchedulerSubmitStatus::EntryLimit;
  case OwnerAdmissionStatus::ByteLimit:
    return SchedulerSubmitStatus::ByteLimit;
  case OwnerAdmissionStatus::Cancelled:
    return SchedulerSubmitStatus::Cancelled;
  case OwnerAdmissionStatus::Deadline:
    return SchedulerSubmitStatus::Deadline;
  case OwnerAdmissionStatus::Shutdown:
    return SchedulerSubmitStatus::Stopping;
  }
  return SchedulerSubmitStatus::Stopping;
}

SchedulerSubmitStatus conversionFlowSchedulerStatus(
    ConversionFlowTerminalState state) noexcept {
  switch (state) {
  case ConversionFlowTerminalState::Completed:
    return SchedulerSubmitStatus::Accepted;
  case ConversionFlowTerminalState::Cancelled:
    return SchedulerSubmitStatus::Cancelled;
  case ConversionFlowTerminalState::Deadline:
    return SchedulerSubmitStatus::Deadline;
  case ConversionFlowTerminalState::Shutdown:
    return SchedulerSubmitStatus::Stopping;
  case ConversionFlowTerminalState::Capacity:
    return SchedulerSubmitStatus::EntryLimit;
  case ConversionFlowTerminalState::Failed:
    return SchedulerSubmitStatus::Accepted;
  }
  return SchedulerSubmitStatus::Stopping;
}

bool directMode() {
  const auto mode = toLower(getEnv("SUBCONVERTER_CONVERSION_SCHEDULER"));
  if (mode.empty() || mode == "bounded")
    return false;
  if (mode != "direct") {
    static std::atomic<bool> logged{false};
    if (!logged.exchange(true))
      writeLog(LOG_LEVEL_ERROR, "CONVERSION_SCHEDULER_INVALID value_length=" +
                                    std::to_string(mode.size()) + " fallback=direct");
  }
  return true;
}

struct QueuedRequest {
  explicit QueuedRequest(const Context &context)
      : deadline(context ? context->deadline() : Clock::time_point::max()),
        cancellation(context ? context->cancellationToken()
                             : RequestCancellationToken()) {}

  void start(const Context &context) const {
    if (context) {
      context->addStageDuration(RequestStage::Queue, Clock::now() - queued_at);
      context->setCurrentStage(RequestStage::Parse);
    }
  }

  Clock::time_point queued_at = Clock::now();
  Clock::time_point deadline;
  RequestCancellationToken cancellation;
};

ConversionResult failure(const Context &context, RequestFailureAttribution source,
                         int status, std::string message) {
  if (context)
    context->suggestFailure(source);
  string_icase_map headers{{"Cache-Control", "private, no-store"}};
  if (source == RequestFailureAttribution::Capacity)
    headers.emplace("Retry-After", "1");
  return {status, "text/plain; charset=utf-8", std::move(headers),
          std::move(message)};
}

} // namespace

namespace subscription {

bool conversionShutdownRequested() noexcept {
  return conversion_shutdown_requested.load(std::memory_order_acquire);
}

ConversionLoad estimateConversionLoad(const Request &request) {
  const auto &args = request.argument;
  const auto url = args.find("url");
  bool high = (url != args.end() && url->second.find('|') != std::string::npos) ||
              isTruthyRequestValue(getUrlArg(args, "script")) ||
              isTruthyRequestValue(getUrlArg(args, "expand"));
  static constexpr const char *transforms[] = {
      "config", "include", "exclude", "rename", "emoji", "add_emoji",
      "remove_emoji", "append_type", "sort", "filter_deprecated",
      "udp", "tfo", "scv", "tls13", "group", "ruleprepend",
      "ruleappend", "ruleset", "provider_headers"};
  if (!high) {
    for (const char *name : transforms) {
      if (auto it = args.find(name); it != args.end() && !it->second.empty()) {
        high = true;
        break;
      }
    }
  }
  const auto cost = high ? RequestCostClass::High : RequestCostClass::Medium;
  if (request.context)
    request.context->setCostClass(cost);
  writeLog(LOG_LEVEL_DEBUG, "CONVERSION_ADMISSION cost=" +
                                std::string(requestCostClassName(cost)));
  return {cost, request.context ? request.context->estimatedBytes()
                                : static_cast<uint64_t>(request.postdata.size())};
}

ConversionResult cancellationResult(RequestCancellationResponse cancellation) {
  return {cancellation.status_code, "text/plain; charset=utf-8",
          std::move(cancellation.headers), std::move(cancellation.body)};
}

ConversionResult schedulerFailure(const Context &context,
                                  SchedulerSubmitStatus status) {
  using Source = RequestFailureAttribution;
  switch (status) {
  case SchedulerSubmitStatus::Deadline:
    if (context)
      context->requestCancellation(RequestCancellationReason::Deadline);
    return failure(context, Source::Client, 504,
                   "Gateway timeout: request deadline exceeded before conversion.\n"
                   "网关超时：请求在转换开始前已超过截止时间。\n");
  case SchedulerSubmitStatus::Cancelled:
    if (context)
      context->requestCancellation(RequestCancellationReason::ClientDisconnected);
    return failure(context, Source::Client, 499,
                   "Client closed request before conversion started.\n"
                   "客户端在转换开始前关闭了请求。\n");
  case SchedulerSubmitStatus::Stopping:
    return failure(context, Source::Server, 503,
                   "Service is shutting down.\n服务正在关闭。\n");
  case SchedulerSubmitStatus::EntryLimit:
  case SchedulerSubmitStatus::ByteLimit:
  case SchedulerSubmitStatus::Accepted:
    break;
  }
  const char *message =
      "Service temporarily unavailable: conversion capacity is full.\n"
      "服务暂时不可用：转换容量已满。\n";
  if (status == SchedulerSubmitStatus::Accepted)
    return {503, "text/plain; charset=utf-8",
            {{"Cache-Control", "private, no-store"}}, message};
  return failure(context, Source::Capacity, 503, message);
}

ConversionResult rulesetFailure(const Context &context, ExecutorSubmitStatus status) {
  using Source = RequestFailureAttribution;
  switch (status) {
  case ExecutorSubmitStatus::Deadline:
    if (context)
      context->requestCancellation(RequestCancellationReason::Deadline);
    return failure(context, Source::Client, 504,
                   "Gateway timeout: ruleset processing exceeded the request "
                   "deadline.\n网关超时：规则集处理已超过请求截止时间。\n");
  case ExecutorSubmitStatus::Cancelled:
    if (!context || context->cancellationToken().reason() !=
                        RequestCancellationReason::Shutdown)
      return failure(context, Source::Client, 499,
                     "Client closed request during ruleset processing.\n"
                     "客户端在规则集处理期间关闭了请求。\n");
    [[fallthrough]];
  case ExecutorSubmitStatus::Stopping:
    return schedulerFailure(context, SchedulerSubmitStatus::Stopping);
  case ExecutorSubmitStatus::QueueFull:
  case ExecutorSubmitStatus::Recursive:
  case ExecutorSubmitStatus::Accepted:
    break;
  }
  return failure(context, Source::Capacity, 503,
                 "Service temporarily unavailable: ruleset capacity is full.\n"
                 "服务暂时不可用：规则集处理容量已满。\n");
}

namespace {

std::string runPipeline(Request &request, Response &response,
                        const Settings &settings,
                        RuleConversionStats *rule_stats) {
  auto cancelled = [&]() -> std::optional<std::string> {
    RequestCancellationResponse cancellation;
    if (!requestCancellationResponse(request.context, cancellation))
      return std::nullopt;
    return cancellationResult(std::move(cancellation)).applyTo(response);
  };
  ParsedSubRequest parsed_request;
  EffectiveSubPolicy effective_policy;
  ExternalConfigFetchPlan fetch_plan;
  SubscriptionNodeState subscription_state;
  TargetGenerationState generation_state;
  std::optional<RequestStageTimer> serialize_timer;

  return runConversionPipeline({
      .cancellation = cancelled,
      .parse_and_policy = [&]() -> ConversionPipelineStepResult {
        RequestStageTimer parse_timer(request.context, RequestStage::Parse);
        std::string error = prepareConversionRequest(
            request, response, settings, rule_stats, parsed_request,
            effective_policy);
        if (!error.empty())
          return {true, std::move(error)};
        return {};
      },
      .dependency_plan = [&]() -> ConversionPipelineStepResult {
        RequestStageTimer rules_timer(request.context, RequestStage::Rules);
        std::string fetch_plan_error = buildExternalConfigFetchPlan(
            response, settings, parsed_request, effective_policy, fetch_plan);
        if (!fetch_plan_error.empty())
          return {true, std::move(fetch_plan_error)};
        return {};
      },
      .subscription = [&]() -> ConversionPipelineStepResult {
        RequestStageTimer parse_timer(request.context, RequestStage::Parse);
        SubStageResponse result = processSubscriptionNodes(
            request, response, settings, parsed_request, effective_policy,
            subscription_state);
        if (request.context) {
          const bool high_cost =
              parsed_request.explain.subscription_url_count > 1 ||
              (effective_policy.document
                   ? effective_policy.document->rules.size()
                   : effective_policy.custom_rulesets.size()) > 1 ||
              parsed_request.generate_clash_script.get(false) ||
              !parsed_request.external_config.empty();
          request.context->setCostClass(
              parsed_request.explain.proxy_provider_mode
                  ? RequestCostClass::Low
                  : (high_cost ? RequestCostClass::High
                               : RequestCostClass::Medium));
        }
        return result;
      },
      .generation = [&]() -> ConversionPipelineStepResult {
        serialize_timer.emplace(request.context, RequestStage::Serialize);
        return dispatchTargetGenerator(
            request, response, settings, parsed_request, effective_policy,
            fetch_plan, subscription_state, generation_state);
      },
      .assembly = [&] {
        return assembleSubResponse(request, response, settings, parsed_request,
                                   effective_policy, fetch_plan,
                                   generation_state);
      },
  });
}

ConversionOutput convert(Request &request, const PreparedSubRequest &prepared,
                         bool track, Response response) {
  const auto &settings = *prepared.settings;
  auto run = [&](Request &input, Response initial) {
    ConversionOutput output;
    output.response = std::move(initial);
    RuleConversionStats stats;
    output.body = runPipeline(input, output.response, settings,
                              track ? &stats : nullptr);
    output.rule_conversions = stats.rules;
    return output;
  };
  if (!prepared.coalesce)
    return run(request, std::move(response));

  Request first = request;
  auto output = run(first, {});
  if (output.response.status_code < 500 || !settings.coalesceRetryOn5xx ||
      (request.context && (request.context->deadlineExceeded() ||
                           request.context->cancellationToken().isCancellationRequested())))
    return output;

  writeLog(LOG_LEVEL_WARNING,
           request.url + " 请求首次转换返回 5xx，正在进行一次服务端内部重试。");
  Request retry = request;
  auto second = run(retry, {});
  if (second.response.status_code < 500)
    return second;
  return output;
}

ConversionOutput runQueued(Request &request, const PreparedSubRequest &prepared,
                           bool track, const Context &client, Response response) {
  const ConversionLoad load = estimateConversionLoad(request);
  const QueuedRequest queued(request.context);
  auto submission = conversionScheduler().submit(
      load.cost, load.bytes, queued.deadline, queued.cancellation,
      [&request, &prepared, track, queued, response = std::move(response)]() mutable {
        ScopedSettingsView settings_scope(prepared.settings);
        ScopedRequestContext request_scope(request.context);
        ScopedLogRequestContext log_scope(request.context ? request.context->requestId()
                                                         : std::string());
        queued.start(request.context);
        return convert(request, prepared, track, std::move(response));
      });
  ConversionOutput output;
  if (submission.status != SchedulerSubmitStatus::Accepted) {
    output.body = schedulerFailure(request.context, submission.status)
                      .applyTo(output.response);
    return output;
  }
  if (client)
    client->markWorkAdmitted();
  try {
    return submission.future.get();
  } catch (const SchedulerSubmitError &error) {
    output.body = schedulerFailure(request.context, error.status())
                      .applyTo(output.response);
  } catch (const ExecutorSubmitError &error) {
    output.body = rulesetFailure(request.context, error.status())
                      .applyTo(output.response);
  } catch (const std::future_error &) {
    output.body = rulesetFailure(request.context, ExecutorSubmitStatus::Stopping)
                      .applyTo(output.response);
  }
  return output;
}

} // namespace

ConversionOutput dispatchSync(Request &request, const PreparedSubRequest &prepared,
                              bool track, const Context &client, Response response) {
  ScopedSettingsView settings_scope(prepared.settings);
  ConversionOutput output;
  if (cooperativeCpuPermitActive() || directMode()) {
    if (client)
      client->markWorkAdmitted();
    output = convert(request, prepared, track, std::move(response));
  } else {
    output = runQueued(request, prepared, track, client, std::move(response));
  }
  output.body = finalizeSubResponse(request, output.response, std::move(output.body),
                                    prepared.age);
  if (!prepared.coalesce)
    recordTrackedSubRequest(track, request, output.response, output.rule_conversions);
  return output;
}

namespace {

OwnerAdmissionOptions admissionOptions(const Settings &settings,
                                       const Context &context,
                                       ConversionLoad load) {
  uint64_t working_bytes = load.bytes;
  if (settings.resourceControlEffective == "force_max") {
    const auto resources = resourceControlSnapshot();
    working_bytes = forceMaxOwnerWorkingReservation(
        resources.calculated_force_max_budget, load.bytes,
        static_cast<uint64_t>(std::max(0L, settings.maxAllowedDownloadSize)));
  }
  return {.cost = load.cost,
          .bytes = working_bytes,
          .wait_bytes = forceMaxOwnerWaitReservation(load.bytes),
          .request_context = context};
}

void dispatchForceMax(Request request,
                      std::shared_ptr<const PreparedSubRequest> prepared,
                      bool track, OwnerAdmissionLease lease,
                      DispatchCompletion completion) {
  const bool standalone = !prepared->coalesce;
  const bool started = startForceMaxFlow(
      std::move(request), std::move(prepared), track, standalone,
      [completion](ConversionOutput output, ConversionFlowTerminal terminal) {
        DispatchResult result;
        result.status = conversionFlowSchedulerStatus(terminal.state);
        if (terminal.state == ConversionFlowTerminalState::Completed)
          result.value.emplace(std::move(output));
        else
          result.error = std::move(terminal.error);
        completion(std::move(result));
      },
      std::move(lease));
  if (!started)
    completion({SchedulerSubmitStatus::EntryLimit, {}, {}});
}

SchedulerSubmitStatus dispatchCompatibility(
    Request request, std::shared_ptr<const PreparedSubRequest> prepared,
    bool track, ConversionLoad load, OwnerAdmissionLease lease,
    DispatchCompletion completion) {
  const QueuedRequest queued(request.context);
  return compatibilityRequestFlowScheduler().submitAsync(
      load.cost, load.bytes, queued.deadline, queued.cancellation,
      [request = std::move(request), prepared = std::move(prepared),
       track, queued]() mutable {
        ScopedRequestContext request_scope(request.context);
        ScopedLogRequestContext log_scope(request.context ? request.context->requestId()
                                                         : std::string());
        queued.start(request.context);
        CpuPermitLease permit(conversionCpuGate(), queued.deadline,
                              queued.cancellation);
        const auto status = permit.acquire();
        if (status != SchedulerSubmitStatus::Accepted)
          throw SchedulerSubmitError(status);
        ScopedCpuPermit permit_scope(permit);
        return dispatchSync(request, *prepared, track, request.context);
      },
      [completion = std::move(completion), lease = std::move(lease)](
          DispatchResult result) {
        (void)lease;
        completion(std::move(result));
      });
}

} // namespace

void dispatchAsync(Request request,
                   std::shared_ptr<const PreparedSubRequest> prepared,
                   bool track, ConversionLoad load, Context client,
                   DispatchCompletion completion) {
  const auto work_context = request.context;
  OwnerAdmission *admission = globalOwnerAdmission();
  auto start = [request = std::move(request), client = std::move(client),
                prepared, track, load, governed = admission != nullptr,
                completion = std::move(completion)](OwnerAdmissionResult result) mutable {
    if (result.status != OwnerAdmissionStatus::Granted) {
      completion({ownerAdmissionSchedulerStatus(result.status), {}, {}});
      return;
    }
    if (prepared->coalesce && request.context->cancellationToken().reason() ==
                                  RequestCancellationReason::NoConsumers)
      return;
    if (governed && client)
      client->markWorkAdmitted();
    if (prepared->settings->resourceControlEffective == "force_max") {
      dispatchForceMax(std::move(request), std::move(prepared), track,
                       std::move(result.lease), std::move(completion));
      return;
    }
    const auto status = dispatchCompatibility(
        std::move(request), std::move(prepared), track, load,
        std::move(result.lease), std::move(completion));
    if (!governed && status == SchedulerSubmitStatus::Accepted && client)
      client->markWorkAdmitted();
  };
  if (!admission) {
    start({OwnerAdmissionStatus::Granted, {}});
    return;
  }
  auto options = admissionOptions(*prepared->settings, work_context, load);
  if (auto immediate = admission->tryAdmitImmediate(options))
    start(std::move(*immediate));
  else
    (void)admission->admit(std::move(options), std::move(start));
}

} // namespace subscription

WorkloadSchedulerSnapshot conversionSchedulerSnapshot() {
  if (WorkloadScheduler *scheduler =
          conversion_scheduler_instance.load(std::memory_order_acquire))
    return scheduler->snapshot();
  return {};
}

WorkloadSchedulerSnapshot legacyRequestFlowSnapshot() {
  if (WorkloadScheduler *scheduler =
          compatibility_request_flow_instance.load(std::memory_order_acquire))
    return scheduler->snapshot();
  return {};
}

SubscriptionOwnerAdmissionSnapshot subscriptionOwnerAdmissionSnapshot() {
  const OwnerAdmissionSnapshot owner =
      globalOwnerAdmissionSnapshot();
  if (owner.ready) {
    SubscriptionOwnerAdmissionSnapshot result;
    result.source = "force_max_waitable";
    result.waiting_entries = owner.waiting_entries;
    result.waiting_bytes = owner.waiting_bytes;
    result.active = owner.active_entries;
    result.active_bytes = owner.active_bytes;
    result.accepted_total = owner.accepted_total;
    result.rejected_total = owner.rejected_total;
    result.cancelled_total = owner.cancelled_total;
    result.deadline_total = owner.deadline_total;
    result.shutdown_total = owner.shutdown_total;
    result.max_active_entries = owner.max_active_entries;
    result.max_active_bytes = owner.max_active_bytes;
    result.max_wait_entries = owner.max_wait_entries;
    result.max_wait_bytes = owner.max_wait_bytes;
    result.oldest_wait_ms = owner.oldest_wait_ms;
    return result;
  }
  auto make_snapshot = [](const char *source, WorkloadScheduler *scheduler) {
    SubscriptionOwnerAdmissionSnapshot result;
    result.source = source;
    const WorkloadSchedulerSnapshot snapshot = scheduler->snapshot();
    result.waiting_entries = snapshot.queued_entries;
    result.waiting_bytes = snapshot.queued_bytes;
    result.active = snapshot.active;
    result.accepted_total = snapshot.accepted;
    result.rejected_total = snapshot.rejected;
    result.cancelled_total = snapshot.cancelled;
    result.max_wait_entries = scheduler->maxEntries();
    result.max_wait_bytes = scheduler->maxBytes();
    result.oldest_wait_ms = snapshot.oldest_queued_age_ms;
    return result;
  };
  if (WorkloadScheduler *scheduler =
          compatibility_request_flow_instance.load(std::memory_order_acquire))
    return make_snapshot("legacy_request_flow", scheduler);
  if (WorkloadScheduler *scheduler =
          conversion_scheduler_instance.load(std::memory_order_acquire))
    return make_snapshot("conversion_scheduler", scheduler);
  return {};
}

CpuPermitSnapshot conversionCpuPermitSnapshot() {
  if (CpuPermitGate *gate =
          conversion_cpu_gate_instance.load(std::memory_order_acquire))
    return gate->snapshot();
  return {std::max<uint64_t>(
              1, desired_cpu_permits.load(std::memory_order_acquire)),
          0, 0};
}

void setConversionCpuPermitLimit(uint64_t limit) noexcept {
  const uint64_t normalized = std::max<uint64_t>(1, limit);
  desired_cpu_permits.store(normalized, std::memory_order_release);
  if (CpuPermitGate *gate =
          conversion_cpu_gate_instance.load(std::memory_order_acquire))
    gate->setLimit(static_cast<std::size_t>(std::min<uint64_t>(
        normalized, std::numeric_limits<std::size_t>::max())));
}

void shutdownConversionScheduler() noexcept {
  requestConversionSchedulerShutdown();
  if (WorkloadScheduler *scheduler =
          conversion_scheduler_instance.load(std::memory_order_acquire))
    scheduler->shutdown(true);
  if (WorkloadScheduler *scheduler =
          compatibility_request_flow_instance.load(std::memory_order_acquire))
    scheduler->shutdown(true);
}

void requestConversionSchedulerShutdown() noexcept {
  conversion_shutdown_requested.store(true, std::memory_order_release);
  if (WorkloadScheduler *scheduler =
          conversion_scheduler_instance.load(std::memory_order_acquire))
    scheduler->requestShutdown(true);
  if (WorkloadScheduler *scheduler =
          compatibility_request_flow_instance.load(std::memory_order_acquire))
    scheduler->requestShutdown(true);
  if (CpuPermitGate *gate =
          conversion_cpu_gate_instance.load(std::memory_order_acquire))
    gate->requestShutdown();
}
