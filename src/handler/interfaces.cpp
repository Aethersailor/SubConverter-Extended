#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cctype>
#include <climits>
#include <condition_variable>
#include <cstdint>
#include <ctime>
#include <exception>
#include <iostream>
#include <limits>
#include <memory>
#include <map>
#include <mutex>
#include <numeric>
#include <optional>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include <inja.hpp>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>
#include <yaml-cpp/yaml.h>

#include "config/binding.h"
#include "generator/config/nodemanip.h"
#include "generator/config/ruleconvert.h"
#include "generator/config/subexport.h"
#include "generator/template/templates.h"
#include "conversion_service.h"
#include "conversion_pipeline.h"
#include "conversion_stages.h"
#include "subscription_flow.h"
#include "interfaces.h"
#include "multithread.h"
#include "ruleset_output.h"
#include "parser/mihomo_bridge.h"
#include "parser/subparser.h"
#include "parser/subscription_userinfo.h"
#include "script/cron.h"
#include "script/script_quickjs.h"
#include "runtime/owner_admission.h"
#include "runtime/runtime_coordinator.h"
#include "server/request_context.h"
#include "server/webserver.h"
#include "settings.h"
#include "settings_view.h"
#include "statistics.h"
#include "sub_request_key.h"
#include "upload.h"
#include "user_agent.h"
#include "webget.h"
#include "utils/time_compat.h"

#include "utils/base64/base64.h"
#include "utils/bounded_output.h"
#include "utils/bounded_executor.h"
#include "utils/cooperative_cpu.h"
#include "utils/file.h"
#include "utils/ini_reader/ini_reader.h"
#include "utils/logger.h"
#include "utils/md5/md5_interface.h"
#include "utils/network.h"
#include "utils/redact.h"
#include "utils/resource_control.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/string.h"
#include "utils/string_hash.h"
#include "utils/system.h"
#include "utils/urlencode.h"

namespace {
using subscription::EffectiveSubPolicy;
using subscription::ExternalConfigFetchPlan;
using subscription::ForceMaxFlowOutput;
using subscription::ParsedSubRequest;
using subscription::PreparedSubRequest;
using subscription::SubStageResponse;
using subscription::SubscriptionNodeState;
using subscription::TargetGenerationState;
using subscription::isTruthyRequestValue;
using subscription::prepareSubRequest;
using subscription::recordTrackedSubRequest;
using subscription::tryMakeRetainedResponseBody;
} // namespace

extern string_array ClashRuleTypes, SurgeRuleTypes, QuanXRuleTypes;

std::string getRuleset(RESPONSE_CALLBACK_ARGS) {
  SettingsSnapshot snapshot = captureEffectiveSettingsSnapshot();
  ScopedSettingsView settings_scope(std::move(snapshot));
  auto &argument = request.argument;
  int *status_code = &response.status_code;
  /// type: 1 for Surge, 2 for Quantumult X, 3 for Clash domain rule-provider, 4
  /// for Clash ipcidr rule-provider, 5 for Surge DOMAIN-SET, 6 for Clash
  /// classical ruleset
  std::string url = urlSafeBase64Decode(getUrlArg(argument, "url")),
              type = getUrlArg(argument, "type"),
              group = urlSafeBase64Decode(getUrlArg(argument, "group"));
  std::string output_content;
  int type_int = to_int(type, 0);

  if (url.empty() || type.empty() || (type_int == 2 && group.empty()) ||
      (type_int < 1 || type_int > 6)) {
    *status_code = 400;
    return "Invalid request: missing or invalid ruleset parameters.\n"
           "无效请求：规则集参数缺失或无效。\n"
           "Required: url and type=1..6; group is required when type=2.\n"
           "必须提供 url 和 type=1..6；当 type=2 时还必须提供 group。";
  }

  string_array vArray = split(url, "|");
  for (std::string &x : vArray)
    x.insert(0, "ruleset,");
  std::vector<RulesetContent> rca;
  RulesetConfigs confs = INIBinding::from<RulesetConfig>::from_ini(vArray);
  refreshRulesets(confs, rca, FetchContext::PublicRequest);
  bool has_content = false;
  for (RulesetContent &x : rca) {
    std::string content;
    try {
      content = waitWithoutCpuPermit([&] { return x.rule_content.get(); });
    } catch (const ExecutorSubmitError &error) {
      response.content_type = "text/plain; charset=utf-8";
      response.headers["Cache-Control"] = "private, no-store";
      switch (error.status()) {
      case ExecutorSubmitStatus::Deadline:
        *status_code = 504;
        if (request.context) {
          request.context->requestCancellation(
              RequestCancellationReason::Deadline);
          request.context->suggestFailure(RequestFailureAttribution::Client);
        }
        return "Gateway timeout: ruleset processing exceeded the request "
               "deadline.\n网关超时：规则集处理已超过请求截止时间。\n";
      case ExecutorSubmitStatus::Cancelled:
        if (request.context &&
            request.context->cancellationToken().reason() ==
                RequestCancellationReason::Shutdown) {
          *status_code = 503;
          request.context->suggestFailure(RequestFailureAttribution::Server);
          return "Service is shutting down.\n服务正在关闭。\n";
        }
        *status_code = 499;
        if (request.context)
          request.context->suggestFailure(RequestFailureAttribution::Client);
        return "Client closed request during ruleset processing.\n"
               "客户端在规则集处理期间关闭了请求。\n";
      case ExecutorSubmitStatus::QueueFull:
      case ExecutorSubmitStatus::Recursive:
        response.headers["Retry-After"] = "1";
        if (request.context)
          request.context->suggestFailure(RequestFailureAttribution::Capacity);
        *status_code = 503;
        return "Service temporarily unavailable: ruleset capacity is full.\n"
               "服务暂时不可用：规则集处理容量已满。\n";
      case ExecutorSubmitStatus::Stopping:
        *status_code = 503;
        if (request.context)
          request.context->suggestFailure(RequestFailureAttribution::Server);
        return "Service is shutting down.\n服务正在关闭。\n";
      case ExecutorSubmitStatus::Accepted:
        throw;
      }
    } catch (const std::future_error &) {
      *status_code = 503;
      response.content_type = "text/plain; charset=utf-8";
      response.headers["Cache-Control"] = "private, no-store";
      if (request.context)
        request.context->suggestFailure(RequestFailureAttribution::Server);
      return "Service is shutting down.\n服务正在关闭。\n";
    }
    const bool native_domains = type_int == 3 && x.rule_type == RULESET_CLASH_DOMAIN;
    try {
      content = convertRulesetSource(x, content, std::numeric_limits<size_t>::max(),
                                    {.domain_regex = type_int == 4 || type_int == 6,
                                     .native_domains = native_domains});
      if (content.empty()) continue;
      has_content = true;
      appendRulesetOutput(output_content, std::move(content), type_int, group,
                          {ClashRuleTypes, SurgeRuleTypes, QuanXRuleTypes}, native_domains);
    } catch (const RulesetConversionError &error) {
      *status_code = 400;
      return std::string("Cannot convert ruleset / 无法转换规则集：") + error.what();
    }
  }

  if (!has_content) {
    *status_code = 400;
    return "Invalid request: no valid rules were found in the supplied "
           "ruleset source.\n"
           "无效请求：提供的规则集来源中未找到有效规则。\n"
           "Please check whether the URL is reachable and the ruleset type "
           "matches the content.\n"
           "请检查链接是否可访问，以及规则集类型是否与内容匹配。";
  }

  return finishRulesetOutput(std::move(output_content), type_int);
}

static std::string subconverter_impl(Request &request, Response &response,
                                     const Settings &settings,
                                     RuleConversionStats *rule_stats = nullptr);

namespace {

struct CoalescedResponse {
  int status_code = 200;
  std::string content_type;
  string_icase_map headers;
  shared_response_body body;
  std::string fallback_body;
  bool capacity_rejected = false;
  uint64_t rule_conversions = 0;
};

using SharedCoalescedResponse = std::shared_ptr<const CoalescedResponse>;

struct InflightSubRequest {
  std::mutex mutex;
  std::condition_variable cv;
  std::string owner_request_id;
  std::shared_ptr<RequestContext> work_context;
  std::atomic<uint32_t> consumers{1};
  bool done = false;
  SharedCoalescedResponse result;
  std::exception_ptr exception;

  uint32_t tryAddConsumer() noexcept {
    uint32_t current = consumers.load(std::memory_order_acquire);
    while (current != 0 && current != UINT32_MAX) {
      if (consumers.compare_exchange_weak(current, current + 1,
                                          std::memory_order_acq_rel,
                                          std::memory_order_acquire))
        return current + 1;
    }
    return 0;
  }

  uint32_t releaseConsumer() noexcept {
    uint32_t current = consumers.load(std::memory_order_acquire);
    while (current != 0) {
      if (consumers.compare_exchange_weak(current, current - 1,
                                          std::memory_order_acq_rel,
                                          std::memory_order_acquire))
        return current - 1;
    }
    return 0;
  }
};

struct InflightConsumerState {
  explicit InflightConsumerState(std::shared_ptr<InflightSubRequest> call)
      : call(std::move(call)) {}

  void release() noexcept {
    bool expected = false;
    if (!released.compare_exchange_strong(expected, true,
                                          std::memory_order_acq_rel,
                                          std::memory_order_acquire))
      return;
    if (!call)
      return;
    const uint32_t remaining = call->releaseConsumer();
    if (call->work_context)
      call->work_context->setConsumerCount(remaining);
    bool done = false;
    {
      std::lock_guard<std::mutex> lock(call->mutex);
      done = call->done;
    }
    if (remaining == 0 && !done && call->work_context)
      call->work_context->requestCancellation(
          RequestCancellationReason::NoConsumers);
  }

  std::shared_ptr<InflightSubRequest> call;
  std::atomic<bool> released{false};
};

struct InflightConsumerGuard {
  InflightConsumerGuard(std::shared_ptr<InflightSubRequest> call,
                        const std::shared_ptr<RequestContext> &client_context)
      : state(std::make_shared<InflightConsumerState>(std::move(call))) {
    if (client_context) {
      const std::weak_ptr<InflightConsumerState> weak_state = state;
      cancellation_registration = client_context->registerCancellationCallback(
          [weak_state] {
            if (auto current = weak_state.lock())
              current->release();
          });
    }
  }
  ~InflightConsumerGuard() {
    cancellation_registration.reset();
    release();
  }

  void release() noexcept {
    if (state)
      state->release();
  }

  InflightConsumerGuard(const InflightConsumerGuard &) = delete;
  InflightConsumerGuard &operator=(const InflightConsumerGuard &) = delete;

  std::shared_ptr<InflightConsumerState> state;
  RequestCancellationRegistration cancellation_registration;
};

struct CachedSubResponse {
  SharedCoalescedResponse result;
  std::chrono::steady_clock::time_point expires_at;
  uint64_t bytes = 0;
  uint64_t sequence = 0;
};

static std::mutex g_sub_inflight_mutex;
static std::map<std::string, std::shared_ptr<InflightSubRequest>>
    g_sub_inflight;
static std::mutex g_sub_response_cache_mutex;
static std::map<std::string, CachedSubResponse> g_sub_response_cache;
static uint64_t g_sub_response_cache_bytes = 0;
static uint64_t g_sub_response_cache_sequence = 0;
static std::atomic<uint64_t> g_sub_response_cache_limit{0};
static std::atomic<bool> g_sub_response_cache_growth_frozen{false};

static void eraseInflightSubRequest(
    const std::string &key,
    const std::shared_ptr<InflightSubRequest> &expected_call) {
  std::lock_guard<std::mutex> lock(g_sub_inflight_mutex);
  auto iter = g_sub_inflight.find(key);
  if (iter != g_sub_inflight.end() && iter->second == expected_call)
    g_sub_inflight.erase(iter);
}

static std::map<std::string, CachedSubResponse>::iterator
eraseSubResponseCacheEntry(
    std::map<std::string, CachedSubResponse>::iterator iter) {
  const uint64_t bytes = iter->second.bytes;
  g_sub_response_cache_bytes =
      bytes <= g_sub_response_cache_bytes
          ? g_sub_response_cache_bytes - bytes
          : 0;
  return g_sub_response_cache.erase(iter);
}

static uint64_t subResponseCacheMaxBytes() {
  const uint64_t applied =
      g_sub_response_cache_limit.load(std::memory_order_acquire);
  if (applied != 0)
    return applied;
  static const uint64_t limit = [] {
    const std::string configured =
        getEnv("SUBCONVERTER_RESPONSE_CACHE_MAX_BYTES");
    if (configured.empty())
      return UINT64_C(8) * 1024 * 1024;
    try {
      return static_cast<uint64_t>(std::clamp<unsigned long long>(
          std::stoull(configured), 1024, UINT64_C(64) * 1024 * 1024));
    } catch (...) {
      return UINT64_C(8) * 1024 * 1024;
    }
  }();
  return limit;
}

static std::string applyCoalescedToResponse(
    const CoalescedResponse &result,
    const std::shared_ptr<RequestContext> &client_context,
    Response &response) {
  response.status_code = result.status_code;
  response.content_type = result.content_type;
  response.headers = result.headers;
  response.shared_body = result.body;
  if (result.capacity_rejected && client_context)
    client_context->setFinalFailureAttribution(
        RequestFailureAttribution::Capacity);
  return result.body ? std::string() : result.fallback_body;
}

static SharedCoalescedResponse makeCoalescedResult(
    std::string &&body, Response &&response, uint64_t rule_conversions,
    bool capacity_rejected = false) {
  auto result = std::make_shared<CoalescedResponse>();
  result->capacity_rejected = capacity_rejected;
  result->body = std::move(response.shared_body);
  if (!result->body)
    result->body = tryMakeRetainedResponseBody(std::move(body));
  if (!result->body) {
    if (const std::shared_ptr<RequestContext> context =
            captureCurrentRequestContext())
      context->suggestFailure(RequestFailureAttribution::Capacity);
    response.status_code = 503;
    response.content_type = "text/plain; charset=utf-8";
    response.headers = {{"Cache-Control", "private, no-store"},
                        {"Retry-After", "1"}};
    result->fallback_body =
        "Service temporarily unavailable: retained response byte capacity "
        "is full.\n服务暂时不可用：响应字节容量已满。\n";
    result->capacity_rejected = true;
  }
  result->status_code = response.status_code;
  result->content_type = std::move(response.content_type);
  result->headers = std::move(response.headers);
  result->rule_conversions = result->body ? rule_conversions : 0;
  return result;
}

static void pruneExpiredSubResponseCache(
    std::chrono::steady_clock::time_point now) {
  for (auto iter = g_sub_response_cache.begin();
       iter != g_sub_response_cache.end();) {
    if (iter->second.expires_at <= now) {
      iter = eraseSubResponseCacheEntry(iter);
    } else
      ++iter;
  }
}

static uint64_t coalescedResponseBytes(const CoalescedResponse &result) {
  uint64_t bytes = (result.body ? result.body->content.capacity()
                                : result.fallback_body.capacity()) +
                   result.content_type.capacity();
  for (const auto &[name, value] : result.headers)
    bytes += name.capacity() + value.capacity();
  return bytes;
}

static void evictOldestSubResponseCacheEntry() {
  if (g_sub_response_cache.empty())
    return;
  auto oldest = std::min_element(
      g_sub_response_cache.begin(), g_sub_response_cache.end(),
      [](const auto &left, const auto &right) {
        return left.second.sequence < right.second.sequence;
      });
  eraseSubResponseCacheEntry(oldest);
}

static bool getCachedSubResponse(const std::string &key,
                                 SharedCoalescedResponse &result,
                                 const Settings &settings) {
  if (settings.responseCacheTtl <= 0)
    return false;

  auto now = std::chrono::steady_clock::now();
  std::lock_guard<std::mutex> lock(g_sub_response_cache_mutex);
  auto iter = g_sub_response_cache.find(key);
  if (iter == g_sub_response_cache.end())
    return false;
  if (iter->second.expires_at <= now) {
    eraseSubResponseCacheEntry(iter);
    return false;
  }
  result = iter->second.result;
  iter->second.sequence = ++g_sub_response_cache_sequence;
  return true;
}

static void storeCachedSubResponse(const std::string &key,
                                   const SharedCoalescedResponse &result,
                                   const Settings &settings) {
  if (settings.responseCacheTtl <= 0 || !result || result->status_code != 200)
    return;
  if (g_sub_response_cache_growth_frozen.load(std::memory_order_acquire))
    return;
  const auto cache_control = result->headers.find("Cache-Control");
  if (cache_control != result->headers.end() &&
      toLower(cache_control->second).find("no-store") != std::string::npos)
    return;

  int ttl = std::min(settings.responseCacheTtl, 5);
  if (ttl <= 0)
    return;

  auto now = std::chrono::steady_clock::now();
  std::lock_guard<std::mutex> lock(g_sub_response_cache_mutex);
  if (g_sub_response_cache_growth_frozen.load(std::memory_order_acquire))
    return;
  pruneExpiredSubResponseCache(now);
  const uint64_t bytes = coalescedResponseBytes(*result);
  const uint64_t max_bytes = subResponseCacheMaxBytes();
  if (bytes > max_bytes)
    return;
  auto existing = g_sub_response_cache.find(key);
  if (existing != g_sub_response_cache.end())
    eraseSubResponseCacheEntry(existing);
  while (!g_sub_response_cache.empty() &&
         ((force_max_memory::limit.load(std::memory_order_acquire) == 0 &&
           g_sub_response_cache.size() >= 2048) ||
          g_sub_response_cache_bytes > max_bytes - bytes))
    evictOldestSubResponseCacheEntry();
  CachedSubResponse cached;
  cached.result = result;
  cached.expires_at = now + std::chrono::seconds(ttl);
  cached.bytes = bytes;
  cached.sequence = ++g_sub_response_cache_sequence;
  g_sub_response_cache_bytes += bytes;
  g_sub_response_cache.emplace(key, std::move(cached));
}

static std::string runSubconverterImplWithRetry(const Request &original,
                                                Response &response,
                                                const Settings &settings,
                                                RuleConversionStats *stats) {
  Request first_request = original;
  Response first_response;
  RuleConversionStats first_stats;
  std::string body = subconverter_impl(first_request, first_response, settings,
                                       stats ? &first_stats : nullptr);
  if (first_response.status_code < 500 || !settings.coalesceRetryOn5xx) {
    if (stats)
      *stats = first_stats;
    response = first_response;
    return body;
  }
  if (original.context &&
      (original.context->cancellationToken().isCancellationRequested() ||
       original.context->deadlineExceeded())) {
    if (stats)
      *stats = first_stats;
    response = first_response;
    return body;
  }

  writeLog(LOG_LEVEL_WARNING,
           "/sub 请求首次转换返回 5xx，正在进行一次服务端内部重试。");
  Request retry_request = original;
  Response retry_response;
  RuleConversionStats retry_stats;
  std::string retry_body = subconverter_impl(retry_request, retry_response,
                                             settings,
                                             stats ? &retry_stats : nullptr);
  if (retry_response.status_code < 500) {
    if (stats)
      *stats = retry_stats;
    response = retry_response;
    return retry_body;
  }

  if (stats)
    *stats = first_stats;
  response = first_response;
  return body;
}

static std::string runScheduledConversion(
    Request &request, Response &response, const SettingsSnapshot &snapshot,
    RuleConversionStats *stats, bool with_retry,
    std::shared_ptr<RequestContext> admission_context = {});

enum class AsyncInflightPhase {
  Accepting,
  Publishing,
  Done,
  Abandoned,
};

struct AsyncInflightSubRequest;

struct AsyncSubRequestConsumer {
  uint64_t id = 0;
  bool follower = false;
  std::atomic<bool> waiting_counted{false};
  std::shared_ptr<RequestContext> context;
  statistics::SubscriptionConversionMetadata statistics_metadata;
  ConversionService::Completion completion;
  std::weak_ptr<AsyncInflightSubRequest> call;
  RequestCancellationRegistration cancellation_registration;
  std::atomic<bool> completion_claimed{false};
  std::atomic<bool> detached{false};
};

struct AsyncInflightSubRequest {
  std::mutex mutex;
  AsyncInflightPhase phase = AsyncInflightPhase::Accepting;
  std::string key;
  std::string owner_request_id;
  std::shared_ptr<RequestContext> work_context;
  std::unordered_map<uint64_t, std::shared_ptr<AsyncSubRequestConsumer>>
      consumers;
  uint64_t next_consumer_id = 1;
  SharedCoalescedResponse result;
  OwnerAdmissionLease owner_admission;
  std::atomic<bool> active_released{false};
};

std::mutex g_async_sub_inflight_mutex;
std::map<std::string, std::shared_ptr<AsyncInflightSubRequest>>
    g_async_sub_inflight;
std::atomic<uint64_t> g_async_singleflight_active_owners{0};
std::atomic<uint64_t> g_async_singleflight_waiting_followers{0};
std::atomic<uint64_t> g_async_singleflight_owners_created{0};
std::atomic<uint64_t> g_async_singleflight_followers_attached{0};
std::atomic<uint64_t> g_async_singleflight_followers_cancelled{0};
std::atomic<uint64_t> g_async_singleflight_no_consumer_cancellations{0};
std::atomic<uint64_t> g_async_singleflight_owner_flow_rejections{0};

static SharedCoalescedResponse executePreparedSubRequestOwner(
    Request &request, const PreparedSubRequest &prepared,
    RuleConversionStats *stats,
    std::shared_ptr<RequestContext> admission_context = {}) {
  ScopedSettingsView settings_scope(prepared.settings);
  Response owner_response;
  std::string body = runScheduledConversion(
      request, owner_response, prepared.settings, stats, true,
      std::move(admission_context));
  body = finalizeSubResponse(request, owner_response, std::move(body),
                             prepared.age);
  return makeCoalescedResult(std::move(body), std::move(owner_response),
                             stats ? stats->rules : 0);
}

static std::string subconverterEntry(Request &request, Response &response,
                                     bool track) {
  std::string early_body;
  PreparedSubRequest prepared =
      prepareSubRequest(request, response, early_body);
  if (prepared.early_complete)
    return early_body;

  ScopedSettingsView settings_scope(prepared.settings);
  const Settings &settings = *prepared.settings;
  if (!prepared.coalesce) {
    RuleConversionStats stats;
    std::string body = runScheduledConversion(
        request, response, prepared.settings, track ? &stats : nullptr, false);
    body = finalizeSubResponse(request, response, std::move(body), prepared.age);
    recordTrackedSubRequest(track, request, response, stats.rules);
    return body;
  }

  SharedCoalescedResponse cached_result;
  if (!prepared.explain_request &&
      getCachedSubResponse(prepared.key, cached_result, settings)) {
    writeLog(LOG_LEVEL_DEBUG, "/sub 响应微缓存命中。");
    if (request.context)
      request.context->setCostClass(RequestCostClass::Low);
    if (request.context)
      request.context->markWorkAdmitted();
    std::string body = applyCoalescedToResponse(
        *cached_result, request.context, response);
    recordTrackedSubRequest(track, request, response,
                            cached_result->rule_conversions);
    return body;
  }

  std::shared_ptr<InflightSubRequest> call;
  bool owner = false;
  uint32_t follower_consumers = 0;
  {
    std::lock_guard<std::mutex> lock(g_sub_inflight_mutex);
    auto iter = g_sub_inflight.find(prepared.key);
    if (iter != g_sub_inflight.end()) {
      follower_consumers = iter->second->tryAddConsumer();
      if (follower_consumers != 0) {
        call = iter->second;
      } else {
        g_sub_inflight.erase(iter);
      }
    }
    if (!call) {
      call = std::make_shared<InflightSubRequest>();
      call->owner_request_id = currentLogRequestId();
      const auto work_started = RequestContext::Clock::now();
      const auto configured_deadline =
          work_started + std::chrono::milliseconds(
                             std::max(1, settings.requestDeadlineMs));
      const auto absolute_deadline =
          request.context &&
                  request.context->deadline() !=
                      RequestContext::Clock::time_point::max()
              ? std::min(configured_deadline,
                         request.context->deadline())
              : configured_deadline;
      call->work_context = std::make_shared<RequestContext>(
          call->owner_request_id, work_started, absolute_deadline,
          RequestContextKind::InternalWork);
      call->work_context->setConsumerCount(1);
      if (request.context) {
        request.context->setSingleflightRole(RequestSingleflightRole::Owner);
        request.context->setConsumerCount(1);
      }
      g_sub_inflight.emplace(prepared.key, call);
      owner = true;
    }
  }

  if (!owner) {
    if (request.context)
      request.context->markWorkAdmitted();
    if (request.context)
      request.context->setSingleflightRole(RequestSingleflightRole::Follower);
    if (call->work_context)
      call->work_context->setConsumerCount(follower_consumers);
    InflightConsumerGuard consumer_guard(call, request.context);
    writeLog(LOG_LEVEL_INFO,
             "SUB_REQUEST_COALESCED owner_request_id=" +
                 (call->owner_request_id.empty() ? "unavailable"
                                                 : call->owner_request_id));
    std::optional<RequestCancellationResponse> follower_cancellation =
        waitWithoutCpuPermit([&]()
                                 -> std::optional<
                                     RequestCancellationResponse> {
          std::unique_lock<std::mutex> lock(call->mutex);
          while (!call->done) {
            RequestCancellationResponse cancellation_response;
            if (requestCancellationResponse(request.context,
                                            cancellation_response))
              return cancellation_response;
            auto wake = RequestContext::Clock::now() +
                        std::chrono::milliseconds(10);
            if (request.context &&
                request.context->deadline() !=
                    RequestContext::Clock::time_point::max())
              wake = std::min(wake, request.context->deadline());
            call->cv.wait_until(lock, wake);
          }
          return std::nullopt;
        });
    if (follower_cancellation) {
      response.status_code = follower_cancellation->status_code;
      response.content_type = "text/plain; charset=utf-8";
      response.headers = std::move(follower_cancellation->headers);
      return std::move(follower_cancellation->body);
    }
    if (call->exception)
      std::rethrow_exception(call->exception);
    if (request.context) {
      if (call->work_context)
        request.context->setCostClass(call->work_context->costClass());
    }
    std::string body = applyCoalescedToResponse(
        *call->result, request.context, response);
    recordTrackedSubRequest(track, request, response,
                            call->result->rule_conversions);
    return body;
  }

  InflightConsumerGuard consumer_guard(call, request.context);
  try {
    writeLog(LOG_LEVEL_DEBUG, "/sub 请求成为同 key 转换 owner。");
    Request work_request = request;
    work_request.context = call->work_context;
    ScopedRequestContext work_scope(call->work_context);
    RuleConversionStats stats;
    SharedCoalescedResponse result = executePreparedSubRequestOwner(
        work_request, prepared, track ? &stats : nullptr, request.context);
    if (request.context && call->work_context)
      request.context->setCostClass(call->work_context->costClass());
    std::string response_body = applyCoalescedToResponse(
        *result, request.context, response);
    {
      std::lock_guard<std::mutex> lock(call->mutex);
      call->result = result;
      call->done = true;
    }
    if (!prepared.age.requested && !prepared.explain_request)
      storeCachedSubResponse(prepared.key, result, settings);
    eraseInflightSubRequest(prepared.key, call);
    call->cv.notify_all();
    recordTrackedSubRequest(track, request, response,
                            result->rule_conversions);
    return response_body;
  } catch (...) {
    {
      std::lock_guard<std::mutex> lock(call->mutex);
      call->exception = std::current_exception();
      call->done = true;
    }
    eraseInflightSubRequest(prepared.key, call);
    call->cv.notify_all();
    throw;
  }
}

} // namespace

namespace {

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

WorkloadScheduler &conversionScheduler();

WorkloadScheduler &compatibilityRequestFlowScheduler() {
  const Settings &settings = effectiveSettings();
  const unsigned int hardware_threads =
      std::max(1U, std::thread::hardware_concurrency());
  const std::size_t workers = static_cast<std::size_t>(
      std::clamp(std::min(settings.maxConcurThreads,
                          static_cast<int>(hardware_threads)),
                 1, INT_MAX));
  const std::size_t entries = static_cast<std::size_t>(
      std::max(settings.maxPendingConns, 1));
  static WorkloadScheduler scheduler(
      workers, entries, requestAdmissionSnapshot().max_bytes);
  compatibility_request_flow_instance.store(&scheduler,
                                             std::memory_order_release);
  if (conversion_shutdown_requested.load(std::memory_order_acquire))
    scheduler.requestShutdown(true);
  return scheduler;
}

WorkloadScheduler &conversionScheduler() {
  const Settings &settings = effectiveSettings();
  const unsigned int hardware_threads =
      std::max(1U, std::thread::hardware_concurrency());
  const std::size_t workers = static_cast<std::size_t>(
      std::clamp(std::min(settings.maxConcurThreads,
                          static_cast<int>(hardware_threads)),
                 1, INT_MAX));
  const std::size_t entries = static_cast<std::size_t>(
      std::max(settings.maxPendingConns, 1));
  const ResourceControlSnapshot resources = resourceControlSnapshot();
  const bool force_max = resources.effective_mode == "force_max" &&
                         resources.calculated_force_max_budget.valid;
  const std::size_t queue_entries = force_max
      ? static_cast<std::size_t>(std::min<uint64_t>(
            resources.calculated_force_max_budget.flow_queue_entries,
            SIZE_MAX))
      : entries;
  const uint64_t queue_bytes = force_max
      ? resources.calculated_force_max_budget.flow_queue_bytes
      : requestAdmissionSnapshot().max_bytes;
  static WorkloadScheduler scheduler(workers, queue_entries,
                                     queue_bytes);
  conversion_scheduler_instance.store(&scheduler, std::memory_order_release);
  if (conversion_shutdown_requested.load(std::memory_order_acquire))
    scheduler.requestShutdown(true);
  return scheduler;
}

RequestCostClass estimateConversionCost(const Request &request) {
  const std::string target = getUrlArg(request.argument, "target");
  const std::string url = getUrlArg(request.argument, "url");
  const bool list = isTruthyRequestValue(getUrlArg(request.argument, "list"));
  const bool script =
      isTruthyRequestValue(getUrlArg(request.argument, "script"));
  const bool expand =
      isTruthyRequestValue(getUrlArg(request.argument, "expand"));
  const bool multiple = url.find('|') != std::string::npos;
  const bool external_config =
      !getUrlArg(request.argument, "config").empty();
  static constexpr const char *transform_parameters[] = {
      "include", "exclude", "rename", "emoji", "add_emoji",
      "remove_emoji", "append_type", "sort", "filter_deprecated",
      "udp", "tfo", "scv", "tls13", "group", "ruleprepend",
      "ruleappend", "ruleset", "provider_headers"};
  bool transformation = false;
  for (const char *name : transform_parameters) {
    if (!getUrlArg(request.argument, name).empty()) {
      transformation = true;
      break;
    }
  }
  if (script || expand || multiple || external_config || transformation)
    return RequestCostClass::High;
  (void)target;
  (void)list;
  return RequestCostClass::Medium;
}

ConversionResult schedulerFailureResult(Request &request,
                                        SchedulerSubmitStatus status) {
  int http_status = 503;
  std::string body =
      "Service temporarily unavailable: conversion capacity is full.\n"
      "服务暂时不可用：转换容量已满。\n";
  string_icase_map headers{{"Cache-Control", "private, no-store"}};
  switch (status) {
  case SchedulerSubmitStatus::Deadline:
    http_status = 504;
    body = "Gateway timeout: request deadline exceeded before conversion.\n"
           "网关超时：请求在转换开始前已超过截止时间。\n";
    if (request.context) {
      request.context->requestCancellation(RequestCancellationReason::Deadline);
      request.context->suggestFailure(RequestFailureAttribution::Client);
    }
    break;
  case SchedulerSubmitStatus::Cancelled:
    http_status = 499;
    body = "Client closed request before conversion started.\n"
           "客户端在转换开始前关闭了请求。\n";
    if (request.context) {
      request.context->requestCancellation(
          RequestCancellationReason::ClientDisconnected);
      request.context->suggestFailure(RequestFailureAttribution::Client);
    }
    break;
  case SchedulerSubmitStatus::EntryLimit:
  case SchedulerSubmitStatus::ByteLimit:
    headers.emplace("Retry-After", "1");
    if (request.context)
      request.context->suggestFailure(RequestFailureAttribution::Capacity);
    break;
  case SchedulerSubmitStatus::Stopping:
    body = "Service is shutting down.\n服务正在关闭。\n";
    if (request.context)
      request.context->suggestFailure(RequestFailureAttribution::Server);
    break;
  case SchedulerSubmitStatus::Accepted:
    break;
  }
  return ConversionResult(http_status, "text/plain; charset=utf-8",
                          std::move(headers), std::move(body));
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

ConversionResult executorFailureResult(Request &request,
                                       ExecutorSubmitStatus status) {
  int http_status = 503;
  std::string body =
      "Service temporarily unavailable: ruleset capacity is full.\n"
      "服务暂时不可用：规则集处理容量已满。\n";
  string_icase_map headers{{"Cache-Control", "private, no-store"}};
  switch (status) {
  case ExecutorSubmitStatus::Deadline:
    http_status = 504;
    body = "Gateway timeout: ruleset processing exceeded the request "
           "deadline.\n网关超时：规则集处理已超过请求截止时间。\n";
    if (request.context) {
      request.context->requestCancellation(RequestCancellationReason::Deadline);
      request.context->suggestFailure(RequestFailureAttribution::Client);
    }
    break;
  case ExecutorSubmitStatus::Cancelled:
    if (request.context &&
        request.context->cancellationToken().reason() ==
            RequestCancellationReason::Shutdown) {
      body = "Service is shutting down.\n服务正在关闭。\n";
      request.context->suggestFailure(RequestFailureAttribution::Server);
    } else {
      http_status = 499;
      body = "Client closed request during ruleset processing.\n"
             "客户端在规则集处理期间关闭了请求。\n";
      if (request.context)
        request.context->suggestFailure(RequestFailureAttribution::Client);
    }
    break;
  case ExecutorSubmitStatus::QueueFull:
  case ExecutorSubmitStatus::Recursive:
    headers.emplace("Retry-After", "1");
    if (request.context)
      request.context->suggestFailure(RequestFailureAttribution::Capacity);
    break;
  case ExecutorSubmitStatus::Stopping:
    body = "Service is shutting down.\n服务正在关闭。\n";
    if (request.context)
      request.context->suggestFailure(RequestFailureAttribution::Server);
    break;
  case ExecutorSubmitStatus::Accepted:
    break;
  }
  return ConversionResult(http_status, "text/plain; charset=utf-8",
                          std::move(headers), std::move(body));
}

std::string runScheduledConversion(
    Request &request, Response &response, const SettingsSnapshot &snapshot,
    RuleConversionStats *stats, bool with_retry,
    std::shared_ptr<RequestContext> admission_context) {
  const std::shared_ptr<RequestContext> admitted_context =
      admission_context ? std::move(admission_context) : request.context;
  if (cooperativeCpuPermitActive()) {
    if (admitted_context)
      admitted_context->markWorkAdmitted();
    ScopedSettingsView settings_scope(snapshot);
    if (with_retry)
      return runSubconverterImplWithRetry(request, response, *snapshot, stats);
    return subconverter_impl(request, response, *snapshot, stats);
  }
  const std::string scheduler_mode =
      toLower(getEnv("SUBCONVERTER_CONVERSION_SCHEDULER"));
  if (scheduler_mode == "direct") {
    if (admitted_context)
      admitted_context->markWorkAdmitted();
    if (with_retry)
      return runSubconverterImplWithRetry(request, response, *snapshot, stats);
    return subconverter_impl(request, response, *snapshot, stats);
  }
  if (!scheduler_mode.empty() && scheduler_mode != "bounded") {
    static std::atomic<bool> invalid_mode_logged{false};
    bool expected = false;
    if (invalid_mode_logged.compare_exchange_strong(expected, true))
      writeLog(LOG_LEVEL_ERROR,
               "CONVERSION_SCHEDULER_INVALID value_length=" +
                   std::to_string(scheduler_mode.size()) +
                   " fallback=direct");
    if (admitted_context)
      admitted_context->markWorkAdmitted();
    if (with_retry)
      return runSubconverterImplWithRetry(request, response, *snapshot, stats);
    return subconverter_impl(request, response, *snapshot, stats);
  }
  const RequestCostClass cost = estimateConversionCost(request);
  if (request.context)
    request.context->setCostClass(cost);
  writeLog(LOG_LEVEL_DEBUG,
           "CONVERSION_ADMISSION cost=" +
               std::string(requestCostClassName(cost)));
  const uint64_t bytes = request.context
                             ? request.context->estimatedBytes()
                             : static_cast<uint64_t>(request.postdata.size());
  const auto deadline = request.context
                            ? request.context->deadline()
                            : RequestContext::Clock::time_point::max();
  const RequestCancellationToken cancellation =
      request.context ? request.context->cancellationToken()
                      : RequestCancellationToken();
  const std::shared_ptr<RequestContext> context = request.context;
  const auto queued_at = RequestContext::Clock::now();
  auto submission = conversionScheduler().submit(
      cost, bytes, deadline, cancellation,
      [&request, &response, snapshot, stats, with_retry, context,
       queued_at]() -> std::string {
        ScopedSettingsView settings_scope(snapshot);
        ScopedRequestContext request_scope(context);
        ScopedLogRequestContext log_scope(context ? context->requestId()
                                                   : std::string());
        if (context) {
          context->addStageDuration(RequestStage::Queue,
                                    RequestContext::Clock::now() - queued_at);
          context->setCurrentStage(RequestStage::Parse);
        }
        if (with_retry)
          return runSubconverterImplWithRetry(request, response, *snapshot,
                                              stats);
        return subconverter_impl(request, response, *snapshot, stats);
      });
  if (submission.status == SchedulerSubmitStatus::Accepted) {
    if (admitted_context)
      admitted_context->markWorkAdmitted();
    try {
      return submission.future.get();
    } catch (const SchedulerSubmitError &error) {
      ConversionResult failure =
          schedulerFailureResult(request, error.status());
      response.status_code = failure.statusCode();
      response.content_type = std::move(failure).releaseContentType();
      response.headers = std::move(failure).releaseHeaders();
      return std::move(failure).releaseBody();
    } catch (const ExecutorSubmitError &error) {
      ConversionResult failure =
          executorFailureResult(request, error.status());
      response.status_code = failure.statusCode();
      response.content_type = std::move(failure).releaseContentType();
      response.headers = std::move(failure).releaseHeaders();
      return std::move(failure).releaseBody();
    } catch (const std::future_error &) {
      ConversionResult failure = executorFailureResult(
          request, ExecutorSubmitStatus::Stopping);
      response.status_code = failure.statusCode();
      response.content_type = std::move(failure).releaseContentType();
      response.headers = std::move(failure).releaseHeaders();
      return std::move(failure).releaseBody();
    }
  }
  ConversionResult failure =
      schedulerFailureResult(request, submission.status);
  response.status_code = failure.statusCode();
  response.content_type = std::move(failure).releaseContentType();
  response.headers = std::move(failure).releaseHeaders();
  return std::move(failure).releaseBody();
}

} // namespace

static ConversionResult makeConversionResult(Response response,
                                             std::string body) {
  if (response.shared_body)
    return ConversionResult(response.status_code,
                            std::move(response.content_type),
                            std::move(response.headers),
                            std::move(response.shared_body));
  return ConversionResult(response.status_code,
                          std::move(response.content_type),
                          std::move(response.headers), std::move(body));
}

ConversionResult ConversionService::convertSubscription(
    Request &request, bool track_statistics) const {
  if (conversion_shutdown_requested.load(std::memory_order_acquire))
    return schedulerFailureResult(request, SchedulerSubmitStatus::Stopping);
  Response response;
  std::string body =
      subconverterEntry(request, response, track_statistics);
  return makeConversionResult(std::move(response), std::move(body));
}

const ConversionService &defaultConversionService() {
  static const ConversionService service;
  return service;
}

namespace {

void eraseAsyncInflightSubRequest(
    const std::shared_ptr<AsyncInflightSubRequest> &call) noexcept {
  if (!call)
    return;
  std::lock_guard<std::mutex> lock(g_async_sub_inflight_mutex);
  auto iter = g_async_sub_inflight.find(call->key);
  if (iter != g_async_sub_inflight.end() && iter->second == call)
    g_async_sub_inflight.erase(iter);
}

void releaseAsyncInflightOwner(
    const std::shared_ptr<AsyncInflightSubRequest> &call) noexcept {
  if (!call ||
      call->active_released.exchange(true, std::memory_order_acq_rel))
    return;
  OwnerAdmissionLease admission;
  {
    std::lock_guard<std::mutex> lock(call->mutex);
    admission = std::move(call->owner_admission);
  }
  admission.reset();
  g_async_singleflight_active_owners.fetch_sub(1,
                                                std::memory_order_relaxed);
}

void detachAsyncSubRequestConsumer(
    const std::shared_ptr<AsyncSubRequestConsumer> &consumer,
    bool cancelled) noexcept {
  if (!consumer || consumer->detached.exchange(true, std::memory_order_acq_rel))
    return;
  const std::shared_ptr<AsyncInflightSubRequest> call = consumer->call.lock();
  if (!call) {
    if (consumer->waiting_counted.exchange(false,
                                            std::memory_order_acq_rel)) {
      g_async_singleflight_waiting_followers.fetch_sub(
          1, std::memory_order_relaxed);
    }
    if (consumer->follower && cancelled)
      g_async_singleflight_followers_cancelled.fetch_add(
          1, std::memory_order_relaxed);
    return;
  }
  bool cancel_owner = false;
  bool counted_waiting = false;
  uint32_t remaining = 0;
  {
    std::lock_guard<std::mutex> lock(call->mutex);
    call->consumers.erase(consumer->id);
    counted_waiting = consumer->waiting_counted.exchange(
        false, std::memory_order_acq_rel);
    remaining = static_cast<uint32_t>(std::min<std::size_t>(
        call->consumers.size(), std::numeric_limits<uint32_t>::max()));
    if (call->work_context)
      call->work_context->setConsumerCount(remaining);
    if (remaining == 0 && call->phase == AsyncInflightPhase::Accepting) {
      call->phase = AsyncInflightPhase::Abandoned;
      cancel_owner = true;
    }
  }
  if (counted_waiting) {
    g_async_singleflight_waiting_followers.fetch_sub(
        1, std::memory_order_relaxed);
  }
  if (consumer->follower && cancelled)
    g_async_singleflight_followers_cancelled.fetch_add(
        1, std::memory_order_relaxed);
  if (cancel_owner) {
    g_async_singleflight_no_consumer_cancellations.fetch_add(
        1, std::memory_order_relaxed);
    if (call->work_context)
      call->work_context->requestCancellation(
          RequestCancellationReason::NoConsumers);
    eraseAsyncInflightSubRequest(call);
    releaseAsyncInflightOwner(call);
  }
}

ConversionResult asyncConsumerCancellationResult(
    const std::shared_ptr<RequestContext> &context) {
  RequestCancellationResponse cancellation;
  if (requestCancellationResponse(context, cancellation))
    return ConversionResult(cancellation.status_code,
                            "text/plain; charset=utf-8",
                            std::move(cancellation.headers),
                            std::move(cancellation.body));
  Request failure_request;
  failure_request.context = context;
  return schedulerFailureResult(failure_request,
                                SchedulerSubmitStatus::Cancelled);
}

ConversionResult asyncInternalServerErrorResult(
    const std::shared_ptr<RequestContext> &context) {
  if (context)
    context->suggestFailure(RequestFailureAttribution::Server);
  return ConversionResult(
      500, "text/plain; charset=utf-8",
      {{"Cache-Control", "private, no-store"}},
      "Internal server error while processing request.\n"
      "处理请求时发生内部服务器错误。\n");
}

template <class Factory>
void invokeAsyncSubRequestCompletion(
    ConversionService::Completion completion,
    const std::shared_ptr<RequestContext> &context,
    Factory &&factory) noexcept {
  if (!completion)
    return;
  bool invoked = false;
  try {
    ConversionResult result = std::invoke(std::forward<Factory>(factory));
    invoked = true;
    completion(std::move(result));
  } catch (...) {
    if (invoked)
      return;
    try {
      invoked = true;
      completion(asyncInternalServerErrorResult(context));
    } catch (...) {
    }
  }
}

void completeAsyncSubRequestCancellation(
    const std::shared_ptr<AsyncSubRequestConsumer> &consumer) noexcept {
  if (!consumer ||
      consumer->completion_claimed.exchange(true, std::memory_order_acq_rel))
    return;
  detachAsyncSubRequestConsumer(consumer, true);
  ConversionService::Completion completion = std::move(consumer->completion);
  const std::shared_ptr<RequestContext> context =
      std::exchange(consumer->context, {});
  invokeAsyncSubRequestCompletion(
      std::move(completion), context,
      [&] { return asyncConsumerCancellationResult(context); });
}

void registerAsyncSubRequestCancellation(
    const std::shared_ptr<AsyncSubRequestConsumer> &consumer) {
  if (!consumer || !consumer->context)
    return;
  const std::weak_ptr<AsyncSubRequestConsumer> weak_consumer = consumer;
  consumer->cancellation_registration =
      consumer->context->registerCancellationCallback([weak_consumer] {
        if (auto current = weak_consumer.lock())
          completeAsyncSubRequestCancellation(current);
      });
}

void completeAsyncSubRequestSuccess(
    const std::shared_ptr<AsyncSubRequestConsumer> &consumer,
    const SharedCoalescedResponse &result) noexcept {
  if (!consumer || !result ||
      consumer->completion_claimed.exchange(true, std::memory_order_acq_rel))
    return;
  const std::shared_ptr<AsyncInflightSubRequest> call = consumer->call.lock();
  const std::shared_ptr<RequestContext> context =
      std::exchange(consumer->context, {});
  RequestCancellationResponse cancellation;
  const bool cancelled = requestCancellationResponse(context, cancellation);
  detachAsyncSubRequestConsumer(consumer, cancelled);
  ConversionService::Completion completion = std::move(consumer->completion);
  invokeAsyncSubRequestCompletion(
      std::move(completion), context, [&]() -> ConversionResult {
        if (cancelled)
          return ConversionResult(cancellation.status_code,
                                  "text/plain; charset=utf-8",
                                  std::move(cancellation.headers),
                                  std::move(cancellation.body));
        if (context && call && call->work_context)
          context->setCostClass(call->work_context->costClass());
        Response response;
        std::string body =
            applyCoalescedToResponse(*result, context, response);
        if (response.status_code >= 200 && response.status_code < 300)
          statistics::recordSubscriptionConversion(
              consumer->statistics_metadata, result->rule_conversions);
        return makeConversionResult(std::move(response), std::move(body));
      });
}

void completeAsyncSubRequestFailure(
    const std::shared_ptr<AsyncSubRequestConsumer> &consumer,
    SchedulerSubmitStatus status, const std::exception_ptr &error) noexcept {
  if (!consumer ||
      consumer->completion_claimed.exchange(true, std::memory_order_acq_rel))
    return;
  const std::shared_ptr<RequestContext> context =
      std::exchange(consumer->context, {});
  RequestCancellationResponse cancellation;
  const bool cancelled = requestCancellationResponse(context, cancellation);
  detachAsyncSubRequestConsumer(consumer, cancelled);
  ConversionService::Completion completion = std::move(consumer->completion);
  invokeAsyncSubRequestCompletion(
      std::move(completion), context, [&]() -> ConversionResult {
        if (cancelled)
          return ConversionResult(cancellation.status_code,
                                  "text/plain; charset=utf-8",
                                  std::move(cancellation.headers),
                                  std::move(cancellation.body));
        Request failure_request;
        failure_request.context = context;
        if (status != SchedulerSubmitStatus::Accepted)
          return schedulerFailureResult(failure_request, status);
        if (error) {
          try {
            std::rethrow_exception(error);
          } catch (const SchedulerSubmitError &submit_error) {
            return schedulerFailureResult(failure_request,
                                          submit_error.status());
          } catch (...) {
          }
        }
        return asyncInternalServerErrorResult(context);
      });
}

std::shared_ptr<AsyncSubRequestConsumer> makeAsyncSubRequestConsumer(
    const std::shared_ptr<RequestContext> &context, bool follower,
    statistics::SubscriptionConversionMetadata statistics_metadata,
    ConversionService::Completion completion) {
  auto consumer = std::make_shared<AsyncSubRequestConsumer>();
  consumer->follower = follower;
  consumer->context = context;
  consumer->statistics_metadata = statistics_metadata;
  consumer->completion = std::move(completion);
  return consumer;
}

void publishAsyncSubRequestSuccess(
    const std::shared_ptr<AsyncInflightSubRequest> &call,
    const std::shared_ptr<const PreparedSubRequest> &prepared,
    SharedCoalescedResponse result) noexcept {
  if (!call || !prepared || !result)
    return;
  bool publish_cache = false;
  {
    std::lock_guard<std::mutex> lock(call->mutex);
    if (call->phase == AsyncInflightPhase::Abandoned ||
        call->consumers.empty()) {
      call->phase = AsyncInflightPhase::Abandoned;
    } else {
      call->phase = AsyncInflightPhase::Publishing;
      call->result = result;
      publish_cache = !prepared->age.requested &&
                      !prepared->explain_request;
    }
  }
  if (publish_cache) {
    try {
      storeCachedSubResponse(call->key, result, *prepared->settings);
    } catch (...) {
    }
  }

  std::unordered_map<uint64_t, std::shared_ptr<AsyncSubRequestConsumer>>
      consumers;
  {
    std::lock_guard<std::mutex> lock(call->mutex);
    if (call->phase != AsyncInflightPhase::Abandoned)
      call->phase = AsyncInflightPhase::Done;
    consumers.swap(call->consumers);
  }
  if (call->work_context)
    call->work_context->setConsumerCount(0);
  eraseAsyncInflightSubRequest(call);
  releaseAsyncInflightOwner(call);
  for (auto &[_, consumer] : consumers)
    completeAsyncSubRequestSuccess(consumer, result);
}

void publishAsyncSubRequestFailure(
    const std::shared_ptr<AsyncInflightSubRequest> &call,
    SchedulerSubmitStatus status, std::exception_ptr error) noexcept {
  if (!call)
    return;
  if (status != SchedulerSubmitStatus::Accepted &&
      status != SchedulerSubmitStatus::Cancelled)
    g_async_singleflight_owner_flow_rejections.fetch_add(
        1, std::memory_order_relaxed);
  std::unordered_map<uint64_t, std::shared_ptr<AsyncSubRequestConsumer>>
      consumers;
  {
    std::lock_guard<std::mutex> lock(call->mutex);
    if (call->phase != AsyncInflightPhase::Abandoned)
      call->phase = AsyncInflightPhase::Done;
    consumers.swap(call->consumers);
  }
  if (call->work_context)
    call->work_context->setConsumerCount(0);
  eraseAsyncInflightSubRequest(call);
  releaseAsyncInflightOwner(call);
  for (auto &[_, consumer] : consumers)
    completeAsyncSubRequestFailure(consumer, status, error);
}

ConversionResult executePreparedStandalone(Request &request,
                                           const PreparedSubRequest &prepared,
                                           bool track_statistics) {
  ScopedSettingsView settings_scope(prepared.settings);
  Response response;
  RuleConversionStats stats;
  std::string body = runScheduledConversion(
      request, response, prepared.settings,
      track_statistics ? &stats : nullptr, false);
  body = finalizeSubResponse(request, response, std::move(body), prepared.age);
  recordTrackedSubRequest(track_statistics, request, response, stats.rules);
  return makeConversionResult(std::move(response), std::move(body));
}

} // namespace

void ConversionService::convertSubscriptionAsync(Request request,
                                                  bool track_statistics,
                                                  Completion completion) const {
  if (!completion)
    return;
  if (conversion_shutdown_requested.load(std::memory_order_acquire)) {
    Request failure_request;
    failure_request.context = request.context;
    completion(schedulerFailureResult(failure_request,
                                      SchedulerSubmitStatus::Stopping));
    return;
  }
  RequestCancellationResponse cancellation_response;
  if (requestCancellationResponse(request.context, cancellation_response)) {
    completion(ConversionResult(cancellation_response.status_code,
                                "text/plain; charset=utf-8",
                                std::move(cancellation_response.headers),
                                std::move(cancellation_response.body)));
    return;
  }
  const RequestCostClass cost = estimateConversionCost(request);
  if (request.context)
    request.context->setCostClass(cost);
  writeLog(LOG_LEVEL_DEBUG,
           "CONVERSION_ADMISSION cost=" +
               std::string(requestCostClassName(cost)));
  const uint64_t bytes = request.context
                             ? request.context->estimatedBytes()
                             : static_cast<uint64_t>(request.postdata.size());
  const std::shared_ptr<RequestContext> context = request.context;
  Response prepared_response;
  std::string early_body;
  PreparedSubRequest prepared =
      prepareSubRequest(request, prepared_response, early_body);
  if (prepared.early_complete) {
    completion(makeConversionResult(std::move(prepared_response),
                                    std::move(early_body)));
    return;
  }
  uint64_t owner_working_bytes = bytes;
  const uint64_t owner_wait_bytes = forceMaxOwnerWaitReservation(bytes);
  if (prepared.settings &&
      prepared.settings->resourceControlEffective == "force_max") {
    const ResourceControlSnapshot resources = resourceControlSnapshot();
    const uint64_t maximum_download =
        prepared.settings->maxAllowedDownloadSize > 0
            ? static_cast<uint64_t>(
                  prepared.settings->maxAllowedDownloadSize)
            : 0;
    owner_working_bytes = forceMaxOwnerWorkingReservation(
        resources.calculated_force_max_budget, bytes, maximum_download);
  }
  statistics::SubscriptionConversionMetadata statistics_metadata;
  if (track_statistics) {
    ScopedSettingsView settings_scope(prepared.settings);
    statistics_metadata =
        statistics::prepareSubscriptionConversionMetadata(request);
  }
  if (prepared.coalesce) {
    SharedCoalescedResponse cached_result;
    if (!prepared.explain_request &&
        getCachedSubResponse(prepared.key, cached_result,
                             *prepared.settings)) {
      writeLog(LOG_LEVEL_DEBUG, "/sub 响应微缓存命中。");
      if (context)
        context->setCostClass(RequestCostClass::Low);
      if (context)
        context->markWorkAdmitted();
      Response response;
      std::string body =
          applyCoalescedToResponse(*cached_result, context, response);
      if (response.status_code >= 200 && response.status_code < 300)
        statistics::recordSubscriptionConversion(
            statistics_metadata, cached_result->rule_conversions);
      completion(makeConversionResult(std::move(response), std::move(body)));
      return;
    }

    for (;;) {
      std::shared_ptr<AsyncInflightSubRequest> call;
      std::shared_ptr<AsyncSubRequestConsumer> owner_consumer;
      bool owner = false;
      {
        std::lock_guard<std::mutex> lock(g_async_sub_inflight_mutex);
        auto iter = g_async_sub_inflight.find(prepared.key);
        if (iter != g_async_sub_inflight.end()) {
          call = iter->second;
        } else {
          call = std::make_shared<AsyncInflightSubRequest>();
          call->key = prepared.key;
          call->owner_request_id = currentLogRequestId();
          const auto work_started = RequestContext::Clock::now();
          const auto configured_deadline =
              work_started + std::chrono::milliseconds(std::max(
                                 1, prepared.settings->requestDeadlineMs));
          const auto absolute_deadline =
              context && context->deadline() !=
                             RequestContext::Clock::time_point::max()
                  ? std::min(configured_deadline, context->deadline())
                  : configured_deadline;
          call->work_context = std::make_shared<RequestContext>(
              call->owner_request_id, work_started, absolute_deadline,
              RequestContextKind::InternalWork);
          call->work_context->setCostClass(cost);
          call->work_context->setEstimatedBytes(bytes);
          owner_consumer = makeAsyncSubRequestConsumer(
              context, false, statistics_metadata, std::move(completion));
          owner_consumer->id = call->next_consumer_id++;
          owner_consumer->call = call;
          call->consumers.emplace(owner_consumer->id, owner_consumer);
          call->work_context->setConsumerCount(1);
          g_async_sub_inflight.emplace(call->key, call);
          g_async_singleflight_active_owners.fetch_add(
              1, std::memory_order_relaxed);
          g_async_singleflight_owners_created.fetch_add(
              1, std::memory_order_relaxed);
          owner = true;
        }
      }

      if (!owner) {
        SharedCoalescedResponse ready_result;
        auto consumer = makeAsyncSubRequestConsumer(
            context, true, statistics_metadata, std::move(completion));
        bool prepare_attach = false;
        bool attached = false;
        bool cancelled_before_attach = false;
        bool retry = false;
        {
          std::lock_guard<std::mutex> lock(call->mutex);
          if (call->phase == AsyncInflightPhase::Accepting) {
            consumer->id = call->next_consumer_id++;
            consumer->call = call;
            prepare_attach = true;
          } else if ((call->phase == AsyncInflightPhase::Publishing ||
                      call->phase == AsyncInflightPhase::Done) &&
                     call->result) {
            consumer->call = call;
            ready_result = call->result;
          } else {
            retry = true;
          }
        }
        if (prepare_attach) {
          registerAsyncSubRequestCancellation(consumer);
          if (consumer->completion_claimed.load(std::memory_order_acquire))
            return;
          {
            std::lock_guard<std::mutex> lock(call->mutex);
            if (call->phase == AsyncInflightPhase::Accepting &&
                !consumer->completion_claimed.load(
                    std::memory_order_acquire)) {
              call->consumers.emplace(consumer->id, consumer);
              consumer->waiting_counted.store(true,
                                               std::memory_order_release);
              g_async_singleflight_waiting_followers.fetch_add(
                  1, std::memory_order_relaxed);
              if (call->work_context)
                call->work_context->setConsumerCount(
                    static_cast<uint32_t>(std::min<std::size_t>(
                        call->consumers.size(),
                        std::numeric_limits<uint32_t>::max())));
              attached = true;
            } else if (call->phase == AsyncInflightPhase::Accepting &&
                       consumer->completion_claimed.load(
                           std::memory_order_acquire)) {
              cancelled_before_attach = true;
            } else if ((call->phase == AsyncInflightPhase::Publishing ||
                        call->phase == AsyncInflightPhase::Done) &&
                       call->result) {
              ready_result = call->result;
            } else {
              retry = true;
            }
          }
        }
        if (cancelled_before_attach)
          return;
        if (retry) {
          eraseAsyncInflightSubRequest(call);
          if (consumer->completion_claimed.exchange(
                  true, std::memory_order_acq_rel))
            return;
          completion = std::move(consumer->completion);
          continue;
        }
        if (context)
          context->markWorkAdmitted();
        if (context)
          context->setSingleflightRole(RequestSingleflightRole::Follower);
        g_async_singleflight_followers_attached.fetch_add(
            1, std::memory_order_relaxed);
        if (attached) {
          writeLog(LOG_LEVEL_INFO,
                   "SUB_REQUEST_COALESCED owner_request_id=" +
                       (call->owner_request_id.empty()
                            ? "unavailable"
                            : call->owner_request_id));
        } else {
          completeAsyncSubRequestSuccess(consumer, ready_result);
        }
        return;
      }

      if (context) {
        context->setSingleflightRole(RequestSingleflightRole::Owner);
        context->setConsumerCount(1);
      }
      try {
        registerAsyncSubRequestCancellation(owner_consumer);
        auto prepared_owner =
            std::make_shared<const PreparedSubRequest>(std::move(prepared));
        Request work_request = std::move(request);
        work_request.context = call->work_context;
        auto start_owner =
            [cost, bytes, context, call, prepared_owner,
             work_request = std::move(work_request), track_statistics](
                OwnerAdmissionLease admission,
                bool governed) mutable {
              OwnerAdmissionLease working_admission;
              if (governed) {
                bool attached = false;
                {
                  std::lock_guard<std::mutex> lock(call->mutex);
                  if (!call->active_released.load(
                          std::memory_order_acquire) &&
                      call->phase == AsyncInflightPhase::Accepting) {
                    call->owner_admission = std::move(admission);
                    working_admission = call->owner_admission.share();
                    attached = true;
                  }
                }
                if (!attached)
                  return;
                if (context)
                  context->markWorkAdmitted();
              }
              if (prepared_owner->settings->resourceControlEffective == "force_max") {
                const bool flow_started = startForceMaxFlow(
                    std::move(work_request), prepared_owner,
                    track_statistics, false,
                    [call, prepared_owner](
                        ForceMaxFlowOutput output,
                        ConversionFlowTerminal terminal) mutable {
                      if (terminal.state ==
                          ConversionFlowTerminalState::Completed) {
                        SharedCoalescedResponse result =
                            makeCoalescedResult(
                                std::move(output.body),
                                std::move(output.response),
                                output.rule_conversions,
                                output.capacity_rejected);
                        publishAsyncSubRequestSuccess(
                            call, prepared_owner, std::move(result));
                        return;
                      }
                      publishAsyncSubRequestFailure(
                          call,
                          conversionFlowSchedulerStatus(terminal.state),
                          std::move(terminal.error));
                    }, std::move(working_admission));
                if (!flow_started)
                  publishAsyncSubRequestFailure(
                      call, SchedulerSubmitStatus::EntryLimit, {});
                return;
              }
              const auto work_deadline = call->work_context->deadline();
              const RequestCancellationToken work_cancellation =
                  call->work_context->cancellationToken();
              const auto queued_at = RequestContext::Clock::now();
              const SchedulerSubmitStatus owner_submit_status =
                  compatibilityRequestFlowScheduler().submitAsync(
                  cost, bytes, work_deadline, work_cancellation,
                  [work_request = std::move(work_request), prepared_owner,
                   call, track_statistics, work_deadline,
                   work_cancellation, queued_at]() mutable {
                    ScopedRequestContext request_scope(call->work_context);
                    ScopedLogRequestContext log_scope(
                        call->owner_request_id);
                    if (call->work_context) {
                      call->work_context->addStageDuration(
                          RequestStage::Queue,
                          RequestContext::Clock::now() - queued_at);
                      call->work_context->setCurrentStage(
                          RequestStage::Parse);
                    }
                    CpuPermitLease permit(conversionCpuGate(),
                                          work_deadline,
                                          work_cancellation);
                    const SchedulerSubmitStatus permit_status =
                        permit.acquire();
                    if (permit_status != SchedulerSubmitStatus::Accepted)
                      throw SchedulerSubmitError(permit_status);
                    ScopedCpuPermit permit_scope(permit);
                    RuleConversionStats stats;
                    return executePreparedSubRequestOwner(
                        work_request, *prepared_owner,
                        track_statistics ? &stats : nullptr);
                  },
                  [call, prepared_owner](
                      SchedulerAsyncResult<SharedCoalescedResponse>
                          result) mutable {
                    if (result.status ==
                            SchedulerSubmitStatus::Accepted &&
                        !result.error && result.value && *result.value) {
                      publishAsyncSubRequestSuccess(
                          call, prepared_owner,
                          std::move(*result.value));
                      return;
                    }
                    publishAsyncSubRequestFailure(
                        call, result.status, std::move(result.error));
                  });
              if (!governed &&
                  owner_submit_status ==
                      SchedulerSubmitStatus::Accepted &&
                  context)
                context->markWorkAdmitted();
            };
        if (OwnerAdmission *admission = globalOwnerAdmission()) {
          OwnerAdmissionOptions options{
              .cost = cost,
              .bytes = owner_working_bytes,
              .wait_bytes = owner_wait_bytes,
              .request_context = call->work_context};
          if (auto immediate = admission->tryAdmitImmediate(options)) {
            start_owner(std::move(immediate->lease), true);
          } else {
            (void)admission->admit(
                std::move(options),
                [call, start_owner = std::move(start_owner)](
                    OwnerAdmissionResult result) mutable {
                  if (result.status != OwnerAdmissionStatus::Granted) {
                    publishAsyncSubRequestFailure(
                        call,
                        ownerAdmissionSchedulerStatus(result.status),
                        {});
                    return;
                  }
                  start_owner(std::move(result.lease), true);
                });
          }
        } else {
          start_owner({}, false);
        }
      } catch (...) {
        g_async_singleflight_owner_flow_rejections.fetch_add(
            1, std::memory_order_relaxed);
        publishAsyncSubRequestFailure(
            call, SchedulerSubmitStatus::Accepted,
            std::current_exception());
      }
      return;
    }
  }

  const auto deadline = context ? context->deadline()
                                : RequestContext::Clock::time_point::max();
  const RequestCancellationToken cancellation =
      context ? context->cancellationToken() : RequestCancellationToken();
  auto prepared_standalone =
      std::make_shared<const PreparedSubRequest>(std::move(prepared));
  auto start_standalone =
      [cost, bytes, context, request = std::move(request),
       prepared_standalone, track_statistics, deadline, cancellation,
       completion = std::move(completion)](
          OwnerAdmissionResult admission_result,
          bool governed) mutable {
        if (governed &&
            admission_result.status != OwnerAdmissionStatus::Granted) {
          Request failure_request;
          failure_request.context = context;
          completion(schedulerFailureResult(
              failure_request,
              ownerAdmissionSchedulerStatus(admission_result.status)));
          return;
        }
        if (governed && context)
          context->markWorkAdmitted();
        if (prepared_standalone->settings->resourceControlEffective == "force_max") {
          auto flow_admission =
              std::make_shared<OwnerAdmissionLease>(
                  std::move(admission_result.lease));
          const bool flow_started = startForceMaxFlow(
              std::move(request), prepared_standalone,
              track_statistics, true,
              [context, completion, flow_admission](
                  ForceMaxFlowOutput output,
                  ConversionFlowTerminal terminal) mutable {
                (void)flow_admission;
                if (terminal.state ==
                    ConversionFlowTerminalState::Completed) {
                  if (output.capacity_rejected && context)
                    context->setFinalFailureAttribution(
                        RequestFailureAttribution::Capacity);
                  completion(makeConversionResult(
                      std::move(output.response),
                      std::move(output.body)));
                  return;
                }
                Request failure_request;
                failure_request.context = context;
                completion(schedulerFailureResult(
                    failure_request,
                    conversionFlowSchedulerStatus(terminal.state)));
              }, flow_admission->share());
          if (!flow_started) {
            Request failure_request;
            failure_request.context = context;
            completion(schedulerFailureResult(
                failure_request, SchedulerSubmitStatus::EntryLimit));
          }
          return;
        }
        const auto queued_at = RequestContext::Clock::now();
        const SchedulerSubmitStatus standalone_submit_status =
            compatibilityRequestFlowScheduler().submitAsync(
            cost, bytes, deadline, cancellation,
            [request = std::move(request), prepared_standalone,
             track_statistics, deadline, cancellation,
             queued_at]() mutable {
              ScopedRequestContext request_scope(request.context);
              ScopedLogRequestContext log_scope(
                  request.context ? request.context->requestId()
                                  : std::string());
              if (request.context) {
                request.context->addStageDuration(
                    RequestStage::Queue,
                    RequestContext::Clock::now() - queued_at);
                request.context->setCurrentStage(RequestStage::Parse);
              }
              CpuPermitLease permit(conversionCpuGate(), deadline,
                                    cancellation);
              const SchedulerSubmitStatus permit_status = permit.acquire();
              if (permit_status != SchedulerSubmitStatus::Accepted)
                throw SchedulerSubmitError(permit_status);
              ScopedCpuPermit permit_scope(permit);
              return executePreparedStandalone(
                  request, *prepared_standalone, track_statistics);
            },
            [context, completion = std::move(completion),
             admission = std::move(admission_result.lease)](
                SchedulerAsyncResult<ConversionResult> result) mutable {
              (void)admission;
              if (result.status == SchedulerSubmitStatus::Accepted &&
                  !result.error && result.value) {
                completion(std::move(*result.value));
                return;
              }
              Request failure_request;
              failure_request.context = context;
              if (result.status != SchedulerSubmitStatus::Accepted) {
                completion(
                    schedulerFailureResult(failure_request, result.status));
                return;
              }
              if (result.error) {
                try {
                  std::rethrow_exception(result.error);
                } catch (const SchedulerSubmitError &error) {
                  completion(schedulerFailureResult(failure_request,
                                                    error.status()));
                  return;
                } catch (...) {
                }
              }
              if (context)
                context->suggestFailure(RequestFailureAttribution::Server);
              writeLog(LOG_LEVEL_ERROR,
                       "ASYNC_REQUEST_FLOW_FAILED "
                       "reason=unexpected_exception");
              completion(ConversionResult(
                  500, "text/plain; charset=utf-8",
                  {{"Cache-Control", "private, no-store"}},
                  "Internal server error while processing request.\n"
                  "处理请求时发生内部服务器错误。\n"));
            });
        if (!governed &&
            standalone_submit_status == SchedulerSubmitStatus::Accepted &&
            context)
          context->markWorkAdmitted();
      };
  if (OwnerAdmission *admission = globalOwnerAdmission()) {
    OwnerAdmissionOptions options{.cost = cost,
                                  .bytes = owner_working_bytes,
                                  .wait_bytes = owner_wait_bytes,
                                  .deadline = deadline,
                                  .request_context = context};
    if (auto immediate = admission->tryAdmitImmediate(options)) {
      start_standalone(std::move(*immediate), true);
    } else {
      (void)admission->admit(
          std::move(options),
          [start_standalone = std::move(start_standalone)](
              OwnerAdmissionResult result) mutable {
            start_standalone(std::move(result), true);
          });
    }
  } else {
    OwnerAdmissionResult result;
    result.status = OwnerAdmissionStatus::Granted;
    start_standalone(std::move(result), false);
  }
}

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

ResponseMicroCacheSnapshot responseMicroCacheSnapshot() {
  std::lock_guard<std::mutex> lock(g_sub_response_cache_mutex);
  pruneExpiredSubResponseCache(std::chrono::steady_clock::now());
  return {static_cast<uint64_t>(g_sub_response_cache.size()),
          g_sub_response_cache_bytes, subResponseCacheMaxBytes()};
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

static std::string applyConversionResult(ConversionResult result,
                                         Response &response) {
  response.status_code = result.statusCode();
  response.content_type = std::move(result).releaseContentType();
  response.headers = std::move(result).releaseHeaders();
  response.shared_body = std::move(result).releaseSharedBody();
  return std::move(result).releaseBody();
}

std::string subconverter(RESPONSE_CALLBACK_ARGS) {
  return applyConversionResult(
      defaultConversionService().convertSubscription(request, false), response);
}

std::string subconverterTracked(RESPONSE_CALLBACK_ARGS) {
  return applyConversionResult(
      defaultConversionService().convertSubscription(request, true), response);
}

SubscriptionSingleflightSnapshot subscriptionSingleflightSnapshot() noexcept {
  return {
      g_async_singleflight_active_owners.load(std::memory_order_relaxed),
      g_async_singleflight_waiting_followers.load(std::memory_order_relaxed),
      g_async_singleflight_owners_created.load(std::memory_order_relaxed),
      g_async_singleflight_followers_attached.load(std::memory_order_relaxed),
      g_async_singleflight_followers_cancelled.load(std::memory_order_relaxed),
      g_async_singleflight_no_consumer_cancellations.load(
          std::memory_order_relaxed),
      g_async_singleflight_owner_flow_rejections.load(
          std::memory_order_relaxed),
  };
}

static void applyAsyncConversionResult(
    ConversionResult result, async_response_completion completion) {
  Response response;
  response.status_code = result.statusCode();
  response.content_type = std::move(result).releaseContentType();
  response.headers = std::move(result).releaseHeaders();
  response.shared_body = std::move(result).releaseSharedBody();
  std::string body = std::move(result).releaseBody();
  completion(std::move(response), std::move(body));
}

void subconverterAsync(Request request, async_response_completion completion) {
  defaultConversionService().convertSubscriptionAsync(
      std::move(request), false,
      [completion = std::move(completion)](ConversionResult result) mutable {
        applyAsyncConversionResult(std::move(result), std::move(completion));
      });
}

void subconverterTrackedAsync(Request request,
                              async_response_completion completion) {
  defaultConversionService().convertSubscriptionAsync(
      std::move(request), true,
      [completion = std::move(completion)](ConversionResult result) mutable {
        applyAsyncConversionResult(std::move(result), std::move(completion));
      });
}

static std::string subconverter_impl(Request &request, Response &response,
                                     const Settings &settings,
                                     RuleConversionStats *rule_stats) {
  auto cancelled = [&]() -> std::optional<std::string> {
    RequestCancellationResponse cancellation_response;
    if (!requestCancellationResponse(request.context,
                                     cancellation_response))
      return std::nullopt;
    response.status_code = cancellation_response.status_code;
    response.content_type = "text/plain; charset=utf-8";
    response.headers = std::move(cancellation_response.headers);
    return std::move(cancellation_response.body);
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
              effective_policy.custom_rulesets.size() > 1 ||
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

void configureResponseMicroCacheLimit(uint64_t max_bytes) noexcept {
  g_sub_response_cache_limit.store(std::max<uint64_t>(1, max_bytes),
                                   std::memory_order_release);
  std::lock_guard<std::mutex> lock(g_sub_response_cache_mutex);
  while (!g_sub_response_cache.empty() &&
         g_sub_response_cache_bytes > max_bytes) {
    auto oldest = std::min_element(
        g_sub_response_cache.begin(), g_sub_response_cache.end(),
        [](const auto &left, const auto &right) {
          return left.second.sequence < right.second.sequence;
        });
    if (oldest == g_sub_response_cache.end())
      break;
    eraseSubResponseCacheEntry(oldest);
  }
}

void clearResponseMicroCache() noexcept {
  std::lock_guard<std::mutex> lock(g_sub_response_cache_mutex);
  g_sub_response_cache.clear();
  g_sub_response_cache_bytes = 0;
}

void setResponseMicroCacheGrowthFrozen(bool frozen) noexcept {
  g_sub_response_cache_growth_frozen.store(frozen,
                                           std::memory_order_release);
}

std::string getProfile(RESPONSE_CALLBACK_ARGS) {
  auto &argument = request.argument;
  int *status_code = &response.status_code;

  std::string name = getUrlArg(argument, "name"),
              token = getUrlArg(argument, "token");
  string_array profiles = split(name, "|");
  if (token.empty() || profiles.empty()) {
    *status_code = 403;
    return "Forbidden: missing profile name or access token.\n"
           "禁止访问：缺少配置名称或访问令牌。";
  }
  std::string profile_content;
  name = profiles[0];
  if (fileExist(name)) {
    profile_content = fileGet(name, true);
  } else {
    *status_code = 404;
    return "Profile not found: the requested profile does not exist.\n"
           "未找到配置：请求的 profile 不存在。\n"
           "Profile / 配置: " +
           name;
  }
  writeLog(LOG_LEVEL_INFO, "正在加载配置档：'" + name + "'。");
  INIReader ini;
  if (ini.parse(profile_content) != INIREADER_EXCEPTION_NONE &&
      !ini.section_exist("Profile")) {
    const std::string parser_detail = ini.get_last_error();
    writeLog(LOG_LEVEL_ERROR, "PROFILE_CONFIG_PARSE_FAILED detail=" +
                    summarizeSensitiveTextForLog(parser_detail));
    *status_code = 500;
    return "Invalid profile: failed to parse profile content.\n"
           "无效配置：profile 内容解析失败。";
  }
  writeLog(LOG_LEVEL_INFO, "正在解析配置档：'" + name + "'。");
  string_multimap contents;
  ini.get_items("Profile", contents);
  if (contents.empty()) {
    writeLog(LOG_LEVEL_ERROR, "加载配置档失败！原因：[Profile] 配置段为空。");
    *status_code = 500;
    return "Invalid profile: [Profile] section is empty.\n"
           "无效配置：[Profile] 配置段为空。\n"
           "Please add at least one profile entry before requesting it.\n"
           "请至少添加一个 profile 条目后再请求。";
  }
  // Token authentication has been disabled - these checks are removed
  // All authentication logic is now bypassed
  // if (profiles.size() == 1 && profile_token != contents.end()) {
  //   authentication skipped
  // }
  /// check if more than one profile is provided
  if (profiles.size() > 1) {
    writeLog(LOG_LEVEL_INFO, "检测到多个配置档，正在合并...");
    std::string all_urls, url;
    auto iter = contents.find("url");
    if (iter != contents.end())
      all_urls = iter->second;
    for (size_t i = 1; i < profiles.size(); i++) {
      name = profiles[i];
      if (!fileExist(name)) {
        writeLog(LOG_LEVEL_WARNING, "忽略不存在的配置档：'" + name + "'。");
        continue;
      }
      if (ini.parse_file(name) != INIREADER_EXCEPTION_NONE &&
          !ini.section_exist("Profile")) {
        writeLog(LOG_LEVEL_WARNING, "忽略损坏的配置档：'" + name + "'。");
        continue;
      }
      url = ini.get("Profile", "url");
      if (!url.empty()) {
        all_urls += "|" + url;
        writeLog(LOG_LEVEL_INFO, "已添加来自配置档 '" + name + "' 的 URL。");
      } else {
        writeLog(LOG_LEVEL_INFO, "配置档 '" + name + "' 没有 url 字段，跳过。");
      }
    }
    iter->second = all_urls;
  }

  contents.emplace("token", token);
  contents.emplace("profile_data",
                   base64Encode(global.managedConfigPrefix + "/getprofile?" +
                                joinArguments(argument)));
  std::copy(argument.cbegin(), argument.cend(),
            std::inserter(contents, contents.end()));
  request.argument = contents;
  return subconverter(request, response);
}

inline std::string intToStream(unsigned long long stream) {
  char chrs[16] = {}, units[6] = {' ', 'K', 'M', 'G', 'T', 'P'};
  double streamval = stream;
  unsigned int level = 0;
  while (streamval > 1024.0) {
    if (level >= 5)
      break;
    level++;
    streamval /= 1024.0;
  }
  snprintf(chrs, 15, "%.2f %cB", streamval, units[level]);
  return {chrs};
}

std::string subInfoToMessage(const std::string &subinfo) {
  using ull = unsigned long long;
  const auto fields = parseSubscriptionUserInfoFields(subinfo);
  std::string retdata, useddata = "N/A", totaldata = "N/A", expirydata = "N/A";
  ull used = to_number<ull>(fields.upload, 0) + to_number<ull>(fields.download, 0),
      tot = to_number<ull>(fields.total, 0);
  auto expiry = to_number<time_t>(fields.expire, 0);
  if (used != 0)
    useddata = intToStream(used);
  if (tot != 0)
    totaldata = intToStream(tot);
  if (expiry != 0) {
    char buffer[30];
    struct tm dt;
    if (localtime_r(&expiry, &dt) &&
        strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M", &dt))
      expirydata.assign(buffer);
  }
  if (useddata == "N/A" && totaldata == "N/A" && expirydata == "N/A")
    retdata = "不可用";
  else
    retdata += "已用流量：" + useddata + " 总流量：" + totaldata +
               " 到期时间：" + expirydata;
  return retdata;
}

int simpleGenerator() {
  writeLog(LOG_LEVEL_INFO, "正在读取生成器配置...");
  std::string config = fileGet("generate.ini"), path, profile, content;
  if (config.empty()) {
    writeLog(LOG_LEVEL_ERROR, "未找到生成器配置，或配置为空！");
    return -1;
  }

  INIReader ini;
  if (ini.parse(config) != INIREADER_EXCEPTION_NONE) {
    // std::cerr<<"Generator configuration broken!
    // Reason:"<<ini.get_last_error()<<"\n";
    writeLog(LOG_LEVEL_ERROR, "GENERATOR_CONFIG_PARSE_FAILED detail=" +
                    summarizeSensitiveTextForLog(ini.get_last_error()));
    return -2;
  }
  writeLog(LOG_LEVEL_INFO, "生成器配置读取完成。\n");

  string_array sections = ini.get_section_names();
  if (!global.generateProfiles.empty()) {
    // std::cerr<<"Generating with specific artifacts:
    // \""<<gen_profile<<"\"...\n";
    writeLog(LOG_LEVEL_INFO,
             "正在按指定生成项生成：\"" + global.generateProfiles + "\"...");
    string_array targets = split(global.generateProfiles, ","), new_targets;
    for (std::string &x : targets) {
      x = trim(x);
      if (std::find(sections.cbegin(), sections.cend(), x) != sections.cend())
        new_targets.emplace_back(std::move(x));
      else {
        writeLog(LOG_LEVEL_ERROR, "生成器设置中未找到生成项：\"" + x + "\"！");
        return -3;
      }
    }
    sections = new_targets;
    sections.shrink_to_fit();
  } else
    writeLog(LOG_LEVEL_INFO, "正在生成所有生成项...");

  string_multimap allItems;
  ProxyPolicy proxy = parseProxy(global.proxySubscription, global.proxyBypass);
  bool write_failed = false;
  for (std::string &x : sections) {
    Request request;
    Response response;
    writeLog(LOG_LEVEL_INFO, "正在生成生成项：'" + x + "'。");
    ini.enter_section(x);
    if (ini.item_exist("path"))
      path = ini.get("path");
    else {
      writeLog(LOG_LEVEL_ERROR, "生成项 '" + x + "' 缺少输出路径，跳过。\n");
      continue;
    }
    if (ini.item_exist("profile")) {
      profile = ini.get("profile");
      request.argument.emplace("name", urlEncode(profile));
      // Token no longer needed as authentication is disabled
      request.argument.emplace("expand", "true");
      content = getProfile(request, response);
    } else {
      if (ini.get_bool("direct")) {
        std::string url = ini.get("url");
        content = fetchFile(url, proxy, global.cacheSubscription);
        if (content.empty()) {
          // std::cerr<<"Artifact '"<<x<<"' generate ERROR! Please check your
          // link.\n\n";
          writeLog(LOG_LEVEL_ERROR,
                   "生成项 '" + x + "' 生成失败！请检查链接。\n");
          if (sections.size() == 1)
            return -1;
        }
        // add UTF-8 BOM
        const int write_result =
            fileWrite(path, "\xEF\xBB\xBF" + content, true);
        if (fileCommitFailed(write_result)) {
          writeLog(LOG_LEVEL_ERROR,
                   "生成项 '" + x + "' 写入失败：'" + path + "'。" +
                       (fileCommitTemporaryRemaining(write_result)
                            ? " temporary_file_remaining=true"
                            : " temporary_file_remaining=false"));
          write_failed = true;
          if (sections.size() == 1)
            return -1;
        } else if (fileCommitDurabilityUnconfirmed(write_result)) {
          writeLog(LOG_LEVEL_WARNING,
                   "ARTIFACT_WRITE_VISIBLE target=" + x +
                       " new_file_visible=true durability=unconfirmed "
                       "action=continue");
        }
        continue;
      }
      ini.get_items(allItems);
      allItems.emplace("expand", "true");
      for (auto &y : allItems) {
        if (y.first == "path")
          continue;
        request.argument.emplace(y.first, y.second);
      }
      content = subconverter(request, response);
    }
    if (response.status_code != 200) {
      // std::cerr<<"Artifact '"<<x<<"' generate ERROR! Reason:
      // "<<content<<"\n\n";
      writeLog(LOG_LEVEL_ERROR,
               "生成项 '" + x + "' 生成失败！原因：" + content + "\n");
      if (sections.size() == 1)
        return -1;
      continue;
    }
    const int write_result = fileWrite(path, content, true);
    if (fileCommitFailed(write_result)) {
      writeLog(LOG_LEVEL_ERROR,
               "生成项 '" + x + "' 写入失败：'" + path + "'。" +
                   (fileCommitTemporaryRemaining(write_result)
                        ? " temporary_file_remaining=true"
                        : " temporary_file_remaining=false"));
      write_failed = true;
      if (sections.size() == 1)
        return -1;
      continue;
    }
    if (fileCommitDurabilityUnconfirmed(write_result)) {
      writeLog(LOG_LEVEL_WARNING,
               "ARTIFACT_WRITE_VISIBLE target=" + x +
                   " new_file_visible=true durability=unconfirmed "
                   "action=continue");
    }
    auto iter =
        std::find_if(response.headers.begin(), response.headers.end(),
                     [](auto y) { return y.first == "Subscription-UserInfo"; });
    if (iter != response.headers.end())
      writeLog(LOG_LEVEL_INFO,
               "生成项 '" + x + "' 的用户信息：" + subInfoToMessage(iter->second));
    writeLog(LOG_LEVEL_INFO, "生成项 '" + x + "' 生成成功！\n");
    eraseElements(response.headers);
  }
  if (write_failed) {
    writeLog(LOG_LEVEL_ERROR, "部分生成项写入失败，正在以失败状态退出...");
    return -1;
  }
  writeLog(LOG_LEVEL_INFO, "所有生成项已生成，正在退出...");
  return 0;
}
