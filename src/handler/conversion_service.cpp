#include "conversion_service.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <exception>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <unordered_map>

#include "conversion_dispatch.h"
#include "response_micro_cache.h"
#include "settings.h"
#include "statistics.h"
#include "utils/logger.h"

namespace {

using namespace subscription;
using Context = std::shared_ptr<RequestContext>;
using Clock = RequestContext::Clock;
using Completion = ConversionService::Completion;
using Metadata = statistics::SubscriptionConversionMetadata;

Context makeWorkContext(const Context &client, const Settings &settings) {
  const auto start = Clock::now();
  auto deadline = start + std::chrono::milliseconds(
                              std::max(1, settings.requestDeadlineMs));
  if (client) {
    deadline = std::min(deadline, client->deadline());
    client->setSingleflightRole(RequestSingleflightRole::Owner);
    client->setConsumerCount(1);
  }
  auto work = std::make_shared<RequestContext>(
      currentLogRequestId(), start, deadline, RequestContextKind::InternalWork);
  work->setConsumerCount(1);
  return work;
}

void markFollower(const Context &client) {
  if (client) {
    client->markWorkAdmitted();
    client->setSingleflightRole(RequestSingleflightRole::Follower);
  }
}

void logFollower(const Context &work) {
  writeLog(LOG_LEVEL_INFO, "SUB_REQUEST_COALESCED owner_request_id=" +
                              (work->requestId().empty() ? "unavailable"
                                                         : work->requestId()));
}

SharedConversion retain(ConversionOutput output, const Context &work) {
  auto &response = output.response;
  if (!response.shared_body)
    response.shared_body = tryMakeRetainedResponseBody(std::move(output.body));
  if (response.shared_body) {
    output.body.clear();
  } else {
    work->suggestFailure(RequestFailureAttribution::Capacity);
    response.status_code = 503;
    response.content_type = "text/plain; charset=utf-8";
    response.headers = {{"Cache-Control", "private, no-store"},
                        {"Retry-After", "1"}};
    output.body =
        "Service temporarily unavailable: retained response byte capacity "
        "is full.\n服务暂时不可用：响应字节容量已满。\n";
    output.capacity_rejected = true;
    output.rule_conversions = 0;
  }
  return std::make_shared<const ConversionOutput>(std::move(output));
}

ConversionResult deliver(ConversionOutput output, const Context &client) {
  if (output.capacity_rejected && client)
    client->setFinalFailureAttribution(RequestFailureAttribution::Capacity);
  return {std::move(output.response), std::move(output.body)};
}

SharedConversion lookupResponse(const PreparedSubRequest &prepared,
                                const Request &request) {
  const auto &client = request.context;
  auto result = findCachedResponse(prepared);
  if (result) {
    writeLog(LOG_LEVEL_DEBUG, request.url + " 响应微缓存命中。");
    if (client) {
      client->setCostClass(RequestCostClass::Low);
      client->markWorkAdmitted();
    }
  }
  return result;
}

template <class Call> struct FlightTable {
  std::mutex mutex;
  std::map<std::string, std::shared_ptr<Call>> calls;

  void erase(const std::string &key, const std::shared_ptr<Call> &call) {
    std::lock_guard lock(mutex);
    auto it = calls.find(key);
    if (it != calls.end() && it->second == call)
      calls.erase(it);
  }
};

struct SyncCall {
  Context work;
  std::mutex mutex;
  std::condition_variable changed;
  uint32_t consumers = 1;
  SharedConversion result;
  std::exception_ptr error;

  bool done() const { return result || error; }
};

FlightTable<SyncCall> sync_flights;

struct SyncConsumer {
  explicit SyncConsumer(std::shared_ptr<SyncCall> call) : call(std::move(call)) {}
  ~SyncConsumer() { release(); }

  void release() {
    bool cancel;
    {
      std::lock_guard lock(call->mutex);
      if (!active)
        return;
      active = false;
      call->work->setConsumerCount(--call->consumers);
      if (call->done())
        return;
      cancel = call->consumers == 0;
    }
    call->changed.notify_all();
    if (cancel)
      call->work->requestCancellation(RequestCancellationReason::NoConsumers);
  }

  std::shared_ptr<SyncCall> call;
  bool active = true;
};

std::pair<std::shared_ptr<SyncCall>, bool>
joinSync(const PreparedSubRequest &prepared, const Context &client) {
  std::lock_guard table_lock(sync_flights.mutex);
  auto &slot = sync_flights.calls[prepared.key];
  if (slot) {
    std::lock_guard lock(slot->mutex);
    if (slot->consumers && slot->consumers != UINT32_MAX) {
      slot->work->setConsumerCount(++slot->consumers);
      return {slot, false};
    }
  }
  auto call = std::make_shared<SyncCall>();
  call->work = makeWorkContext(client, *prepared.settings);
  slot = call;
  return {call, true};
}

SharedConversion runSyncOwner(const std::shared_ptr<SyncCall> &call,
                              const Request &request,
                              const PreparedSubRequest &prepared, bool track) {
  SharedConversion result;
  std::exception_ptr error;
  try {
    writeLog(LOG_LEVEL_DEBUG, request.url + " 请求成为同 key 转换 owner。");
    Request work = request;
    work.context = call->work;
    ScopedRequestContext scope(call->work);
    result = retain(dispatchSync(work, prepared, track, request.context), call->work);
    cacheResponse(prepared, result);
  } catch (...) {
    error = std::current_exception();
  }
  {
    std::lock_guard lock(call->mutex);
    call->result = result;
    call->error = error;
  }
  sync_flights.erase(prepared.key, call);
  call->changed.notify_all();
  if (error)
    std::rethrow_exception(error);
  return result;
}

SharedConversion waitForOwner(SyncConsumer &consumer, const Context &client) {
  const auto &call = consumer.call;
  markFollower(client);
  logFollower(call->work);
  return waitWithoutCpuPermit([&]() -> SharedConversion {
    std::unique_lock lock(call->mutex);
    auto ready = [&] { return call->done() || !consumer.active; };
    if (client && client->deadline() != Clock::time_point::max())
      call->changed.wait_until(lock, client->deadline(), ready);
    else
      call->changed.wait(lock, ready);
    if (call->error)
      std::rethrow_exception(call->error);
    return call->result;
  });
}

ConversionResult convertCoalesced(Request &request,
                                  const PreparedSubRequest &prepared, bool track) {
  const Context &client = request.context;
  auto result = lookupResponse(prepared, request);
  if (!result) {
    auto [call, owner] = joinSync(prepared, client);
    auto consumer = std::make_shared<SyncConsumer>(call);
    RequestCancellationRegistration registration;
    if (client)
      registration = client->registerCancellationCallback(
          [consumer] { consumer->release(); });

    result = owner ? runSyncOwner(call, request, prepared, track)
                   : waitForOwner(*consumer, client);
    if (!result) {
      // Expiry triggers cancellation callbacks, so evaluate it outside the lock.
      RequestCancellationResponse cancellation;
      if (requestCancellationResponse(client, cancellation))
        return cancellationResult(std::move(cancellation));
      return schedulerFailure(client, SchedulerSubmitStatus::Cancelled);
    }
    if (client)
      client->setCostClass(call->work->costClass());
  }
  recordTrackedSubRequest(track, request, result->response, result->rule_conversions);
  return deliver(*result, client);
}

struct SingleflightCounters {
  std::atomic<uint64_t> active{0};
  std::atomic<uint64_t> waiting{0};
  std::atomic<uint64_t> created{0};
  std::atomic<uint64_t> attached{0};
  std::atomic<uint64_t> cancelled{0};
  std::atomic<uint64_t> abandoned{0};
  std::atomic<uint64_t> rejected{0};
};

SingleflightCounters counters;

struct AsyncConsumer {
  Context client;
  Metadata metadata;
  Completion completion;
  uint64_t id = 0;
  bool follower = false;
  bool waiting = false;
  std::atomic<bool> claimed{false};
  RequestCancellationRegistration cancellation;
};

using Consumer = std::shared_ptr<AsyncConsumer>;
using Consumers = std::unordered_map<uint64_t, Consumer>;

struct AsyncCall {
  std::shared_ptr<const PreparedSubRequest> prepared;
  Context work;
  std::mutex mutex;
  Consumers consumers;
  uint64_t next_id = 1;
  bool closed = false;
  SharedConversion result;

  void attach(const Consumer &consumer) {
    consumer->id = next_id++;
    consumers.emplace(consumer->id, consumer);
    work->setConsumerCount(static_cast<uint32_t>(
        std::min<std::size_t>(consumers.size(), UINT32_MAX)));
  }
};

using Call = std::shared_ptr<AsyncCall>;
FlightTable<AsyncCall> async_flights;

ConversionResult internalError(const Context &context) {
  if (context)
    context->suggestFailure(RequestFailureAttribution::Server);
  return {500, "text/plain; charset=utf-8",
          {{"Cache-Control", "private, no-store"}},
          "Internal server error while processing request.\n"
          "处理请求时发生内部服务器错误。\n"};
}

ConversionResult dispatchFailure(const Context &client, SchedulerSubmitStatus status,
                                 const std::exception_ptr &error) {
  if (status != SchedulerSubmitStatus::Accepted)
    return schedulerFailure(client, status);
  if (error) {
    try {
      std::rethrow_exception(error);
    } catch (const SchedulerSubmitError &submit_error) {
      return schedulerFailure(client, submit_error.status());
    } catch (...) {
    }
  }
  writeLog(LOG_LEVEL_ERROR, "ASYNC_REQUEST_FLOW_FAILED reason=unexpected_exception");
  return internalError(client);
}

ConversionResult deliverShared(const SharedConversion &result,
                               const Context &client, const Metadata &metadata) {
  const auto status = result->response.status_code;
  if (status >= 200 && status < 300)
    statistics::recordSubscriptionConversion(metadata, result->rule_conversions);
  return deliver(*result, client);
}

void retire(const Call &call) {
  async_flights.erase(call->prepared->key, call);
  counters.active.fetch_sub(1, std::memory_order_relaxed);
}

void detachCancelled(const Call &call, uint64_t id) {
  {
    std::lock_guard lock(call->mutex);
    if (call->closed)
      return;
    call->consumers.erase(id);
    call->work->setConsumerCount(static_cast<uint32_t>(
        std::min<std::size_t>(call->consumers.size(), UINT32_MAX)));
    if (!call->consumers.empty())
      return;
    call->closed = true;
  }
  counters.abandoned.fetch_add(1, std::memory_order_relaxed);
  call->work->requestCancellation(RequestCancellationReason::NoConsumers);
  retire(call);
}

void completeConsumer(const Call &call, const Consumer &consumer,
                      const SharedConversion &result,
                      SchedulerSubmitStatus status = SchedulerSubmitStatus::Accepted,
                      const std::exception_ptr &error = {}) noexcept {
  if (consumer->claimed.exchange(true, std::memory_order_acq_rel))
    return;
  const Context &client = consumer->client;
  RequestCancellationResponse cancellation;
  const bool cancelled = requestCancellationResponse(client, cancellation);
  if (consumer->waiting)
    counters.waiting.fetch_sub(1, std::memory_order_relaxed);
  if (cancelled) {
    if (consumer->follower)
      counters.cancelled.fetch_add(1, std::memory_order_relaxed);
    detachCancelled(call, consumer->id);
  }

  auto response = [&]() -> ConversionResult {
    try {
      if (cancelled)
        return cancellationResult(std::move(cancellation));
      if (!result)
        return dispatchFailure(client, status, error);
      if (client)
        client->setCostClass(call->work->costClass());
      return deliverShared(result, client, consumer->metadata);
    } catch (...) {
      return internalError(client);
    }
  };
  try {
    auto completion = std::move(consumer->completion);
    completion(response());
  } catch (...) {
    // A throwing transport must not interrupt delivery to the other clients.
  }
}

void registerCancellation(const Call &call, const Consumer &consumer) {
  if (!consumer->client)
    return;
  consumer->cancellation = consumer->client->registerCancellationCallback(
      [weak_call = std::weak_ptr(call), weak_consumer = std::weak_ptr(consumer)] {
        auto call = weak_call.lock();
        auto consumer = weak_consumer.lock();
        if (call && consumer)
          completeConsumer(call, consumer, {}, SchedulerSubmitStatus::Cancelled);
      });
}

void publish(const Call &call, DispatchResult dispatched) noexcept {
  SharedConversion result;
  if (dispatched.value) {
    try {
      result = retain(std::move(*dispatched.value), call->work);
    } catch (...) {
      dispatched.error = std::current_exception();
    }
  } else if (dispatched.status != SchedulerSubmitStatus::Accepted &&
             dispatched.status != SchedulerSubmitStatus::Cancelled) {
    counters.rejected.fetch_add(1, std::memory_order_relaxed);
  }
  Consumers consumers;
  {
    std::lock_guard lock(call->mutex);
    if (call->closed)
      return;
    call->closed = true;
    call->result = result;
    consumers.swap(call->consumers);
    call->work->setConsumerCount(0);
  }
  if (result) {
    try {
      cacheResponse(*call->prepared, result);
    } catch (...) {
      // A cache insertion failure cannot invalidate the completed conversion.
    }
  }
  retire(call);
  for (auto &[_, consumer] : consumers)
    completeConsumer(call, consumer, result, dispatched.status, dispatched.error);
}

Call joinAsync(PreparedSubRequest &prepared, const Consumer &consumer,
               ConversionLoad load, SharedConversion &ready) {
  std::lock_guard table_lock(async_flights.mutex);
  auto &slot = async_flights.calls[prepared.key];
  if (slot) {
    std::lock_guard lock(slot->mutex);
    if (!slot->closed || slot->result) {
      markFollower(consumer->client);
      consumer->follower = true;
      ready = slot->result;
      if (!ready) {
        slot->attach(consumer);
        consumer->waiting = true;
        counters.waiting.fetch_add(1, std::memory_order_relaxed);
      }
      counters.attached.fetch_add(1, std::memory_order_relaxed);
      return slot;
    }
  }
  auto call = std::make_shared<AsyncCall>();
  call->prepared = std::make_shared<const PreparedSubRequest>(std::move(prepared));
  call->work = makeWorkContext(consumer->client, *call->prepared->settings);
  call->work->setCostClass(load.cost);
  call->work->setEstimatedBytes(load.bytes);
  call->attach(consumer);
  slot = call;
  counters.active.fetch_add(1, std::memory_order_relaxed);
  counters.created.fetch_add(1, std::memory_order_relaxed);
  return call;
}

void convertCoalescedAsync(Request request, PreparedSubRequest prepared,
                           bool track, ConversionLoad load, Completion completion) {
  Metadata metadata;
  if (track) {
    ScopedSettingsView scope(prepared.settings);
    metadata = statistics::prepareSubscriptionConversionMetadata(request);
  }
  if (auto cached = lookupResponse(prepared, request)) {
    completion(deliverShared(cached, request.context, metadata));
    return;
  }

  auto consumer = std::make_shared<AsyncConsumer>();
  consumer->client = request.context;
  consumer->metadata = metadata;
  consumer->completion = std::move(completion);
  SharedConversion ready;
  auto call = joinAsync(prepared, consumer, load, ready);
  if (consumer->follower) {
    if (ready) {
      completeConsumer(call, consumer, ready);
    } else {
      logFollower(call->work);
      registerCancellation(call, consumer);
    }
    return;
  }

  try {
    registerCancellation(call, consumer);
    request.context = call->work;
    dispatchAsync(std::move(request), call->prepared, track, load, consumer->client,
                  [call](DispatchResult result) { publish(call, std::move(result)); });
  } catch (...) {
    counters.rejected.fetch_add(1, std::memory_order_relaxed);
    publish(call, {SchedulerSubmitStatus::Accepted, std::current_exception(), {}});
  }
}

} // namespace

ConversionResult ConversionService::convertSubscription(Request &request,
                                                         bool track) const {
  if (subscription::conversionShutdownRequested())
    return subscription::schedulerFailure(request.context, SchedulerSubmitStatus::Stopping);
  Response response;
  std::string body;
  auto prepared = subscription::prepareSubRequest(request, response, body);
  if (prepared.early_complete)
    return {std::move(response), std::move(body)};

  if (prepared.coalesce) {
    ScopedSettingsView scope(prepared.settings);
    return convertCoalesced(request, prepared, track);
  }
  return deliver(subscription::dispatchSync(request, prepared, track, request.context,
                                            std::move(response)),
                 request.context);
}

void ConversionService::convertSubscriptionAsync(Request request, bool track,
                                                  Completion completion) const {
  if (!completion)
    return;
  const auto client = request.context;
  if (subscription::conversionShutdownRequested()) {
    completion(subscription::schedulerFailure(client, SchedulerSubmitStatus::Stopping));
    return;
  }
  RequestCancellationResponse cancellation;
  if (requestCancellationResponse(client, cancellation)) {
    completion(subscription::cancellationResult(std::move(cancellation)));
    return;
  }
  const auto load = subscription::estimateConversionLoad(request);
  Response response;
  std::string body;
  auto prepared = subscription::prepareSubRequest(request, response, body);
  if (prepared.early_complete) {
    completion({std::move(response), std::move(body)});
    return;
  }
  if (prepared.coalesce) {
    convertCoalescedAsync(std::move(request), std::move(prepared), track, load,
                          std::move(completion));
    return;
  }

  const bool force_max = prepared.settings->resourceControlEffective == "force_max";
  subscription::dispatchAsync(
      std::move(request),
      std::make_shared<const subscription::PreparedSubRequest>(std::move(prepared)),
      track, load, client,
      [client, force_max, completion = std::move(completion)](
          subscription::DispatchResult result) {
        if (result.value)
          completion(deliver(std::move(*result.value), client));
        else if (force_max)
          completion(subscription::schedulerFailure(client, result.status));
        else
          completion(dispatchFailure(client, result.status, result.error));
      });
}

const ConversionService &defaultConversionService() {
  static const ConversionService service;
  return service;
}

SubscriptionSingleflightSnapshot subscriptionSingleflightSnapshot() noexcept {
  return {counters.active.load(std::memory_order_relaxed),
          counters.waiting.load(std::memory_order_relaxed),
          counters.created.load(std::memory_order_relaxed),
          counters.attached.load(std::memory_order_relaxed),
          counters.cancelled.load(std::memory_order_relaxed),
          counters.abandoned.load(std::memory_order_relaxed),
          counters.rejected.load(std::memory_order_relaxed)};
}
