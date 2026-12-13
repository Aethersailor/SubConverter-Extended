#include "handler/fetch_network.h"

#include <algorithm>
#include <climits>
#include <condition_variable>
#include <deque>
#include <list>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <vector>

#include "handler/curl_transfer.h"
#include "handler/settings.h"
#include "server/webserver.h"
#include "utils/logger.h"
#include "utils/resource_control.h"

std::atomic_bool fetch::shutdownRequested{false};

namespace
{
using namespace fetch;

long curlLimit(uint64_t value)
{
    return static_cast<long>(std::min<uint64_t>(value, LONG_MAX));
}

AsyncFetchRuntimeLimits initialLimits(const ResourceControlSnapshot &resources,
                                      bool deterministic_force_max, bool performance_mode)
{
    if(deterministic_force_max)
    {
        const auto &budget = resources.calculated_force_max_budget;
        return {std::min<uint64_t>(budget.outbound_active, LONG_MAX),
                std::min<uint64_t>(budget.outbound_per_host, LONG_MAX),
                std::min<uint64_t>(budget.outbound_open, LONG_MAX),
                std::min<uint64_t>(budget.outbound_idle_cache, LONG_MAX), 1};
    }
    if(!performance_mode)
        return {64, 16, 64, 64, 1};

    // Performance mode retains idle connections between bursts, capped by
    // admission, file descriptors and the smallest nonzero memory boundary.
    const auto active = std::clamp<uint64_t>(resources.suggested_outbound_connections, 1, 1024);
    uint64_t cache = std::clamp<uint64_t>(requestAdmissionSnapshot().max_entries,
                                          active, std::min<uint64_t>(1024, active * 16));
    if(resources.nofile_soft)
        cache = std::min<uint64_t>(cache, resources.nofile_soft / 4);
    for(const uint64_t bytes : {resources.memory_high_bytes, resources.memory_max_bytes,
                                resources.host_total_memory_bytes})
    {
        if(bytes)
            cache = std::min<uint64_t>(cache, bytes / (UINT64_C(512) * 1024));
    }
    cache = std::max(cache, active);
    return {active, active, cache, cache, 1};
}

class CurlMultiEngine;
std::atomic<CurlMultiEngine *> multi_engine_instance{nullptr};

class CurlMultiEngine
{
    static constexpr int dns_queued = -1, dns_waiting = -2;
    struct DnsWake
    {
        std::mutex mutex;
        CurlMultiEngine *engine = nullptr;
        std::unordered_map<std::string, std::weak_ptr<std::atomic<int>>> resolving;
    };

    struct Transfer
    {
        AsyncFetchRequest request;
        ResolvedProxyRoute route;
        bool allow_insecure_tls = false;
        long size_limit = 0;
        CurlTransfer curl;
        std::shared_ptr<std::atomic<int>> dns_result;
        bool handle_detached = false;
        RequestCancellationRegistration cancellation_registration;
        SharedAsyncFetchResult result =
            std::make_shared<AsyncFetchResult>();
        AsyncFetchCompletion completion;
        std::atomic<bool> completed{false};
        uint8_t retry_attempts = 0;
        uint64_t retry_jitter_seed = 0;
        std::chrono::steady_clock::time_point retry_at =
            std::chrono::steady_clock::time_point::max();

        CURLcode configure()
        {
            curl.easy = curl_easy_init();
            if(!curl.easy)
                return CURLE_FAILED_INIT;
            curl.size_limit = size_limit;
            curl.deadline = request.deadline;
            curl.cancellation = request.cancellation;
            if(!request.retain_result_bytes)
                curl.request_context = request.request_context;
            curl.body = request.capture_content ? &result->content : nullptr;
            curl.response_headers = request.capture_response_headers ? &result->response_headers : nullptr;
            curl.owned_result = result.get();
            return curl.configure({request.method, request.url, &request.request_headers,
                                   request.cookies.empty() ? nullptr : &request.cookies,
                                   request.has_post_data ? &request.post_data : nullptr,
                                   request.public_fetch_restricted, allow_insecure_tls},
                                  route);
        }
    };

public:
    CurlMultiEngine()
    {
        dns_wake_->engine = this;
        if(initializeFetchCurl() != CURLE_OK)
            return;
        // A blocking DNS lookup would stall the shared curl worker and
        // delay unrelated transfers.
        const curl_version_info_data *version =
            curl_version_info(CURLVERSION_NOW);
        if(version == nullptr ||
           (version->features & CURL_VERSION_ASYNCHDNS) == 0)
        {
            writeLog(LOG_LEVEL_ERROR,
                     "OUTBOUND_MULTI_DISABLED reason=blocking-resolver");
            return;
        }
        multi_ = curl_multi_init();
        if(multi_ == nullptr)
            return;
        const ResourceControlSnapshot resources = resourceControlSnapshot();
        performance_mode_ = performanceFetchMode(resources);
        deterministic_force_max_ = resources.effective_mode == "force_max" &&
                                   resources.calculated_force_max_budget.valid;
        const auto limits = initialLimits(resources, deterministic_force_max_, performance_mode_);
        if(performance_mode_ || deterministic_force_max_)
            handle_window_ = static_cast<size_t>(std::min<uint64_t>(limits.active, SIZE_MAX));
        active_connection_limit_ = limits.active;
        per_host_connection_limit_ = std::max<uint64_t>(1, limits.per_host);
        open_connection_limit_ = limits.open;
        connection_cache_limit_ = limits.idle_cache;
        max_retries_ = retryLimit(performance_mode_, HTTP_GET);
        runtime_limit_generation_ = limits.generation;
        curl_multi_setopt(multi_, CURLMOPT_MAX_TOTAL_CONNECTIONS, curlLimit(limits.open));
        curl_multi_setopt(multi_, CURLMOPT_MAX_HOST_CONNECTIONS, curlLimit(limits.per_host));
        curl_multi_setopt(multi_, CURLMOPT_MAXCONNECTS, curlLimit(limits.idle_cache));
#ifdef CURLPIPE_MULTIPLEX
        curl_multi_setopt(multi_, CURLMOPT_PIPELINING,
                          static_cast<long>(CURLPIPE_MULTIPLEX));
#endif
        available_.store(true, std::memory_order_release);
        worker_ = std::thread([this]() { run(); });
        if(shutdownRequested.load(std::memory_order_seq_cst))
        {
            shutdown();
            return;
        }
        writeLog(LOG_LEVEL_INFO,
                 "OUTBOUND_MULTI_ENGINE resolver=asynchronous "
                  "active_total=" + std::to_string(limits.active) +
                  " active_host=" + std::to_string(limits.per_host) +
                  " open_connection_limit=" +
                  std::to_string(limits.open) +
                  " connection_cache=" +
                  std::to_string(limits.idle_cache) +
                  " recoverable_retries=" +
                  std::to_string(max_retries_) +
                  " handle_window=" +
                  (handle_window_ == 0 ? std::string("unbounded")
                                       : std::to_string(handle_window_)) +
                  " wakeup=" +
                 (wakeupAvailable() ? "enabled" : "legacy-poll"));
    }

    ~CurlMultiEngine()
    {
        shutdown();
        {
            std::lock_guard<std::mutex> lock(dns_wake_->mutex);
            dns_wake_->engine = nullptr;
        }
        if(multi_)
            curl_multi_cleanup(multi_);
    }

    CurlMultiEngine(const CurlMultiEngine &) = delete;
    CurlMultiEngine &operator=(const CurlMultiEngine &) = delete;

    bool available() const noexcept
    {
        return available_.load(std::memory_order_acquire);
    }

    void submit(AsyncFetchRequest &&request, ResolvedProxyRoute &&route,
                const Settings &settings, AsyncFetchCompletion &&completion,
                std::string &&dns_host)
    {
        auto transfer = std::make_shared<Transfer>();
        transfer->request = std::move(request);
        transfer->route = std::move(route);
        transfer->allow_insecure_tls = settings.allowInsecureTls;
        transfer->size_limit = settings.maxAllowedDownloadSize;
        transfer->completion = std::move(completion);
        if(!dns_host.empty() && available())
            transfer->dns_result = resolveForTransfer(std::move(dns_host));
        transfer->retry_jitter_seed =
            next_retry_jitter_seed_.fetch_add(1, std::memory_order_relaxed);
        transfer->cancellation_registration = watchCancellation(transfer->request);
        bool rejected = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if(stopping_ || !available())
            {
                transfer->result->transport_code = CURLE_ABORTED_BY_CALLBACK;
                transfer->result->failure = stopping_
                    ? AsyncFetchFailure::Shutdown
                    : AsyncFetchFailure::Transport;
                rejected = true;
            }
            else
            {
                pending_.emplace_back(transfer);
                pending_count_.fetch_add(1, std::memory_order_relaxed);
                notePendingDeadline(transfer->request.deadline);
            }
        }
        if(rejected)
        {
            complete(transfer);
            return;
        }
        wakeWorker();
    }

    void requestShutdown() noexcept
    {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stopping_ = true;
        }
        wakeWorker();
    }

    bool join() noexcept
    {
        bool join_worker = false;
        {
            std::unique_lock<std::mutex> lock(mutex_);
            if(joined_)
                return true;
            stopping_ = true;
            if(worker_.joinable() &&
               worker_.get_id() == std::this_thread::get_id())
            {
                lock.unlock();
                wakeWorker();
                return false;
            }
            if(joining_)
            {
                condition_.wait(lock, [this] { return joined_; });
                return true;
            }
            joining_ = true;
            join_worker = worker_.joinable();
        }
        wakeWorker();
        if(join_worker)
            worker_.join();
        running_handles_snapshot_.store(0, std::memory_order_relaxed);
        available_.store(false, std::memory_order_release);
        {
            std::lock_guard<std::mutex> lock(mutex_);
            joined_ = true;
            joining_ = false;
        }
        condition_.notify_all();
        return true;
    }

    void shutdown() noexcept
    {
        requestShutdown();
        (void)join();
    }

    void publish() noexcept
    {
        if(deterministic_force_max_)
        {
            const ResourceControlSnapshot resources =
                resourceControlSnapshot();
            if(resources.calculated_force_max_budget.valid)
                configureGlobalFetchMemoryBudget(
                    resources.calculated_force_max_budget.fetch_bytes);
        }
    }

    AsyncFetchEngineSnapshot snapshot() const noexcept
    {
        const RetainedResponseByteSnapshot retained =
            retainedResponseByteSnapshot();
        return AsyncFetchEngineSnapshot{
            available(), wakeupAvailable(),
            pending_count_.load(std::memory_order_relaxed),
            active_count_.load(std::memory_order_relaxed),
            running_handles_snapshot_.load(std::memory_order_relaxed),
            static_cast<uint64_t>(handle_window_),
            active_connection_limit_, open_connection_limit_,
            connection_cache_limit_, max_retries_,
            retained.used, per_host_connection_limit_,
            runtime_limit_generation_, runtime_limit_updates_};
    }

    bool requestRuntimeLimits(AsyncFetchRuntimeLimits limits) noexcept
    {
        if(!deterministic_force_max_ || limits.active == 0 ||
           limits.per_host == 0 || limits.open < limits.active ||
           limits.per_host > limits.active ||
           limits.idle_cache > limits.open)
            return false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if(stopping_)
                return false;
            if(limits.generation == 0)
                limits.generation =
                    runtime_limit_generation_.load(
                        std::memory_order_acquire) + 1;
            requested_limits_ = limits;
            requested_limits_available_ = true;
        }
        wakeWorker();
        return true;
    }

private:
    static constexpr bool wakeupAvailable() noexcept
    {
#if LIBCURL_VERSION_NUM >= 0x074400
        return true;
#else
        return false;
#endif
    }

    void wakeWorker() noexcept
    {
        wake_generation_.fetch_add(1, std::memory_order_release);
        condition_.notify_all();
#if LIBCURL_VERSION_NUM >= 0x074400
        if(multi_)
            (void)curl_multi_wakeup(multi_);
#endif
    }

    RequestCancellationRegistration watchCancellation(const AsyncFetchRequest &request)
    {
        return request.cancellation.registerCallback([this] {
            pending_prune_requested_.store(true, std::memory_order_release);
            wakeWorker();
        });
    }

    bool scheduleRetry(const std::shared_ptr<Transfer> &transfer, CURLcode code)
    {
        const auto &request = transfer->request;
        const auto limit = retryLimit(performance_mode_, request.method);
        if(!recoverableError(request.method, code) || transfer->retry_attempts >= limit ||
           stopping_.load(std::memory_order_acquire) ||
           shutdownRequested.load(std::memory_order_relaxed) ||
           request.cancellation.isCancellationRequested())
            return false;
        const auto delay = retryDelay(request.url, transfer->retry_attempts,
                                      transfer->retry_jitter_seed, limit > 1);
        if(std::chrono::steady_clock::now() + delay >= request.deadline)
            return false;

        SharedAsyncFetchResult next;
        try
        {
            next = std::make_shared<AsyncFetchResult>();
            transfer->cancellation_registration = watchCancellation(request);
        }
        catch(...)
        {
            return false;
        }
        logRetry(code, transfer->retry_attempts, delay);
        if(!transfer->result->cookies.empty())
            transfer->request.cookies = std::move(transfer->result->cookies);
        // Drop the previous buffers and both their retention and fetch charges.
        transfer->curl.resetRetention();
        transfer->curl = {};
        transfer->result = std::move(next);
        ++transfer->retry_attempts;
        transfer->retry_at = std::chrono::steady_clock::now() + delay;
        delayed_.emplace_back(transfer);
        pending_count_.fetch_add(1, std::memory_order_relaxed);
        return true;
    }

    void finish(std::shared_ptr<Transfer> transfer, CURLcode code, bool added)
    {
        auto &curl = transfer->curl;
        auto &result = *transfer->result;
        code = curl.guard.result(code);
        transfer->cancellation_registration.reset();
        // DNS waiters hold an active slot with a detached easy handle.
        if(added)
        {
            active_count_.fetch_sub(1, std::memory_order_relaxed);
            if(!transfer->handle_detached)
                curl_multi_remove_handle(multi_, curl.easy);
            transfer->handle_detached = false;
        }
        const auto status = curl.collect(code, result.status_code,
                                         transfer->request.capture_cookies ? &result.cookies : nullptr);
        result.transport_code = static_cast<int>(code);
        result.used_proxy = status.used_proxy;
        result.proxy_error = status.proxy_error;
        result.failure = status.failure;
        if(transfer->dns_result && curl.guard.hops == 0)
        {
            if(code == CURLE_REMOTE_ACCESS_DENIED)
                result.failure = AsyncFetchFailure::None;
            if(code == CURLE_OUT_OF_MEMORY)
                result.failure = AsyncFetchFailure::Capacity;
        }
        if(!transfer->request.keep_resp_on_fail && (code != CURLE_OK || result.status_code != 200))
            result.content.clear();
        if(curl.easy)
        {
            active_.erase(curl.easy);
            curl_easy_cleanup(curl.easy);
            curl.easy = nullptr;
        }
        curl.headers.reset();
        if(code == CURLE_OK || !scheduleRetry(transfer, code))
            complete(transfer);
    }

    static void complete(const std::shared_ptr<Transfer> &transfer) noexcept
    {
        if(!transfer ||
           transfer->completed.exchange(true, std::memory_order_acq_rel))
            return;
        AsyncFetchCompletion completion = std::move(transfer->completion);
        if(!completion)
            return;
        try
        {
            completion(std::move(transfer->result));
        }
        catch(...)
        {
        }
    }

    static int64_t deadlineNanoseconds(
        std::chrono::steady_clock::time_point deadline) noexcept
    {
        if(deadline == std::chrono::steady_clock::time_point::max())
            return INT64_MAX;
        return std::chrono::duration_cast<std::chrono::nanoseconds>(
                   deadline.time_since_epoch())
            .count();
    }

    void notePendingDeadline(
        std::chrono::steady_clock::time_point deadline) noexcept
    {
        const int64_t candidate = deadlineNanoseconds(deadline);
        int64_t current = next_pending_deadline_ns_.load(
            std::memory_order_acquire);
        while(candidate < current &&
              !next_pending_deadline_ns_.compare_exchange_weak(
                  current, candidate, std::memory_order_release,
                  std::memory_order_acquire))
        {
        }
    }

    void cancelQueued(const std::shared_ptr<Transfer> &transfer,
                      std::chrono::steady_clock::time_point now, bool stopping)
    {
        const auto reason = transfer->request.cancellation.reason();
        if(stopping || reason == RequestCancellationReason::Shutdown)
            transfer->curl.abort_reason = AsyncFetchFailure::Shutdown;
        else if(reason == RequestCancellationReason::Deadline || now >= transfer->request.deadline)
            transfer->curl.abort_reason = AsyncFetchFailure::Deadline;
        else
            transfer->curl.abort_reason = AsyncFetchFailure::Cancelled;
        finish(transfer, transfer->curl.abort_reason == AsyncFetchFailure::Deadline
                             ? CURLE_OPERATION_TIMEDOUT : CURLE_ABORTED_BY_CALLBACK, false);
    }

    void prunePending()
    {
        const auto now = std::chrono::steady_clock::now();
        const int64_t now_ns = deadlineNanoseconds(now);
        if(!pending_prune_requested_.exchange(false,
                                              std::memory_order_acq_rel) &&
           now_ns < next_pending_deadline_ns_.load(
                        std::memory_order_acquire))
            return;

        std::list<std::shared_ptr<Transfer>> cancelled;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            int64_t next_deadline = INT64_MAX;
            for(auto iter = pending_.begin(); iter != pending_.end();)
            {
                const std::shared_ptr<Transfer> &transfer = *iter;
                const bool cancellation =
                    transfer->request.cancellation.isCancellationRequested();
                const bool deadline =
                    transfer->request.deadline !=
                        std::chrono::steady_clock::time_point::max() &&
                    now >= transfer->request.deadline;
                if(cancellation || deadline)
                {
                    auto current = iter++;
                    cancelled.splice(cancelled.end(), pending_, current);
                    pending_count_.fetch_sub(1,
                                             std::memory_order_relaxed);
                    continue;
                }
                next_deadline = std::min(
                    next_deadline,
                    deadlineNanoseconds(transfer->request.deadline));
                ++iter;
            }
            next_pending_deadline_ns_.store(next_deadline,
                                            std::memory_order_release);
        }

        for(auto &transfer : cancelled)
            cancelQueued(transfer, now, false);
    }

    bool hasDispatchableWork()
    {
        if(dns_ready_.load(std::memory_order_acquire) ||
           pending_prune_requested_.load(std::memory_order_acquire) ||
           deadlineNanoseconds(std::chrono::steady_clock::now()) >=
               next_pending_deadline_ns_.load(std::memory_order_acquire))
            return true;
        if(handle_window_ != 0 && active_.size() >= handle_window_)
            return false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if(!pending_.empty())
                return true;
        }
        const auto now = std::chrono::steady_clock::now();
        return std::any_of(
            delayed_.begin(), delayed_.end(),
            [now](const std::shared_ptr<Transfer> &transfer) {
                return transfer->retry_at <= now;
            });
    }

    void processPending()
    {
        for(;;)
        {
            std::shared_ptr<Transfer> transfer;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if(pending_.empty() ||
                   (handle_window_ != 0 &&
                    active_.size() >= handle_window_))
                    return;
                transfer = pending_.front();
                pending_.pop_front();
                pending_count_.fetch_sub(1, std::memory_order_relaxed);
            }
            startTransfer(std::move(transfer));
        }
    }

    void startTransfer(std::shared_ptr<Transfer> transfer)
    {
        if(!transfer)
            return;
        transfer->retry_at = std::chrono::steady_clock::time_point::max();
        if(stopping_)
        {
            transfer->curl.abort_reason = AsyncFetchFailure::Shutdown;
            finish(transfer, CURLE_ABORTED_BY_CALLBACK, false);
            return;
        }
        if(transfer->request.cancellation.isCancellationRequested())
        {
            transfer->curl.abort_reason =
                transfer->request.cancellation.reason() ==
                        RequestCancellationReason::Shutdown
                    ? AsyncFetchFailure::Shutdown
                    : AsyncFetchFailure::Cancelled;
            finish(transfer, CURLE_ABORTED_BY_CALLBACK, false);
            return;
        }
        if(transfer->request.deadline !=
               std::chrono::steady_clock::time_point::max() &&
           std::chrono::steady_clock::now() >= transfer->request.deadline)
        {
            transfer->curl.abort_reason = AsyncFetchFailure::Deadline;
            finish(transfer, CURLE_OPERATION_TIMEDOUT, false);
            return;
        }
        const CURLcode code = transfer->configure();
        if(code != CURLE_OK)
        {
            finish(transfer, code, false);
            return;
        }
        if(transfer->dns_result) {
            const CURLcode policy = observeDns(transfer);
            if(policy == CURLE_AGAIN) {
                transfer->handle_detached = true;
                active_[transfer->curl.easy] = transfer;
                active_count_.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            if(policy != CURLE_OK) return finish(transfer, policy, false);
            transfer->dns_result.reset();
        }
        const CURLMcode multi_code =
            curl_multi_add_handle(multi_, transfer->curl.easy);
        if(multi_code != CURLM_OK)
        {
            finish(transfer, CURLE_FAILED_INIT, false);
            return;
        }
        active_[transfer->curl.easy] = transfer;
        active_count_.fetch_add(1, std::memory_order_relaxed);
    }

    void processDelayed()
    {
        const auto now = std::chrono::steady_clock::now();
        for(auto iter = delayed_.begin(); iter != delayed_.end();)
        {
            const std::shared_ptr<Transfer> transfer = *iter;
            if(stopping_ ||
               transfer->request.cancellation.isCancellationRequested() ||
               (transfer->request.deadline !=
                    std::chrono::steady_clock::time_point::max() &&
                now >= transfer->request.deadline))
            {
                iter = delayed_.erase(iter);
                pending_count_.fetch_sub(1, std::memory_order_relaxed);
                cancelQueued(transfer, now, stopping_);
                continue;
            }
            if(now < transfer->retry_at || (handle_window_ != 0 && active_.size() >= handle_window_))
            {
                ++iter;
                continue;
            }
            iter = delayed_.erase(iter);
            pending_count_.fetch_sub(1, std::memory_order_relaxed);
            startTransfer(transfer);
        }
    }

    void performTransfers()
    {
        CURLMcode code;
        do
        {
            code = curl_multi_perform(multi_, &running_handles_);
            running_handles_snapshot_.store(
                static_cast<uint64_t>(std::max(0, running_handles_)),
                std::memory_order_relaxed);
        }
        while(code == CURLM_CALL_MULTI_PERFORM);
        drainMessages();
    }

    void applyRequestedLimits()
    {
        AsyncFetchRuntimeLimits limits;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if(!requested_limits_available_)
                return;
            limits = requested_limits_;
            requested_limits_available_ = false;
        }
        if(curl_multi_setopt(multi_, CURLMOPT_MAX_TOTAL_CONNECTIONS, curlLimit(limits.open)) != CURLM_OK ||
           curl_multi_setopt(multi_, CURLMOPT_MAX_HOST_CONNECTIONS, curlLimit(limits.per_host)) != CURLM_OK ||
           curl_multi_setopt(multi_, CURLMOPT_MAXCONNECTS, curlLimit(limits.idle_cache)) != CURLM_OK)
        {
            writeLog(LOG_LEVEL_ERROR,
                     "OUTBOUND_RUNTIME_LIMIT_UPDATE_FAILED generation=" +
                         std::to_string(limits.generation));
            return;
        }
        handle_window_.store(static_cast<size_t>(std::min<uint64_t>(
                                 limits.active, SIZE_MAX)),
                             std::memory_order_release);
        active_connection_limit_.store(limits.active,
                                       std::memory_order_release);
        per_host_connection_limit_.store(limits.per_host,
                                         std::memory_order_release);
        open_connection_limit_.store(limits.open,
                                     std::memory_order_release);
        connection_cache_limit_.store(limits.idle_cache,
                                      std::memory_order_release);
        runtime_limit_generation_.store(limits.generation,
                                        std::memory_order_release);
        runtime_limit_updates_.fetch_add(1, std::memory_order_relaxed);
    }

    std::shared_ptr<std::atomic<int>> resolveForTransfer(std::string host)
    {
        std::shared_ptr<std::atomic<int>> result;
        {
            std::lock_guard lock(dns_wake_->mutex);
            auto &active = dns_wake_->resolving[host];
            if(auto pending = active.lock()) return pending;
            result = std::make_shared<std::atomic<int>>(dns_queued);
            active = result;
        }
        std::weak_ptr pending(result);
        dispatchPublicDns(host, pending, [host, pending, wake = dns_wake_](CURLcode code) {
            std::lock_guard lock(wake->mutex);
            // Retire this lookup before later requests can see its answer.
            const auto it = wake->resolving.find(host);
            if(it != wake->resolving.end() && !pending.owner_before(it->second) && !it->second.owner_before(pending))
                wake->resolving.erase(it);
            auto result = pending.lock();
            if(result && result->exchange(code) == dns_waiting && wake->engine) {
                wake->engine->dns_ready_.store(true, std::memory_order_release);
                wake->engine->wakeWorker();
            }
        });
        return result;
    }

    CURLcode observeDns(const std::shared_ptr<Transfer> &transfer)
    {
        int state = dns_queued;
        if(transfer->dns_result->compare_exchange_strong(state, dns_waiting) || state == dns_waiting) {
            resolving_hosts_.emplace_back(transfer);
            return CURLE_AGAIN;
        }
        return static_cast<CURLcode>(state);
    }

    void resumeCheckedTransfer(const std::shared_ptr<Transfer> &transfer, CURLcode code)
    {
        if(code == CURLE_OK) {
            transfer->dns_result.reset();
            code = transfer->curl.setRemainingTime();
        }
        if(code == CURLE_OK && curl_multi_add_handle(multi_, transfer->curl.easy) == CURLM_OK)
        {
            transfer->handle_detached = false;
            return;
        }
        finish(transfer, code == CURLE_OK ? CURLE_FAILED_INIT : code, true);
    }

    void followPublicRedirect(const std::shared_ptr<Transfer> &transfer)
    {
        curl_multi_remove_handle(multi_, transfer->curl.easy);
        transfer->handle_detached = true;
        try
        {
            std::string host;
            auto &curl = transfer->curl;
            const CURLcode code = curl.guard.redirect(curl.effective_url, curl.headers.get(),
                                                       transfer->route, host);
            if(code != CURLE_OK || host.empty())
            {
                resumeCheckedTransfer(transfer, code);
                return;
            }

            transfer->dns_result = resolveForTransfer(std::move(host));
            const CURLcode policy = observeDns(transfer);
            if(policy != CURLE_AGAIN)
                resumeCheckedTransfer(transfer, policy);
        }
        catch(...) { finish(transfer, CURLE_OUT_OF_MEMORY, true); }
    }

    void resumeResolvedHosts()
    {
        if(!dns_ready_.exchange(false, std::memory_order_acq_rel)) return;
        for(auto it = resolving_hosts_.begin(); it != resolving_hosts_.end();)
        {
            auto transfer = it->lock();
            if(!transfer || !transfer->handle_detached)
            {
                it = resolving_hosts_.erase(it);
                continue;
            }
            const int code = transfer->dns_result->load(std::memory_order_acquire);
            if(code == dns_waiting)
                ++it;
            else
            {
                it = resolving_hosts_.erase(it);
                resumeCheckedTransfer(transfer, static_cast<CURLcode>(code));
            }
        }
    }

    void drainMessages()
    {
        int remaining = 0;
        while(CURLMsg *message = curl_multi_info_read(multi_, &remaining))
        {
            if(message->msg != CURLMSG_DONE)
                continue;
            auto found = active_.find(message->easy_handle);
            if(found != active_.end())
            {
                auto transfer = found->second;
                if(message->data.result == CURLE_TOO_MANY_REDIRECTS && transfer->curl.guard.check_redirects)
                    followPublicRedirect(transfer);
                else
                    finish(std::move(transfer), message->data.result, true);
            }
        }
    }

    void waitForActivity()
    {
        if(active_.empty())
        {
            std::unique_lock<std::mutex> lock(mutex_);
            const uint64_t generation =
                wake_generation_.load(std::memory_order_acquire);
            if(stopping_ || dns_ready_.load(std::memory_order_acquire) ||
               !pending_.empty())
                return;
            for(const auto &transfer : delayed_)
            {
                if(transfer->request.cancellation.isCancellationRequested() ||
                   (transfer->request.deadline !=
                        std::chrono::steady_clock::time_point::max() &&
                    std::chrono::steady_clock::now() >=
                        transfer->request.deadline))
                    return;
            }
            const auto awakened = [this, generation]() {
                return stopping_ ||
                       !pending_.empty() ||
                       wake_generation_.load(std::memory_order_acquire) !=
                           generation;
            };
            if(delayed_.empty())
                condition_.wait(lock, awakened);
            else
            {
                const auto next = std::min_element(
                    delayed_.begin(), delayed_.end(),
                    [](const auto &left, const auto &right) {
                        return std::min(left->retry_at,
                                        left->request.deadline) <
                               std::min(right->retry_at,
                                        right->request.deadline);
                    });
                condition_.wait_until(
                    lock,
                    std::min((*next)->retry_at, (*next)->request.deadline),
                    awakened);
            }
            return;
        }

        int timeout_ms = 50;
#if LIBCURL_VERSION_NUM >= 0x074400
        timeout_ms = 1000;
        long curl_timeout_ms = -1;
        if(curl_multi_timeout(multi_, &curl_timeout_ms) == CURLM_OK &&
           curl_timeout_ms >= 0)
            timeout_ms = static_cast<int>(
                std::clamp<long>(curl_timeout_ms, 0, timeout_ms));
        const auto now = std::chrono::steady_clock::now();
        auto limitTimeout = [&](auto deadline) {
            if(deadline != std::chrono::steady_clock::time_point::max())
            {
                const auto remaining = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now);
                timeout_ms = static_cast<int>(std::clamp<int64_t>(remaining.count(), 0, timeout_ms));
            }
        };
        for(const auto &[easy, transfer] : active_)
        {
            (void)easy;
            limitTimeout(transfer->request.deadline);
        }
        for(const auto &transfer : delayed_)
        {
            if(handle_window_ == 0 || active_.size() < handle_window_)
                limitTimeout(transfer->retry_at);
            limitTimeout(transfer->request.deadline);
        }
        const int64_t pending_deadline = next_pending_deadline_ns_.load(
            std::memory_order_acquire);
        if(pending_deadline != INT64_MAX)
        {
            const int64_t remaining_ns =
                pending_deadline - deadlineNanoseconds(now);
            const int64_t remaining_ms = remaining_ns <= 0
                                             ? 0
                                             : remaining_ns / 1000000;
            timeout_ms = std::min(
                timeout_ms, static_cast<int>(std::clamp<int64_t>(
                                remaining_ms, 0, timeout_ms)));
        }
#endif
        int ready = 0;
        // Let libcurl use poll-capable primitives. The HTTP server may already
        // hold thousands of client sockets, so outbound descriptors can exceed
        // FD_SETSIZE even when the multi handle itself has few connections.
#if LIBCURL_VERSION_NUM >= 0x074200
        const CURLMcode code =
            curl_multi_poll(multi_, nullptr, 0, timeout_ms, &ready);
#else
        const CURLMcode code =
            curl_multi_wait(multi_, nullptr, 0, timeout_ms, &ready);
#endif
        if(code != CURLM_OK)
            writeLog(LOG_LEVEL_ERROR,
                     "OUTBOUND_MULTI_POLL_ERROR code=" +
                         std::to_string(static_cast<int>(code)));
    }

    void cancelActive()
    {
        std::vector<std::shared_ptr<Transfer>> active;
        active.reserve(active_.size());
        for(const auto &[easy, transfer] : active_)
        {
            (void)easy;
            active.emplace_back(transfer);
        }
        for(auto &transfer : active)
        {
            transfer->curl.abort_reason = AsyncFetchFailure::Shutdown;
            finish(transfer, CURLE_ABORTED_BY_CALLBACK, true);
        }
    }

    void cancelExpired()
    {
        std::vector<std::pair<std::shared_ptr<Transfer>, CURLcode>> cancelled;
        const auto now = std::chrono::steady_clock::now();
        for(const auto &[easy, transfer] : active_)
        {
            (void)easy;
            if(transfer->request.cancellation.isCancellationRequested())
            {
                transfer->curl.abort_reason =
                    transfer->request.cancellation.reason() ==
                            RequestCancellationReason::Shutdown
                        ? AsyncFetchFailure::Shutdown
                        : AsyncFetchFailure::Cancelled;
                cancelled.emplace_back(transfer, CURLE_ABORTED_BY_CALLBACK);
            }
            else if(transfer->request.deadline !=
                        std::chrono::steady_clock::time_point::max() &&
                    now >= transfer->request.deadline)
            {
                transfer->curl.abort_reason = AsyncFetchFailure::Deadline;
                cancelled.emplace_back(transfer, CURLE_OPERATION_TIMEDOUT);
            }
        }
        for(auto &[transfer, code] : cancelled)
            finish(std::move(transfer), code, true);
    }

    void run()
    {
        for(;;)
        {
            applyRequestedLimits();
            prunePending();
            processDelayed();
            processPending();
            resumeResolvedHosts();
            performTransfers();
            cancelExpired();
            bool stopping = false;
            std::list<std::shared_ptr<Transfer>> pending;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                stopping = stopping_;
                if(stopping)
                {
                    pending.swap(pending_);
                    pending_count_.fetch_sub(pending.size(),
                                             std::memory_order_relaxed);
                }
            }
            if(stopping)
            {
                cancelActive();
                for(auto &transfer : pending)
                {
                    transfer->curl.abort_reason =
                        AsyncFetchFailure::Shutdown;
                    finish(transfer, CURLE_ABORTED_BY_CALLBACK, false);
                }
                while(!delayed_.empty())
                {
                    auto transfer = std::move(delayed_.front());
                    delayed_.pop_front();
                    pending_count_.fetch_sub(1, std::memory_order_relaxed);
                    transfer->curl.abort_reason =
                        AsyncFetchFailure::Shutdown;
                    finish(transfer, CURLE_ABORTED_BY_CALLBACK, false);
                }
                break;
            }
            if(hasDispatchableWork())
                continue;
            waitForActivity();
        }
    }

    CURLM *multi_ = nullptr;
    std::atomic<bool> available_{false};
    std::thread worker_;
    std::mutex mutex_;
    std::condition_variable condition_;
    std::list<std::shared_ptr<Transfer>> pending_;
    std::deque<std::shared_ptr<Transfer>> delayed_;
    std::unordered_map<CURL *, std::shared_ptr<Transfer>> active_;
    std::vector<std::weak_ptr<Transfer>> resolving_hosts_;
    std::shared_ptr<DnsWake> dns_wake_ = std::make_shared<DnsWake>();
    std::atomic<bool> dns_ready_{false};
    std::atomic<uint64_t> pending_count_{0};
    std::atomic<uint64_t> active_count_{0};
    std::atomic<uint64_t> running_handles_snapshot_{0};
    std::atomic<uint64_t> wake_generation_{0};
    std::atomic<bool> stopping_{false};
    std::atomic<bool> pending_prune_requested_{false};
    std::atomic<int64_t> next_pending_deadline_ns_{INT64_MAX};
    std::atomic<uint64_t> next_retry_jitter_seed_{1};
    bool performance_mode_ = false;
    bool deterministic_force_max_ = false;
    bool joining_ = false;
    bool joined_ = false;
    uint8_t max_retries_ = 1;
    std::atomic<size_t> handle_window_{0};
    std::atomic<uint64_t> active_connection_limit_{0};
    std::atomic<uint64_t> per_host_connection_limit_{0};
    std::atomic<uint64_t> open_connection_limit_{0};
    std::atomic<uint64_t> connection_cache_limit_{0};
    AsyncFetchRuntimeLimits requested_limits_;
    bool requested_limits_available_ = false;
    std::atomic<uint64_t> runtime_limit_generation_{0};
    std::atomic<uint64_t> runtime_limit_updates_{0};
    int running_handles_ = 0;
};

struct AsyncFetchEngineRuntime
{
    std::mutex mutex;
    std::unique_ptr<CurlMultiEngine> published;
    std::unique_ptr<CurlMultiEngine> candidate;
};

AsyncFetchEngineRuntime &asyncFetchEngineRuntime()
{
    static AsyncFetchEngineRuntime runtime;
    return runtime;
}

CurlMultiEngine &multiEngine()
{
    AsyncFetchEngineRuntime &runtime = asyncFetchEngineRuntime();
    std::lock_guard<std::mutex> lock(runtime.mutex);
    if(!runtime.published)
    {
        runtime.published = std::make_unique<CurlMultiEngine>();
        runtime.published->publish();
        multi_engine_instance.store(runtime.published.get(),
                                    std::memory_order_release);
    }
    return *runtime.published;
}

} // namespace

void fetch::submitMultiFetch(AsyncFetchRequest &&request, ResolvedProxyRoute route,
                             const Settings &settings, AsyncFetchCompletion completion,
                             std::string dns_host)
{
    multiEngine().submit(std::move(request), std::move(route), settings,
                         std::move(completion), std::move(dns_host));
}

void requestOutboundFetchShutdown() noexcept
{
    fetch::shutdownRequested.store(true, std::memory_order_seq_cst);
    if(CurlMultiEngine *engine =
           multi_engine_instance.load(std::memory_order_seq_cst))
        engine->requestShutdown();
}

bool joinOutboundFetchShutdown() noexcept
{
    if(CurlMultiEngine *engine =
           multi_engine_instance.load(std::memory_order_acquire))
        return engine->join();
    return true;
}

bool asyncFetchEngineAvailable() noexcept
{
    return multiEngine().available();
}

bool initializeAsyncFetchEngine() noexcept
{
    try
    {
        return multiEngine().available();
    }
    catch(...)
    {
        return false;
    }
}

bool prepareAsyncFetchEngineCandidate() noexcept
{
    try
    {
        AsyncFetchEngineRuntime &runtime = asyncFetchEngineRuntime();
        std::lock_guard<std::mutex> lock(runtime.mutex);
        if(runtime.published)
            return runtime.published->available();
        if(!runtime.candidate)
            runtime.candidate = std::make_unique<CurlMultiEngine>();
        return runtime.candidate->available();
    }
    catch(...)
    {
        return false;
    }
}

bool commitAsyncFetchEngineCandidate() noexcept
{
    AsyncFetchEngineRuntime &runtime = asyncFetchEngineRuntime();
    std::lock_guard<std::mutex> lock(runtime.mutex);
    if(runtime.published)
        return runtime.published->available();
    if(!runtime.candidate || !runtime.candidate->available())
        return false;
    runtime.published = std::move(runtime.candidate);
    runtime.published->publish();
    multi_engine_instance.store(runtime.published.get(),
                                std::memory_order_release);
    return true;
}

void rollbackAsyncFetchEngineCandidate() noexcept
{
    std::unique_ptr<CurlMultiEngine> candidate;
    AsyncFetchEngineRuntime &runtime = asyncFetchEngineRuntime();
    {
        std::lock_guard<std::mutex> lock(runtime.mutex);
        candidate = std::move(runtime.candidate);
    }
}

bool resetAsyncFetchEngine() noexcept
{
    std::unique_ptr<CurlMultiEngine> retired;
    AsyncFetchEngineRuntime &runtime = asyncFetchEngineRuntime();
    {
        std::lock_guard<std::mutex> lock(runtime.mutex);
        if(runtime.candidate)
            return false;
        multi_engine_instance.store(nullptr, std::memory_order_release);
        retired = std::move(runtime.published);
    }
    if(retired)
    {
        retired->requestShutdown();
        if(!retired->join())
            return false;
    }
    fetch::shutdownRequested.store(false, std::memory_order_release);
    return resetGlobalFetchMemoryBudget();
}

AsyncFetchEngineSnapshot asyncFetchEngineSnapshot() noexcept
{
    if(CurlMultiEngine *engine =
           multi_engine_instance.load(std::memory_order_acquire))
        return engine->snapshot();
    const RetainedResponseByteSnapshot retained =
        retainedResponseByteSnapshot();
    return {false, false, 0, 0, 0, 0, 0, 0, 0, 0, retained.used,
            0, 0, 0};
}

bool requestAsyncFetchRuntimeLimits(
    AsyncFetchRuntimeLimits limits) noexcept
{
    if(CurlMultiEngine *engine =
           multi_engine_instance.load(std::memory_order_acquire))
        return engine->requestRuntimeLimits(limits);
    return false;
}
