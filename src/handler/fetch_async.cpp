#include "handler/webget.h"

#include <atomic>
#include <ctime>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <sys/stat.h>

#include "handler/cache_storage.h"
#include "handler/cocr_source_url.h"
#include "handler/fetch_cache.h"
#include "handler/fetch_network.h"
#include "handler/fetch_policy.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "utils/file.h"
#include "utils/logger.h"
#include "utils/redact.h"

namespace
{
using namespace fetch;

OwnedWebGetAsyncOutcome cancellationOutcome(
    RequestCancellationReason reason) noexcept
{
    OwnedWebGetAsyncOutcome outcome;
    outcome.cancellation = reason;
    switch(reason)
    {
    case RequestCancellationReason::Deadline:
        outcome.failure = AsyncFetchFailure::Deadline;
        break;
    case RequestCancellationReason::Shutdown:
        outcome.failure = AsyncFetchFailure::Shutdown;
        break;
    case RequestCancellationReason::ClientDisconnected:
    case RequestCancellationReason::NoConsumers:
        outcome.failure = AsyncFetchFailure::Cancelled;
        break;
    case RequestCancellationReason::None:
        break;
    }
    return outcome;
}

void deliver(const OwnedWebGetAsyncCompletion &completion, OwnedWebGetAsyncOutcome outcome) noexcept
{
    try
    {
        if(completion)
            completion(std::move(outcome));
    }
    catch(...)
    {
    }
}

struct Consumer
{
    std::shared_ptr<RequestContext> context;
    OwnedWebGetAsyncCompletion completion;
    RequestCancellationRegistration cancellation_registration;
    std::atomic<bool> completion_claimed{false};

    bool attach(const std::shared_ptr<CacheFetchOperation> &operation, bool attached) noexcept
    {
        std::lock_guard lock(mutex_);
        if(completion_claimed.load(std::memory_order_acquire))
            return false;
        operation_ = operation;
        attached_ = attached;
        return true;
    }

    void setSubscription(const std::shared_ptr<CacheFetchOperation> &operation, uint64_t id) noexcept
    {
        if(!id)
            return;
        {
            std::lock_guard lock(mutex_);
            if(operation_ == operation)
            {
                subscription_id_ = id;
                return;
            }
        }
        // A cancellation may have detached this consumer during subscribe().
        (void)operation->unsubscribe(id);
    }

    void complete(OwnedWebGetAsyncOutcome outcome) noexcept
    {
        if(completion_claimed.exchange(true, std::memory_order_acq_rel))
            return;
        if(context)
        {
            const auto token = context->cancellationToken();
            if(token.reason() != RequestCancellationReason::None)
                outcome = cancellationOutcome(token.reason());
            else
                applyAsyncFetchFailure(context, outcome.failure, token);
        }
        detach();
        deliver(completion, std::move(outcome));
    }

private:
    void detach() noexcept
    {
        std::shared_ptr<CacheFetchOperation> operation;
        uint64_t id;
        bool attached;
        {
            std::lock_guard lock(mutex_);
            operation = std::move(operation_);
            id = subscription_id_;
            attached = attached_;
        }
        if(operation && id)
            (void)operation->unsubscribe(id);
        if(operation && attached)
            operation->releaseConsumer();
    }

    std::mutex mutex_;
    std::shared_ptr<CacheFetchOperation> operation_;
    uint64_t subscription_id_ = 0;
    bool attached_ = false;
};

struct OwnedFetch
{
    OwnedWebGetRequest request;
    SettingsSnapshot settings;
    ResolvedProxyPolicy proxy_snapshot;
    ResolvedProxyRoute initial_route;
    // Direct work belongs to one consumer. Shared work must never retain its
    // first consumer or inherit that consumer's cancellation token.
    std::shared_ptr<Consumer> direct;
    std::shared_ptr<CacheFetchOperation> operation;
    CacheFetchRegistryKey registry_key;
    std::string path;
    std::string header_path;
    bool gated_cache_persistence = false;

    AsyncFetchRequest networkRequest(std::string url) const
    {
        AsyncFetchRequest transfer;
        transfer.url = std::move(url);
        transfer.proxy = request.proxy;
        if(request.has_request_headers)
            transfer.request_headers = request.request_headers;
        transfer.capture_response_headers = operation || request.capture_response_headers;
        transfer.context = request.context;
        transfer.retain_result_bytes = true;
        transfer.public_fetch_restricted = isPublicFetchRestricted(request.context);
        if(operation)
        {
            transfer.deadline = operation->workDeadline();
            transfer.cancellation = operation->workCancellationToken();
        }
        else
        {
            transfer.request_context = direct->context;
            transfer.deadline = direct->context->deadline();
            transfer.cancellation = direct->context->cancellationToken();
        }
        return transfer;
    }

    void publish(SharedCacheFetchPayload payload) const noexcept
    {
        if(operation->publish(std::move(payload)))
            eraseCacheFetch(registry_key, operation);
    }

    void publishException(std::exception_ptr error) const noexcept
    {
        if(operation->publishException(std::move(error)))
            eraseCacheFetch(registry_key, operation);
    }

    void publishFailure(AsyncFetchFailure failure, int status = 0) const noexcept
    {
        try
        {
            auto payload = std::make_shared<CacheFetchPayload>();
            payload->status_code = status;
            payload->failure = failure;
            publish(std::move(payload));
        }
        catch(...)
        {
            publishException(std::current_exception());
        }
    }
};

void submitCacheStep(const std::shared_ptr<OwnedFetch> &state, uint64_t bytes,
                     OwnedWebGetContinuation continuation)
{
    (void)submitOwnedWebGetContinuation(
        RequestCostClass::Low, bytes, state->operation->workDeadline(),
        state->operation->workCancellationToken(), std::move(continuation),
        [state](SchedulerSubmitStatus status, std::exception_ptr error) noexcept {
            switch(status)
            {
            case SchedulerSubmitStatus::Accepted:
                if(error)
                    state->publishFailure(AsyncFetchFailure::Transport);
                return;
            case SchedulerSubmitStatus::Deadline:
                return state->publishFailure(AsyncFetchFailure::Deadline);
            case SchedulerSubmitStatus::Cancelled:
            {
                const auto reason = state->operation->workCancellationToken().reason();
                return state->publishFailure(reason == RequestCancellationReason::None
                    ? AsyncFetchFailure::Cancelled : cancellationOutcome(reason).failure);
            }
            case SchedulerSubmitStatus::Stopping:
                return state->publishFailure(AsyncFetchFailure::Shutdown);
            case SchedulerSubmitStatus::EntryLimit:
            case SchedulerSubmitStatus::ByteLimit:
                writeLog(LOG_LEVEL_ERROR,
                         "OWNED_WEBGET_CONTINUATION_INVARIANT_BROKEN status=" +
                             std::to_string(static_cast<int>(status)));
                return state->publishFailure(AsyncFetchFailure::Capacity);
            }
        });
}

void releasePayload(CacheFetchPayload &payload)
{
    payload.releasePayloadBytes();
    std::string().swap(payload.content);
    std::string().swap(payload.response_headers);
}

enum class CacheRead { Fresh, OnFailure };

bool readPayload(const OwnedFetch &state, CacheFetchPayload &payload, CacheRead mode)
{
    std::shared_lock lock(cache_files_mutex);
    struct stat body {};
    if(stat(state.path.c_str(), &body) != 0)
        return false;
    if(mode == CacheRead::Fresh)
    {
        if(difftime(time(nullptr), body.st_mtime) > state.request.cache_ttl)
            return false;
    }
    else
    {
        if(body.st_size <= 0)
            return false;
        releasePayload(payload);
    }

    struct stat header {};
    const uint64_t body_bytes = body.st_size > 0 ? static_cast<uint64_t>(body.st_size) : 0;
    const uint64_t header_bytes = stat(state.header_path.c_str(), &header) == 0 && header.st_size > 0
        ? static_cast<uint64_t>(header.st_size) : 0;
    const uint64_t bytes = body_bytes > UINT64_MAX - header_bytes
        ? UINT64_MAX : body_bytes + header_bytes;
    if(!payload.reservePayloadBytes(bytes))
    {
        payload.status_code = 0;
        payload.failure = AsyncFetchFailure::Capacity;
        if(mode == CacheRead::Fresh)
            payload.response_headers_touched = true;
        return true;
    }
    payload.content = readCacheFile(state.path);
    if(payload.content.empty())
    {
        payload.releasePayloadBytes();
        return false;
    }
    payload.response_headers = readCachedResponseHeaders(state.header_path);
    payload.response_headers_touched = true;
    payload.status_code = 200;
    payload.failure = AsyncFetchFailure::None;
    return true;
}

void commitOrServeStale(const OwnedFetch &state, CacheFetchPayload &payload)
{
    if(state.operation->workCancellationToken().reason() == RequestCancellationReason::NoConsumers)
    {
        releasePayload(payload);
        payload.status_code = 0;
        payload.failure = AsyncFetchFailure::Cancelled;
    }
    else if(payload.succeeded())
    {
        if(!state.gated_cache_persistence || state.operation->asyncCachePersistenceRequested())
            storeCachePayload(state.path, state.header_path, payload);
    }
    else if(state.settings->serveCacheOnFetchFail)
        readPayload(state, payload, CacheRead::OnFailure);
}

void moveResponse(OwnedWebGetAsyncPayload &payload, AsyncFetchResult &result, bool capture_headers)
{
    payload.status_code = result.status_code;
    payload.failure = result.failure;
    payload.content = std::move(result.content);
    payload.response_headers = std::move(result.response_headers);
    payload.response_headers_touched = capture_headers;
}

void finishNetwork(const std::shared_ptr<OwnedFetch> &state, SharedAsyncFetchResult result) noexcept
{
    try
    {
        if(state->direct)
        {
            auto payload = std::make_shared<OwnedWebGetAsyncPayload>();
            if(result)
            {
                moveResponse(*payload, *result, state->request.capture_response_headers);
                payload->retained_bytes = std::move(result->retained_bytes);
            }
            else
                payload->failure = AsyncFetchFailure::Transport;
            return state->direct->complete({payload, payload->failure});
        }

        const uint64_t bytes = result
            ? static_cast<uint64_t>(result->content.size()) + result->response_headers.size() : 0;
        submitCacheStep(state, bytes, [state, result = std::move(result)] {
            ScopedSettingsView settings_view(state->settings);
            auto payload = std::make_shared<CacheFetchPayload>();
            if(result)
            {
                moveResponse(*payload, *result, true);
                payload->adoptPayloadBytes(std::move(result->retained_bytes));
            }
            else
                payload->failure = AsyncFetchFailure::Transport;
            commitOrServeStale(*state, *payload);
            state->publish(std::move(payload));
        });
    }
    catch(...)
    {
        if(state->direct)
            state->direct->complete({{}, AsyncFetchFailure::Capacity});
        else
            state->publishException(std::current_exception());
    }
}

void startNetwork(const std::shared_ptr<OwnedFetch> &state, std::string dns_host = {})
{
    auto request = state->networkRequest(state->request.url);
    if(!dns_host.empty())
        request.deadline = networkFetchDeadline(request.deadline);
    submitMultiFetch(std::move(request), std::move(state->initial_route), *state->settings,
        [state](SharedAsyncFetchResult original) noexcept {
            try
            {
                std::string url;
                if(!original || !githubFallback(state->request.url,
                        static_cast<CURLcode>(original->transport_code), original->status_code, url))
                    return finishNetwork(state, std::move(original));

                if(state->operation)
                    writeLog(LOG_LEVEL_WARNING, "GitHub Raw 获取失败，正在尝试 jsDelivr 回退源：" +
                                 summarizeUrlForLog(url));
                ScopedSettingsView settings_view(state->settings);
                auto route = resolveProxyRoute(state->proxy_snapshot, url, state->request.context);
                auto fallback = state->networkRequest(std::move(url));
                if(fallback.public_fetch_restricted)
                    removeOriginCredentials(fallback.request_headers);
                // The retained byte lease still covers the original response.
                // Return the fetch budget before submitting the next attempt.
                original->fetch_memory.reset();
                submitMultiFetch(std::move(fallback), std::move(route), *state->settings,
                    [state, original = std::move(original)](SharedAsyncFetchResult result) mutable noexcept {
                        const bool success = result && result->transport_code == CURLE_OK &&
                                             result->status_code == 200;
                        if(state->operation)
                            writeLog(success ? LOG_LEVEL_INFO : LOG_LEVEL_WARNING,
                                     success ? "GitHub Raw 已通过 jsDelivr 回退源获取成功。"
                                             : "GitHub Raw 通过 jsDelivr 回退源获取失败。");
                        finishNetwork(state, success ? std::move(result) : std::move(original));
                    });
            }
            catch(...)
            {
                if(state->direct)
                    state->direct->complete({{}, AsyncFetchFailure::Transport});
                else
                    state->publishException(std::current_exception());
            }
        }, std::move(dns_host));
}

void startCacheOwner(const std::shared_ptr<OwnedFetch> &state) noexcept
{
    try
    {
        submitCacheStep(state, 0, [state] {
            ScopedSettingsView settings_view(state->settings);
            md("cache");
            auto payload = std::make_shared<CacheFetchPayload>();
            if(readPayload(*state, *payload, CacheRead::Fresh))
                state->publish(std::move(payload));
            else
                startNetwork(state);
        });
    }
    catch(...)
    {
        state->publishException(std::current_exception());
    }
}

void startCached(OwnedWebGetRequest request, const SettingsSnapshot &settings,
                 const std::shared_ptr<Consumer> &consumer, std::string dns_host, bool rewritten)
{
    CacheFetchRegistryKey key;
    CacheFetchAttachment attachment{};
    try
    {
        auto proxy = request.proxy.snapshot();
        auto route = resolveProxyRoute(proxy, request.url, request.context);
        const auto legacy_key = cacheKey(request.url, route,
            request.has_request_headers ? &request.request_headers : nullptr,
            isPublicFetchRestricted(request.context));
        auto identity = asyncCacheIdentity(request, route, legacy_key,
                                           rewritten ? dns_host : std::string{});
        const auto admission = cacheAdmission(request, legacy_key, identity.disk_path);
        key = {std::move(identity.registry_key), CacheFetchOwnerKind::Async};
        const auto deadline = consumer->context->deadline();
        attachment = attachCacheFetch(key, deadline, !dns_host.empty());
        const auto &operation = attachment.operation;
        if(!consumer->attach(operation, attachment.attached))
        {
            if(attachment.owner)
                throw std::runtime_error("async owned cache owner cancelled before start");
            if(attachment.attached)
                operation->releaseConsumer();
            return;
        }
        // The consumer now owns the operation attachment, even if subscribe()
        // immediately delivers an already published payload.
        attachment.attached = false;
        operation->requestAsyncCachePersistence(admission.cold && admission.persist);
        const auto id = operation->subscribe(
            [consumer](SharedCacheFetchPayload payload, std::exception_ptr error) {
                if(error || !payload)
                    return consumer->complete({{}, AsyncFetchFailure::Transport});
                consumer->complete({payload, payload->failure});
            });
        consumer->setSubscription(operation, id);
        if(!attachment.owner)
            return;

        auto state = std::make_shared<OwnedFetch>();
        state->request = std::move(request);
        state->settings = settings;
        state->proxy_snapshot = std::move(proxy);
        state->initial_route = std::move(route);
        state->path = std::move(identity.disk_path);
        state->header_path = state->path + "_header";
        state->gated_cache_persistence = admission.gated;
        state->registry_key = key;
        state->operation = operation;
        if(dns_host.empty())
            return startCacheOwner(state);
        const auto token = operation->workCancellationToken();
        checkPublicDns(std::move(dns_host), networkFetchDeadline(deadline), token,
            [state, token](CURLcode code) {
                if(code == CURLE_OK)
                    return startCacheOwner(state);
                state->publishFailure(dnsCheckFailure(code, token),
                                      code == CURLE_REMOTE_ACCESS_DENIED ? 403 : 0);
            });
    }
    catch(...)
    {
        if(attachment.attached)
            attachment.operation->releaseConsumer();
        if(attachment.owner)
        {
            attachment.operation->publishException(std::current_exception());
            eraseCacheFetch(key, attachment.operation);
        }
        consumer->complete({{}, attachment.owner ? AsyncFetchFailure::Transport
                                                 : AsyncFetchFailure::Capacity});
    }
}

void startOwnedFetch(OwnedWebGetRequest request, const SettingsSnapshot &settings,
                     const std::shared_ptr<Consumer> &consumer)
{
    std::string host;
    const bool allowed = inspectFetchUrl(request.url, request.context, host);
    if(consumer->completion_claimed.load(std::memory_order_acquire))
        return;
    if(!allowed)
    {
        auto payload = std::make_shared<OwnedWebGetAsyncPayload>();
        payload->status_code = 403;
        return consumer->complete({payload, AsyncFetchFailure::None});
    }

    auto source = resolveCocrSourceUrl(request.url, settings->customOpenClashRulesSourceSwitch);
    request.url = std::move(source.effective_url);
    request.retention = OwnedWebGetRequest::RetentionPolicy::Result;
    if(startsWith(request.url, "data:"))
    {
        ScopedSettingsView settings_view(settings);
        ScopedRequestContext no_request_context(std::shared_ptr<RequestContext>{});
        auto result = webGetOwned(std::move(request));
        auto payload = std::make_shared<OwnedWebGetAsyncPayload>();
        payload->status_code = result.status_code;
        payload->failure = result.failure;
        payload->content = std::move(result.content);
        payload->response_headers = std::move(result.response_headers);
        payload->response_headers_touched = result.response_headers_touched;
        payload->retained_bytes = std::move(result.retained_bytes);
        return consumer->complete({payload, payload->failure});
    }
    if(request.cache_ttl)
        return startCached(std::move(request), settings, consumer, std::move(host), source.rewritten);

    try
    {
        auto state = std::make_shared<OwnedFetch>();
        state->request = std::move(request);
        state->settings = settings;
        state->direct = consumer;
        state->proxy_snapshot = state->request.proxy.snapshot();
        state->initial_route = resolveProxyRoute(state->proxy_snapshot, state->request.url,
                                                  state->request.context);
        startNetwork(state, std::move(host));
    }
    catch(...)
    {
        consumer->complete({{}, AsyncFetchFailure::Transport});
    }
}
} // namespace

void webGetOwnedAsync(OwnedWebGetRequest request,
                      std::shared_ptr<RequestContext> consumer_context,
                      OwnedWebGetAsyncCompletion completion)
{
    std::shared_ptr<Consumer> consumer;
    try
    {
        consumer = std::make_shared<Consumer>();
        consumer->context = std::move(consumer_context);
        consumer->completion = std::move(completion);
        if(!consumer->context)
            return consumer->complete({{}, AsyncFetchFailure::Capacity});

        auto settings = captureEffectiveSettingsSnapshot();
        if(!settings)
            return consumer->complete({{}, AsyncFetchFailure::Capacity});
        const std::weak_ptr<Consumer> weak = consumer;
        consumer->cancellation_registration = consumer->context->registerCancellationCallback([weak] {
            if(auto current = weak.lock())
                current->complete(cancellationOutcome(current->context->cancellationToken().reason()));
        });
        if(consumer->completion_claimed.load(std::memory_order_acquire))
            return;
        if(RequestContext::Clock::now() >= consumer->context->deadline())
        {
            consumer->context->requestCancellation(RequestCancellationReason::Deadline);
            return;
        }
        startOwnedFetch(std::move(request), settings, consumer);
    }
    catch(...)
    {
        if(consumer)
            consumer->complete({{}, AsyncFetchFailure::Capacity});
        else
            deliver(completion, {{}, AsyncFetchFailure::Capacity});
    }
}
