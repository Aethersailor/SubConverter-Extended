#ifndef SUBCONVERTER_FETCH_CACHE_H
#define SUBCONVERTER_FETCH_CACHE_H

#include <atomic>
#include <condition_variable>
#include <exception>
#include <mutex>
#include <unordered_map>

#include "handler/webget.h"

struct ResolvedProxyRoute;

struct CacheFetchPayload : OwnedWebGetAsyncPayload
{
    ~CacheFetchPayload();
    bool succeeded() const noexcept
    {
        return status_code == 200 && failure == AsyncFetchFailure::None;
    }

    bool retainPayloadBytes();
    bool reservePayloadBytes(uint64_t bytes);
    void adoptPayloadBytes(RetainedResponseByteLease lease);
    void releasePayloadBytes() noexcept;

private:
    void trackPayloadBytes(uint64_t bytes) noexcept;
    uint64_t tracked_retained_bytes_ = 0;
};

using SharedCacheFetchPayload = std::shared_ptr<const CacheFetchPayload>;

enum class CacheFetchOwnerKind : uint8_t
{
    Sync,
    Async,
};

class CacheFetchOperation
{
public:
    enum class AttachResult
    {
        Attached,
        Completed,
        Abandoned,
        Retired,
    };

    using Callback = std::function<void(SharedCacheFetchPayload,
                                        std::exception_ptr)>;

    explicit CacheFetchOperation(
        std::chrono::steady_clock::time_point work_deadline =
            std::chrono::steady_clock::time_point::max())
        : work_deadline_(work_deadline) {}

    AttachResult attachConsumer()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if(done_)
        {
            // A retry must not reuse a failed result while its owner is still
            // delivering callbacks and has not removed the registry entry.
            if(error_ || !payload_ || !payload_->succeeded())
                return AttachResult::Retired;
            return AttachResult::Completed;
        }
        if(abandoned_)
            return AttachResult::Abandoned;
        ++consumers_;
        return AttachResult::Attached;
    }

    void releaseConsumer() noexcept
    {
        bool cancel = false;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if(consumers_ == 0)
                return;
            --consumers_;
            cancel = consumers_ == 0 && !done_;
            if(cancel)
                abandoned_ = true;
            if(!done_)
                condition_.notify_all();
        }
        if(cancel)
            work_cancellation_.cancel(RequestCancellationReason::NoConsumers);
    }

    RequestCancellationToken workCancellationToken() const
    {
        return work_cancellation_.token();
    }

    std::chrono::steady_clock::time_point workDeadline() const noexcept
    {
        return work_deadline_;
    }

    SharedCacheFetchPayload wait(std::chrono::steady_clock::time_point deadline,
                                 const RequestCancellationToken &cancellation)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        condition_.wait_until(lock, deadline, [&] {
            return done_ || cancellation.isCancellationRequested();
        });
        if(!done_ || cancellation.isCancellationRequested())
            return {};
        const std::exception_ptr error = error_;
        SharedCacheFetchPayload payload = payload_;
        lock.unlock();
        if(error)
            std::rethrow_exception(error);
        return payload;
    }

    uint64_t subscribe(Callback callback)
    {
        if(!callback)
            return 0;
        SharedCacheFetchPayload payload;
        std::exception_ptr error;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if(abandoned_)
                return 0;
            if(!done_)
            {
                const uint64_t id = next_callback_id_++;
                callbacks_.emplace(id, std::move(callback));
                return id;
            }
            payload = payload_;
            error = error_;
        }
        invoke(callback, std::move(payload), std::move(error));
        return 0;
    }

    bool unsubscribe(uint64_t id) noexcept
    {
        if(id == 0)
            return false;
        std::lock_guard<std::mutex> lock(mutex_);
        return callbacks_.erase(id) != 0;
    }

    bool publish(SharedCacheFetchPayload payload)
    {
        return finish(std::move(payload), {});
    }

    bool publishException(std::exception_ptr error)
    {
        return finish({}, std::move(error));
    }

    bool claimCachePersistence(bool requested) noexcept
    {
        return requested &&
               !cache_persistence_claimed_.exchange(
                   true, std::memory_order_acq_rel);
    }

    void requestAsyncCachePersistence(bool requested) noexcept
    {
        if(requested)
            async_cache_persistence_requested_.store(
                true, std::memory_order_release);
    }

    bool asyncCachePersistenceRequested() const noexcept
    {
        return async_cache_persistence_requested_.load(
            std::memory_order_acquire);
    }

private:
    static void invoke(Callback &callback, SharedCacheFetchPayload payload,
                       std::exception_ptr error) noexcept
    {
        try
        {
            callback(std::move(payload), std::move(error));
        }
        catch(...)
        {
        }
    }

    bool finish(SharedCacheFetchPayload payload, std::exception_ptr error)
    {
        std::unordered_map<uint64_t, Callback> callbacks;
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if(done_)
                return false;
            payload_ = std::move(payload);
            error_ = std::move(error);
            done_ = true;
            callbacks.swap(callbacks_);
        }
        condition_.notify_all();
        for(auto &[_, callback] : callbacks)
            invoke(callback, payload_, error_);
        return true;
    }

    std::mutex mutex_;
    std::condition_variable condition_;
    bool done_ = false;
    bool abandoned_ = false;
    const std::chrono::steady_clock::time_point work_deadline_;
    uint64_t consumers_ = 0;
    uint64_t next_callback_id_ = 1;
    RequestCancellationSource work_cancellation_;
    std::atomic_bool cache_persistence_claimed_{false};
    std::atomic_bool async_cache_persistence_requested_{false};
    SharedCacheFetchPayload payload_;
    std::exception_ptr error_;
    std::unordered_map<uint64_t, Callback> callbacks_;
};

using CacheFetchRegistryKey =
    std::pair<std::string, CacheFetchOwnerKind>;

struct CacheFetchAttachment
{
    std::shared_ptr<CacheFetchOperation> operation;
    bool owner;
    bool attached;
};

CacheFetchAttachment attachCacheFetch(
    const CacheFetchRegistryKey &key,
    std::chrono::steady_clock::time_point work_deadline,
    bool pending_dns);
void eraseCacheFetch(const CacheFetchRegistryKey &key,
                     const std::shared_ptr<CacheFetchOperation> &operation) noexcept;
void storeCachePayload(const std::string &path, const std::string &header_path,
                       const CacheFetchPayload &payload);

struct CacheAdmission
{
    bool cold;
    bool gated;
    bool persist;
};

CacheAdmission cacheAdmission(const OwnedWebGetRequest &request,
                              const std::string &legacy_key,
                              const std::string &path);
std::string cacheKey(const std::string &url, const ResolvedProxyRoute &route,
                     const string_icase_map *request_headers, bool restricted);

struct AsyncCacheIdentity
{
    std::string disk_path;
    std::string registry_key;
};

AsyncCacheIdentity asyncCacheIdentity(const OwnedWebGetRequest &request,
                                      const ResolvedProxyRoute &route,
                                      const std::string &legacy_key,
                                      const std::string &original_dns_host);

#endif
