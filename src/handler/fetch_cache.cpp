#include "fetch_cache.h"

#include <algorithm>
#include <map>

#include "handler/cache_storage.h"
#include "handler/fetch_route.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "server/webserver.h"
#include "utils/file.h"
#include "utils/logger.h"
#include "utils/md5/md5_interface.h"
#include "utils/resource_control.h"

static std::atomic<uint64_t> cache_fetch_payload_retained_bytes{0};
static std::atomic<uint64_t> cache_fetch_payload_peak_retained_bytes{0};

static std::mutex cache_fetch_mutex;
static std::map<CacheFetchRegistryKey, std::shared_ptr<CacheFetchOperation>>
    cache_fetches;

CacheFetchPayload::~CacheFetchPayload()
{
    cache_fetch_payload_retained_bytes.fetch_sub(
        tracked_retained_bytes_, std::memory_order_relaxed);
}

bool CacheFetchPayload::retainPayloadBytes()
{
    return reservePayloadBytes(content.size() + response_headers.size());
}

bool CacheFetchPayload::reservePayloadBytes(uint64_t bytes)
{
    if(!retained_bytes.retain(bytes))
        return false;
    trackPayloadBytes(bytes);
    return true;
}

void CacheFetchPayload::adoptPayloadBytes(RetainedResponseByteLease lease)
{
    retained_bytes = std::move(lease);
    trackPayloadBytes(retained_bytes.bytes());
}

void CacheFetchPayload::trackPayloadBytes(uint64_t bytes) noexcept
{
    tracked_retained_bytes_ = bytes;
    const uint64_t current = cache_fetch_payload_retained_bytes.fetch_add(
                                 bytes, std::memory_order_relaxed) + bytes;
    uint64_t peak = cache_fetch_payload_peak_retained_bytes.load(
        std::memory_order_relaxed);
    while(current > peak &&
          !cache_fetch_payload_peak_retained_bytes.compare_exchange_weak(
              peak, current, std::memory_order_relaxed, std::memory_order_relaxed))
    {
    }
}

void CacheFetchPayload::releasePayloadBytes() noexcept
{
    cache_fetch_payload_retained_bytes.fetch_sub(
        tracked_retained_bytes_, std::memory_order_relaxed);
    tracked_retained_bytes_ = 0;
    retained_bytes.reset();
}

void storeCachePayload(const std::string &path, const std::string &header_path,
                              const CacheFetchPayload &payload)
{
    const CacheUpdateResult cache_update = updateCacheFiles(
        path, header_path, payload.content, payload.response_headers);
    if(cache_update == CacheUpdateResult::Unchanged)
        writeLog(LOG_LEVEL_WARNING,
                 "CACHE_UPDATE_FAILED body=unchanged headers=unchanged; "
                 "本次已获取内容仍将直接返回。");
    else if(cache_update ==
            CacheUpdateResult::UnchangedHeadersInvalidated)
        writeLog(LOG_LEVEL_WARNING,
                 "CACHE_UPDATE_FAILED body=unchanged "
                 "headers=invalidated; 本次已获取内容仍将直接返回。");
    else if(cache_update == CacheUpdateResult::BodyCommittedUnsynced)
        writeLog(LOG_LEVEL_WARNING,
                 "CACHE_BODY_COMMITTED durability=unconfirmed "
                 "headers=invalidated; 本次已获取内容仍将直接返回。");
    else if(cache_update == CacheUpdateResult::HeadersInvalidated)
        writeLog(LOG_LEVEL_WARNING,
                 "CACHE_BODY_COMMITTED durability=confirmed "
                 "headers=invalidated; 本次已获取内容仍将直接返回。");
}

void eraseCacheFetch(
    const CacheFetchRegistryKey &registry_key,
    const std::shared_ptr<CacheFetchOperation> &operation) noexcept
{
    if(!operation)
        return;
    std::lock_guard<std::mutex> lock(cache_fetch_mutex);
    const auto iter = cache_fetches.find(registry_key);
    if(iter != cache_fetches.end() && iter->second == operation)
        cache_fetches.erase(iter);
}

CacheFetchAttachment attachCacheFetch(
    const CacheFetchRegistryKey &key,
    std::chrono::steady_clock::time_point work_deadline, bool pending_dns)
{
    for(;;)
    {
        std::shared_ptr<CacheFetchOperation> operation;
        bool owner = false;
        {
            std::lock_guard<std::mutex> lock(cache_fetch_mutex);
            const auto it = cache_fetches.find(key);
            if(it == cache_fetches.end())
            {
                operation = std::make_shared<CacheFetchOperation>(work_deadline);
                cache_fetches.emplace(key, operation);
                owner = true;
            }
            else
                operation = it->second;
        }
        // A completed download cannot satisfy a caller still awaiting a DNS check.
        const auto result = operation->attachConsumer();
        if(result == CacheFetchOperation::AttachResult::Attached)
            return {std::move(operation), owner, true};
        if(result == CacheFetchOperation::AttachResult::Completed && !pending_dns)
            return {std::move(operation), owner, false};
        eraseCacheFetch(key, operation);
    }
}

class SubscriptionCacheDoorkeeper
{
public:
    SubscriptionCacheDoorkeeper() noexcept
    {
        const ResourceControlSnapshot resources =
            resourceControlSnapshot();
        uint64_t desired_capacity =
            requestAdmissionSnapshot().max_entries;
        if(resources.calculated_force_max_budget.valid)
            desired_capacity = std::max(
                desired_capacity,
                resources.calculated_force_max_budget
                    .flow_queue_entries);
        capacity_ = static_cast<size_t>(
            resources.effective_mode == "force_max"
                ? std::clamp<uint64_t>(desired_capacity, 2, SIZE_MAX - 1)
                : std::clamp<uint64_t>(desired_capacity, 1024, 16384));
        if((capacity_ & 1U) != 0)
            ++capacity_;
        generation_capacity_ = capacity_ / 2;
    }

    bool admit(const std::string &cache_key,
               unsigned int cache_ttl) noexcept
    {
        try
        {
            const auto now = std::chrono::steady_clock::now();
            const auto expires_at = now + std::chrono::seconds(
                                               std::clamp<unsigned int>(
                                                   cache_ttl, 60, 3600));
            std::lock_guard<std::mutex> lock(mutex_);
            auto current = current_entries_.find(cache_key);
            if(current != current_entries_.end())
            {
                if(current->second.expires > now)
                {
                    current->second.expires = expires_at;
                    ++reuse_admitted_total_;
                    return true;
                }
                current_entries_.erase(current);
            }
            auto previous = previous_entries_.find(cache_key);
            if(previous != previous_entries_.end())
            {
                if(previous->second.expires > now)
                {
                    previous->second.expires = expires_at;
                    ++reuse_admitted_total_;
                    return true;
                }
                previous_entries_.erase(previous);
            }
            if(current_entries_.size() >= generation_capacity_)
            {
                // Keep exactly one completed generation. Swapping reuses the
                // older generation's buckets and keeps total memory bounded;
                // no timer, learning, or workload-dependent capacity change
                // is involved.
                previous_entries_.swap(current_entries_);
                current_entries_.clear();
            }
            force_max_memory::Lease memory;
            if(!memory.acquire(sizeof(Entry) + sizeof(std::string) +
                               cache_key.capacity() + 64))
                return false;
            current_entries_.emplace(cache_key, Entry{std::move(memory), expires_at});
            ++first_seen_bypassed_total_;
        }
        catch(...)
        {
            // This admission hint must never turn an otherwise valid fetch
            // into a failed request. Allocation or lock failures simply skip
            // persistence for this occurrence.
        }
        return false;
    }

    SubscriptionCacheAdmissionSnapshot snapshot(bool enabled) const noexcept
    {
        try
        {
            std::lock_guard<std::mutex> lock(mutex_);
            return {
                enabled,
                static_cast<uint64_t>(capacity_),
                static_cast<uint64_t>(current_entries_.size() +
                                      previous_entries_.size()),
                first_seen_bypassed_total_,
                reuse_admitted_total_,
            };
        }
        catch(...)
        {
            return {enabled};
        }
    }

    void clear() noexcept
    {
        std::lock_guard<std::mutex> lock(mutex_);
        current_entries_.clear();
        previous_entries_.clear();
    }

private:
    struct Entry
    {
        force_max_memory::Lease memory;
        std::chrono::steady_clock::time_point expires;
    };
    mutable std::mutex mutex_;
    std::unordered_map<std::string, Entry>
        current_entries_;
    std::unordered_map<std::string, Entry>
        previous_entries_;
    size_t capacity_ = 1024;
    size_t generation_capacity_ = 512;
    uint64_t first_seen_bypassed_total_ = 0;
    uint64_t reuse_admitted_total_ = 0;
};

static bool subscriptionCacheAdmissionEnabled() noexcept
{
    static const bool enabled = [] {
        const ResourceControlSnapshot resources = resourceControlSnapshot();
        return resources.effective_mode == "force_max" ||
               resources.effective_mode == "adaptive";
    }();
    return enabled;
}

static SubscriptionCacheDoorkeeper &subscriptionCacheDoorkeeper()
{
    static SubscriptionCacheDoorkeeper doorkeeper;
    return doorkeeper;
}

void clearSubscriptionCacheAdmissionHistory() noexcept
{
    subscriptionCacheDoorkeeper().clear();
}

CacheFetchPayloadSnapshot cacheFetchPayloadSnapshot() noexcept
{
    uint64_t registry_entries = 0;
    {
        std::lock_guard<std::mutex> lock(cache_fetch_mutex);
        registry_entries = cache_fetches.size();
    }
    return {
        cache_fetch_payload_retained_bytes.load(std::memory_order_relaxed),
        cache_fetch_payload_peak_retained_bytes.load(
            std::memory_order_relaxed),
        registry_entries,
    };
}

SubscriptionCacheAdmissionSnapshot
subscriptionCacheAdmissionSnapshot() noexcept
{
    const bool enabled = subscriptionCacheAdmissionEnabled();
    if(!enabled)
        return {};
    return subscriptionCacheDoorkeeper().snapshot(true);
}

CacheAdmission cacheAdmission(const OwnedWebGetRequest &request,
                              const std::string &legacy_key,
                              const std::string &path)
{
    const bool cold = subscriptionCacheAdmissionEnabled() && !fileExist(path);
    const bool gated = cold && request.high_cardinality_cache_admission;
    return {cold, gated, !gated || subscriptionCacheDoorkeeper().admit(
                                      legacy_key, request.cache_ttl)};
}

std::string cacheKey(const std::string &url,
                     const ResolvedProxyRoute &route,
                     const string_icase_map *request_headers,
                     bool restricted)
{
    // Restricted callers may only reuse entries fetched under this hop policy.
    const char *prefix = restricted ? public_cache_prefix : "";
    if(route.proxy.mode == ProxyMode::Direct &&
       (!request_headers || request_headers->empty()))
        return prefix + getMD5(url);

    std::string identity = "url:" + std::to_string(url.size()) + ":" + url;
    const std::string proxy_identity = route.cacheIdentity();
    identity += "\nproxy:" + std::to_string(proxy_identity.size()) + ":" + proxy_identity;
    identity += "\nheaders:";
    if(request_headers)
    {
        for(const auto &header : *request_headers)
        {
            std::string name = toLower(header.first);
            identity += "\n" + name + ":" + std::to_string(header.second.size()) + ":" +
                        header.second;
        }
        if(!request_headers->contains("User-Agent"))
        {
            std::string default_user_agent = kFetchUserAgent;
            identity += "\nuser-agent:" + std::to_string(default_user_agent.size()) + ":" +
                        default_user_agent;
        }
    }
    return prefix + getMD5(identity);
}

static std::string build_async_disk_cache_identity(
    const OwnedWebGetRequest &request, const std::string &effective_url,
    const ResolvedProxyRoute &route)
{
    const Settings &settings = effectiveSettings();
    std::string identity =
        "url:" + std::to_string(effective_url.size()) + ":" + effective_url;
    const std::string route_identity = route.cacheIdentity();
    identity += "\nroute:" + std::to_string(route_identity.size()) + ":" +
                route_identity;
    identity += "\ncontext:" +
                std::to_string(static_cast<int>(request.context));
    if(isPublicFetchRestricted(request.context))
        identity += "\npublic-redirect-policy:1";
    identity += "\ntls:" + std::to_string(settings.allowInsecureTls);
    identity += "\nmax-download:" +
                std::to_string(settings.maxAllowedDownloadSize);
    for(const auto &[name, value] : request.request_headers)
    {
        const std::string lower_name = toLower(name);
        identity += "\nheader:" + std::to_string(lower_name.size()) + ":" +
                    lower_name + ":" + std::to_string(value.size()) + ":" +
                    value;
    }
    if(!request.has_request_headers ||
       !request.request_headers.contains("User-Agent"))
        identity += "\ndefault-user-agent:" +
                    std::string(kFetchUserAgent);
    return identity;
}

AsyncCacheIdentity asyncCacheIdentity(const OwnedWebGetRequest &request,
                                      const ResolvedProxyRoute &route,
                                      const std::string &legacy_key,
                                      const std::string &original_dns_host)
{
    // Keep disk keys stable across reloads. In-flight work also depends on the
    // current settings generation, TTL, header capture and pre-rewrite host.
    std::string identity = build_async_disk_cache_identity(request, request.url, route);
    auto path = "cache/" + getMD5("owned-async-cache:" + identity + ":legacy:" + legacy_key);
    identity += "\ngeneration:" + std::to_string(effectiveSettings().configGeneration) +
                "\nttl:" + std::to_string(request.cache_ttl) +
                "\nheaders-captured:" + std::to_string(request.capture_response_headers);
    if(!original_dns_host.empty())
        identity += "\npublic-dns:" + original_dns_host;
    return {std::move(path), std::move(identity)};
}
