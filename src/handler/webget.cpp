#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <future>
#include <functional>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <unistd.h>
#include <sys/stat.h>
#include <mutex>
#include <thread>
#include <unordered_map>
#include <utility>
#include <vector>
#include <atomic>
#include <cctype>
#include <climits>
#include <cstdio>
#include <cstdint>

#include <curl/curl.h>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>

#include "handler/cocr_source_url.h"
#include "handler/cache_storage.h"
#include "handler/curl_handle_pool.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "runtime/compute_executor.h"
#include "runtime/memory_budget.h"
#include "server/client_ip.h"
#include "server/socket.h"
#include "server/request_context.h"
#include "server/webserver.h"
#include "utils/base64/base64.h"
#include "utils/bounded_executor.h"
#include "utils/cooperative_cpu.h"
#include "utils/defer.h"
#include "utils/file.h"
#include "utils/md5/md5_interface.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/redact.h"
#include "utils/resource_control.h"
#include "utils/system.h"
#include "utils/urlencode.h"
#include "version.h"
#include "webget.h"

#ifdef _WIN32
#ifndef _stat
#define _stat stat
#endif // _stat
#endif // _WIN32


static auto user_agent_str = "clash.meta";

bool outboundResolverMayUseThreads() noexcept
{
    const curl_version_info_data *version =
        curl_version_info(CURLVERSION_NOW);
    if(version == nullptr)
        return true;
    // c-ares reports its version through this field. ASYNCHDNS without c-ares
    // is commonly libcurl's threaded resolver and may create one helper per
    // active transfer; native backends are conservatively budgeted the same.
    return version->ares == nullptr;
}

struct curl_progress_data
{
    long size_limit = 0L;
    std::chrono::steady_clock::time_point deadline =
        std::chrono::steady_clock::time_point::max();
    RequestCancellationToken cancellation;
    std::shared_ptr<RequestContext> request_context;
    uint64_t context_retained_bytes = 0;
    RetainedResponseByteLease retained_bytes;
    AsyncFetchFailure abort_reason = AsyncFetchFailure::None;
};

static std::atomic<uint64_t> cache_fetch_payload_retained_bytes{0};
static std::atomic<uint64_t> cache_fetch_payload_peak_retained_bytes{0};

struct CacheFetchPayload : OwnedWebGetAsyncPayload
{
    ~CacheFetchPayload()
    {
        cache_fetch_payload_retained_bytes.fetch_sub(
            tracked_retained_bytes_, std::memory_order_relaxed);
    }

    bool retainPayloadBytes()
    {
        const uint64_t bytes = content.size() + response_headers.size();
        return reservePayloadBytes(bytes);
    }

    bool reservePayloadBytes(uint64_t bytes)
    {
        if(!retained_bytes.retain(bytes))
            return false;
        tracked_retained_bytes_ = bytes;
        const uint64_t current = cache_fetch_payload_retained_bytes.fetch_add(
                                     bytes, std::memory_order_relaxed) +
                                 bytes;
        uint64_t peak = cache_fetch_payload_peak_retained_bytes.load(
            std::memory_order_relaxed);
        while(current > peak &&
              !cache_fetch_payload_peak_retained_bytes.compare_exchange_weak(
                  peak, current, std::memory_order_relaxed,
                  std::memory_order_relaxed))
        {
        }
        return true;
    }

    void adoptPayloadBytes(RetainedResponseByteLease lease)
    {
        retained_bytes = std::move(lease);
        const uint64_t bytes = retained_bytes.bytes();
        tracked_retained_bytes_ = bytes;
        const uint64_t current = cache_fetch_payload_retained_bytes.fetch_add(
                                     bytes, std::memory_order_relaxed) +
                                 bytes;
        uint64_t peak = cache_fetch_payload_peak_retained_bytes.load(
            std::memory_order_relaxed);
        while(current > peak &&
              !cache_fetch_payload_peak_retained_bytes.compare_exchange_weak(
                  peak, current, std::memory_order_relaxed,
                  std::memory_order_relaxed))
        {
        }
    }

    void releasePayloadBytes() noexcept
    {
        cache_fetch_payload_retained_bytes.fetch_sub(
            tracked_retained_bytes_, std::memory_order_relaxed);
        tracked_retained_bytes_ = 0;
        retained_bytes.reset();
    }

private:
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
            if(error_ || !payload_ || payload_->status_code != 200 ||
               payload_->failure != AsyncFetchFailure::None)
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

    SharedCacheFetchPayload wait()
    {
        std::unique_lock<std::mutex> lock(mutex_);
        condition_.wait(lock, [this] { return done_; });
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

struct GitHubFileRef
{
    std::string owner;
    std::string repo;
    std::string ref;
    std::string path;
};

struct HttpUrlTarget
{
    bool valid = false;
    std::string host;
    bool https = false;
    unsigned port = 0;
};

static CURLcode curl_init();
static std::string dataGet(const std::string &url);
static void shutdownAsyncFetchEngine() noexcept;
static bool joinAsyncFetchEngine() noexcept;

static bool has_control_character(const std::string &value)
{
    for(unsigned char ch : value)
    {
        if(std::iscntrl(ch))
            return true;
    }
    return false;
}

static std::string normalize_http_host(std::string host)
{
    host = toLower(host);
    // A single trailing dot is the DNS absolute-name spelling of the same
    // host. Repeated dots remain distinct and are never granted a bypass.
    if(host.size() > 1 && host.back() == '.' && host[host.size() - 2] != '.')
        host.pop_back();
    return host;
}

static bool valid_http_port(const std::string &port)
{
    if(port.empty())
        return false;
    unsigned int value = 0;
    for(unsigned char ch : port)
    {
        if(!std::isdigit(ch))
            return false;
        value = value * 10u + static_cast<unsigned int>(ch - '0');
        if(value > 65535u)
            return false;
    }
    return value != 0;
}

static bool has_invalid_http_host_character(const std::string &host)
{
    for(unsigned char ch : host)
    {
        if(std::iscntrl(ch) || std::isspace(ch) || ch == '/' || ch == '?' ||
           ch == '#' || ch == '@' || ch == '[' || ch == ']' || ch == '%')
            return true;
    }
    return false;
}

#if LIBCURL_VERSION_NUM >= 0x073e00
static bool get_curl_url_part(CURLU *handle, CURLUPart part,
                              unsigned int flags, std::string &value)
{
    char *raw = nullptr;
    if(curl_url_get(handle, part, &raw, flags) != CURLUE_OK)
        return false;
    value.assign(raw);
    curl_free(raw);
    return true;
}
#endif

static HttpUrlTarget parse_http_url_target(const std::string &url)
{
    HttpUrlTarget result;
    if(url.empty() || has_control_character(url))
        return result;

#if LIBCURL_VERSION_NUM >= 0x073e00
    if(curl_init() != CURLE_OK)
        return result;
    CURLU *handle = curl_url();
    if(handle == nullptr)
        return result;
    const CURLUcode set_result =
        curl_url_set(handle, CURLUPART_URL, url.c_str(), 0);
    std::string scheme;
    std::string host;
    bool valid = set_result == CURLUE_OK &&
                 get_curl_url_part(handle, CURLUPART_SCHEME, 0, scheme) &&
                 get_curl_url_part(handle, CURLUPART_HOST, 0, host);
    if(valid)
    {
        scheme = toLower(scheme);
        valid = scheme == "http" || scheme == "https";
        result.https = scheme == "https";
        result.port = result.https ? 443 : 80;
    }
    if(valid && host.size() >= 2 && host.front() == '[' && host.back() == ']')
        host = host.substr(1, host.size() - 2);
    if(valid && (host.empty() || has_invalid_http_host_character(host)))
        valid = false;

    char *raw_port = nullptr;
    if(valid)
    {
        const CURLUcode port_result =
            curl_url_get(handle, CURLUPART_PORT, &raw_port, 0);
        if(port_result == CURLUE_OK)
        {
            const std::string port(raw_port);
            curl_free(raw_port);
            raw_port = nullptr;
            valid = valid_http_port(port);
            if(valid)
                result.port = static_cast<unsigned>(to_int(port, 0));
        }
        else if(port_result != CURLUE_NO_PORT)
            valid = false;
    }
    if(raw_port != nullptr)
        curl_free(raw_port);
    curl_url_cleanup(handle);
    if(!valid)
        return result;
    result.host = normalize_http_host(host);
#else
    // curl's URL API was introduced in 7.62. Older supported builds use a
    // deliberately conservative parser: ambiguous or encoded hosts are not
    // eligible for a loopback bypass and restricted requests reject them.
    const size_t scheme_end = url.find("://");
    if(scheme_end == std::string::npos || scheme_end == 0)
        return result;
    const std::string scheme = toLower(url.substr(0, scheme_end));
    if(scheme != "http" && scheme != "https")
        return result;
    result.https = scheme == "https";
    const size_t authority_start = scheme_end + 3;
    const size_t authority_end = url.find_first_of("/?#", authority_start);
    std::string authority = url.substr(
        authority_start, authority_end == std::string::npos
                             ? std::string::npos
                             : authority_end - authority_start);
    const size_t userinfo_end = authority.rfind('@');
    if(userinfo_end != std::string::npos)
        authority.erase(0, userinfo_end + 1);
    if(authority.empty())
        return result;

    std::string host;
    std::string port;
    if(authority.front() == '[')
    {
        const size_t close = authority.find(']');
        if(close == std::string::npos || close == 1)
            return result;
        host = authority.substr(1, close - 1);
        if(close + 1 < authority.size())
        {
            if(authority[close + 1] != ':')
                return result;
            port = authority.substr(close + 2);
        }
    }
    else
    {
        const size_t colon = authority.rfind(':');
        if(colon != std::string::npos)
        {
            if(authority.find(':') != colon)
                return result;
            host = authority.substr(0, colon);
            port = authority.substr(colon + 1);
        }
        else
            host = authority;
    }
    if(host.empty() || has_invalid_http_host_character(host) ||
       (!port.empty() && !valid_http_port(port)) || authority.back() == ':')
        return result;
    result.host = normalize_http_host(host);
    result.port = port.empty() ? (result.https ? 443 : 80)
                               : static_cast<unsigned>(to_int(port, 0));
#endif

    result.valid = !result.host.empty();
    return result;
}

bool isValidHttpUrl(const std::string &url)
{
    return parse_http_url_target(url).valid;
}

static std::string initial_bypass_no_proxy_pattern(const std::string &host)
{
    const client_ip::Address address = client_ip::parseAddress(host);
    if(!address.valid())
        // Hostname bypass rules use label-boundary matching before this point.
        // Passing only the actual initial host keeps redirect-time expansion
        // inside that already-authorized domain subtree.
        return host;

#if LIBCURL_VERSION_NUM >= 0x075600
    const curl_version_info_data *version = curl_version_info(CURLVERSION_NOW);
    if(version != nullptr && version->version_num >= 0x075600)
        return host + (host.find(':') == std::string::npos ? "/32" : "/128");
#endif
    // Before 7.86 libcurl cannot express an exact numeric NOPROXY match. A
    // plain IP entry also matches hostname suffixes, so fail closed instead.
    return "";
}

enum class NoProxyDirective
{
    None,
    InheritEnvironment,
    ForceProxy,
    InitialBypass,
};

struct ResolvedProxyRoute
{
    ResolvedProxyPolicy proxy;
    NoProxyDirective no_proxy = NoProxyDirective::None;
    std::string bypass_host;
    std::string bypass_rule;
    std::string no_proxy_pattern;
    std::string inherited_no_proxy;

    std::string cacheIdentity() const
    {
        std::string identity = "routing-v3\n" + proxy.cacheIdentity() +
                               "\nnoproxy=";
        switch(no_proxy)
        {
        case NoProxyDirective::None:
            identity += "none";
            break;
        case NoProxyDirective::InheritEnvironment:
            identity += "inherit:" + inherited_no_proxy;
            break;
        case NoProxyDirective::ForceProxy:
            identity += "force";
            break;
        case NoProxyDirective::InitialBypass:
            identity += "bypass:" + no_proxy_pattern + ":" + bypass_rule;
            break;
        }
        return identity;
    }
};

static ResolvedProxyRoute resolveProxyRoute(
    const ResolvedProxyPolicy &snapshot, const std::string &url,
    FetchContext context)
{
    ResolvedProxyRoute route;
    route.proxy = snapshot;
    switch(snapshot.mode)
    {
    case ProxyMode::Direct:
    case ProxyMode::Cors:
        break;
    case ProxyMode::System:
        if(isPublicFetchRestricted(context) && !snapshot.endpoint.empty())
            // A public request must not inherit a redirect-time bypass that
            // can turn a proxied remote URL into a direct loopback request.
            route.no_proxy = NoProxyDirective::ForceProxy;
        else
        {
            route.no_proxy = NoProxyDirective::InheritEnvironment;
            route.inherited_no_proxy = getEnv("no_proxy");
            if(route.inherited_no_proxy.empty())
                route.inherited_no_proxy = getEnv("NO_PROXY");
        }
        break;
    case ProxyMode::Explicit:
        route.no_proxy = NoProxyDirective::ForceProxy;
        if(!isPublicFetchRestricted(context))
        {
            const HttpUrlTarget target = parse_http_url_target(url);
            const ProxyBypassMatch match =
                target.valid ? snapshot.bypass.matchHost(target.host)
                             : ProxyBypassMatch {};
            const std::string pattern = match.matched
                                            ? initial_bypass_no_proxy_pattern(
                                                  target.host)
                                            : "";
            if(!pattern.empty())
            {
                route.no_proxy = NoProxyDirective::InitialBypass;
                route.bypass_host = target.host;
                route.bypass_rule = match.rule;
                route.no_proxy_pattern = pattern;
            }
        }
        break;
    }
    return route;
}

static std::mutex cache_fetch_mutex;
using CacheFetchRegistryKey =
    std::pair<std::string, CacheFetchOwnerKind>;
static std::map<CacheFetchRegistryKey, std::shared_ptr<CacheFetchOperation>>
    cache_fetches;
static std::atomic_bool outbound_fetch_shutdown_requested {false};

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

void requestOutboundFetchShutdown() noexcept
{
    outbound_fetch_shutdown_requested.store(true,
                                             std::memory_order_seq_cst);
    shutdownAsyncFetchEngine();
}

bool joinOutboundFetchShutdown() noexcept
{
    return joinAsyncFetchEngine();
}

class CacheFetchOwnerCleanup
{
public:
    CacheFetchOwnerCleanup(bool owner, CacheFetchRegistryKey key,
                           std::shared_ptr<CacheFetchOperation> operation)
        : owner_(owner), key_(std::move(key)),
          operation_(std::move(operation)) {}
    ~CacheFetchOwnerCleanup()
    {
        if(!owner_)
            return;
        std::lock_guard<std::mutex> lock(cache_fetch_mutex);
        auto iter = cache_fetches.find(key_);
        if(iter != cache_fetches.end() && iter->second == operation_)
            cache_fetches.erase(iter);
    }

private:
    bool owner_;
    CacheFetchRegistryKey key_;
    std::shared_ptr<CacheFetchOperation> operation_;
};

class CacheFetchConsumerGuard
{
public:
    CacheFetchConsumerGuard(std::shared_ptr<CacheFetchOperation> operation,
                            bool attached)
        : operation_(std::move(operation)), attached_(attached) {}
    ~CacheFetchConsumerGuard()
    {
        if(attached_ && operation_)
            operation_->releaseConsumer();
    }

private:
    std::shared_ptr<CacheFetchOperation> operation_;
    bool attached_ = false;
};

static CURLcode curl_init()
{
    static std::once_flag init_flag;
    static CURLcode init_result = CURLE_FAILED_INIT;
    std::call_once(init_flag, []() {
        init_result = curl_global_init(CURL_GLOBAL_ALL);
    });
    return init_result;
}

static std::string build_cache_key(const std::string &url,
                                   const ResolvedProxyRoute &route,
                                   const string_icase_map *request_headers,
                                   bool restricted)
{
    // Restricted callers may only reuse entries fetched under this hop policy.
    const char *prefix = restricted ? "public-v1-" : "";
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
            std::string default_user_agent = user_agent_str;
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
                    std::string(user_agent_str);
    return identity;
}

static std::string build_async_cache_identity(
    const OwnedWebGetRequest &request, const std::string &effective_url,
    const ResolvedProxyRoute &route)
{
    const Settings &settings = effectiveSettings();
    return build_async_disk_cache_identity(request, effective_url, route) +
           "\ngeneration:" + std::to_string(settings.configGeneration) +
           "\nttl:" + std::to_string(request.cache_ttl) +
           "\nheaders-captured:" +
           std::to_string(request.capture_response_headers);
}

static std::string strip_url_query_fragment(const std::string &url)
{
    std::string::size_type pos = url.find_first_of("?#");
    if(pos == std::string::npos)
        return url;
    return url.substr(0, pos);
}

static std::string join_path_segments(const string_array &segments, size_t start,
                                      size_t end)
{
    std::string result;
    for(size_t i = start; i < end; i++)
    {
        if(!result.empty())
            result += "/";
        result += segments[i];
    }
    return result;
}

static bool split_github_ref_path(const string_array &segments, size_t ref_start,
                                  std::string &ref, std::string &path)
{
    if(segments.size() <= ref_start + 1)
        return false;

    size_t path_start = ref_start + 1;
    if(segments[ref_start] == "refs" &&
       (segments[ref_start + 1] == "heads" ||
        segments[ref_start + 1] == "tags"))
    {
        if(segments.size() <= ref_start + 3)
            return false;
        ref = join_path_segments(segments, ref_start, ref_start + 3);
        path_start = ref_start + 3;
    }
    else
        ref = segments[ref_start];

    if(path_start >= segments.size())
        return false;

    path = join_path_segments(segments, path_start, segments.size());
    return !ref.empty() && !path.empty();
}

static bool parse_raw_githubusercontent_url(const std::string &url,
                                            GitHubFileRef &file_ref)
{
    const std::string https_prefix = "https://raw.githubusercontent.com/";
    const std::string http_prefix = "http://raw.githubusercontent.com/";
    std::string content_path;

    if(startsWith(url, https_prefix))
        content_path = url.substr(https_prefix.size());
    else if(startsWith(url, http_prefix))
        content_path = url.substr(http_prefix.size());
    else
        return false;

    string_array segments = split(content_path, "/");
    if(segments.size() < 4)
        return false;

    file_ref.owner = segments[0];
    file_ref.repo = segments[1];
    return split_github_ref_path(segments, 2, file_ref.ref, file_ref.path);
}

static bool parse_github_file_url(const std::string &url, GitHubFileRef &file_ref)
{
    const std::string https_prefix = "https://github.com/";
    const std::string http_prefix = "http://github.com/";
    std::string content_path;

    if(startsWith(url, https_prefix))
        content_path = url.substr(https_prefix.size());
    else if(startsWith(url, http_prefix))
        content_path = url.substr(http_prefix.size());
    else
        return false;

    string_array segments = split(content_path, "/");
    if(segments.size() < 5)
        return false;
    if(segments[2] != "raw" && segments[2] != "blob")
        return false;

    file_ref.owner = segments[0];
    file_ref.repo = segments[1];
    return split_github_ref_path(segments, 3, file_ref.ref, file_ref.path);
}

static bool build_jsdelivr_github_url(const std::string &url,
                                      std::string &fallback_url)
{
    GitHubFileRef file_ref;
    std::string clean_url = strip_url_query_fragment(url);
    if(!parse_raw_githubusercontent_url(clean_url, file_ref) &&
       !parse_github_file_url(clean_url, file_ref))
        return false;

    const std::string scheme = startsWith(clean_url, "http://") ? "http" : "https";
    fallback_url = scheme + "://cdn.jsdelivr.net/gh/" + file_ref.owner + "/" +
                   file_ref.repo + "@" + file_ref.ref + "/" + file_ref.path;
    return true;
}

static bool ipv4_in_cidr(uint32_t address, uint32_t network, unsigned int bits)
{
    uint32_t mask = bits == 0 ? 0 : (0xffffffffu << (32 - bits));
    return (address & mask) == network;
}

static bool is_blocked_ip_address(const std::string &text, bool allow_fake_ip = false)
{
    const auto address = client_ip::parseAddress(text);
    const auto &bytes = address.bytes;
    if(address.family == client_ip::Family::IPv6)
    {
        const bool unspecified_or_loopback = bytes[15] <= 1 &&
            std::all_of(bytes.begin(), bytes.begin() + 15, [](uint8_t b) { return b == 0; });
        return unspecified_or_loopback || (bytes[0] & 0xfe) == 0xfc ||
               (bytes[0] == 0xfe && (bytes[1] & 0xc0) == 0x80) || bytes[0] == 0xff;
    }
    if(address.family != client_ip::Family::IPv4)
        return false;
    const uint32_t ip = (uint32_t(bytes[0]) << 24) | (uint32_t(bytes[1]) << 16) |
                        (uint32_t(bytes[2]) << 8) | bytes[3];
    return ipv4_in_cidr(ip, 0x00000000u, 8) ||     // 0.0.0.0/8
           ipv4_in_cidr(ip, 0x0a000000u, 8) ||     // 10.0.0.0/8
           ipv4_in_cidr(ip, 0x64400000u, 10) ||    // 100.64.0.0/10
           ipv4_in_cidr(ip, 0x7f000000u, 8) ||     // 127.0.0.0/8
           ipv4_in_cidr(ip, 0xa9fe0000u, 16) ||    // 169.254.0.0/16
           ipv4_in_cidr(ip, 0xac100000u, 12) ||    // 172.16.0.0/12
           ipv4_in_cidr(ip, 0xc0a80000u, 16) ||    // 192.168.0.0/16
           (!allow_fake_ip && ipv4_in_cidr(ip, 0xc6120000u, 15)) || // Fake-IP
           ipv4_in_cidr(ip, 0xe0000000u, 4) ||     // 224.0.0.0/4
           ipv4_in_cidr(ip, 0xf0000000u, 4) ||     // 240.0.0.0/4
           ip == 0xffffffffu;
}

static bool is_blocked_hostname(const std::string &host)
{
    if(host == "localhost" || endsWith(host, ".localhost"))
        return true;
    if(endsWith(host, ".local") || endsWith(host, ".localdomain") ||
       endsWith(host, ".home.arpa"))
        return true;
    return false;
}

static bool public_http_target_allowed(const HttpUrlTarget &target)
{
    return target.valid && !is_blocked_hostname(target.host) &&
           !is_blocked_ip_address(target.host);
}

static const char *numeric_socket_address(const sockaddr *address, char (&host)[INET6_ADDRSTRLEN])
{
    if(address->sa_family == AF_INET)
        return inet_ntop(AF_INET, &reinterpret_cast<const sockaddr_in *>(address)->sin_addr, host, sizeof(host));
    if(address->sa_family == AF_INET6)
        return inet_ntop(AF_INET6, &reinterpret_cast<const sockaddr_in6 *>(address)->sin6_addr, host, sizeof(host));
    return nullptr;
}

static bool public_dns_allowed(const std::string &host)
{
    addrinfo hints{};
    hints.ai_socktype = SOCK_STREAM;
    addrinfo *answers = nullptr;
    if(getaddrinfo(host.c_str(), nullptr, &hints, &answers) != 0)
        return true; // a configured proxy may resolve it remotely
    const std::unique_ptr<addrinfo, decltype(&freeaddrinfo)> owned(answers, freeaddrinfo);
    for(auto *answer = answers; answer; answer = answer->ai_next)
    {
        char ip[INET6_ADDRSTRLEN];
        if(!numeric_socket_address(answer->ai_addr, ip) || is_blocked_ip_address(ip, true)) {
            writeLog(LOG_LEVEL_WARNING, "已阻止公开请求：目标主机解析到本地或私有地址 host=" + host);
            return false;
        }
    }
    return true;
}

static bool same_http_origin(const HttpUrlTarget &left, const HttpUrlTarget &right)
{
    return left.valid && right.valid && left.https == right.https &&
           left.port == right.port && left.host == right.host;
}

// System DNS can outlive a request. Workers only retain the hostname and
// lookup state; the timer releases the caller at its original deadline.
class PublicDnsResolver
{
    using Clock = std::chrono::steady_clock;
    using Completion = std::function<void(CURLcode)>;
    struct Lookup {
        boost::asio::steady_timer timer;
        Clock::time_point deadline;
        RequestCancellationToken cancellation;
        RequestCancellationRegistration registration;
        Completion completion;

        Lookup(boost::asio::io_context &io, Clock::time_point end, RequestCancellationToken token, Completion done)
            : timer(io, end), deadline(end), cancellation(std::move(token)), completion(std::move(done)) {}

        void finish(CURLcode code, bool timer_fired = false) {
            if(!completion) return;
            if(cancellation.isCancellationRequested())
                code = cancellation.reason() == RequestCancellationReason::Deadline ?
                    CURLE_OPERATION_TIMEDOUT : CURLE_ABORTED_BY_CALLBACK;
            else if(Clock::now() >= deadline)
                code = CURLE_OPERATION_TIMEDOUT;
            auto done = std::exchange(completion, {});
            if(!timer_fired) timer.cancel();
            try { done(code); }
            catch(...) { writeLog(LOG_LEVEL_ERROR, "Public DNS completion failed"); }
        }
    };
    boost::asio::io_context io_;
    decltype(boost::asio::make_work_guard(io_)) work_{boost::asio::make_work_guard(io_)};
    BoundedExecutor workers_;
    std::thread dispatcher_;

public:
    explicit PublicDnsResolver(int concurrency)
        : workers_(static_cast<size_t>(std::clamp(concurrency, 2, 4)), 256),
          dispatcher_([this] { io_.run(); }) {}
    ~PublicDnsResolver() {
        workers_.shutdown();
        work_.reset();
        dispatcher_.join();
    }

    template<class Admission>
    void dispatch(std::string host, Admission admission, Completion done) {
        auto work = [host = std::move(host), admission = std::move(admission), done] {
            CURLcode code = outbound_fetch_shutdown_requested.load() ? CURLE_ABORTED_BY_CALLBACK : admission();
            if(code == CURLE_OK) {
                try { code = public_dns_allowed(host) ? CURLE_OK : CURLE_REMOTE_ACCESS_DENIED; }
                catch(...) { code = CURLE_FAILED_INIT; }
            }
            done(code);
        };
        if(workers_.tryPost(std::move(work)) != ExecutorSubmitStatus::Accepted)
            done(CURLE_OUT_OF_MEMORY);
    }

    void resolve(std::string host, Clock::time_point deadline, RequestCancellationToken token, Completion done) {
        dispatch(std::move(host), [deadline, token = std::move(token)] {
            if(token.isCancellationRequested()) return CURLE_ABORTED_BY_CALLBACK;
            return Clock::now() >= deadline ? CURLE_OPERATION_TIMEDOUT : CURLE_OK;
        }, std::move(done));
    }

    void check(std::string host, Clock::time_point deadline, RequestCancellationToken token, Completion done) {
        auto op = std::make_shared<Lookup>(io_, deadline, std::move(token), std::move(done));
        op->timer.async_wait([op](const boost::system::error_code &ec) {
            if(!ec) op->finish(CURLE_OPERATION_TIMEDOUT, true);
        });
        op->registration = op->cancellation.registerCallback([this, weak = std::weak_ptr(op)] {
            boost::asio::post(io_, [weak] { if(auto op = weak.lock()) op->finish(CURLE_ABORTED_BY_CALLBACK); });
        });
        resolve(std::move(host), deadline, op->cancellation, [this, op](CURLcode code) {
            boost::asio::post(io_, [op, code] { op->finish(code); });
        });
    }
};

static PublicDnsResolver &publicDnsResolver(int concurrency = effectiveSettings().maxConcurThreads)
{
    static PublicDnsResolver resolver(concurrency);
    return resolver;
}

void preparePublicDnsResolver(int concurrency)
{
    (void)publicDnsResolver(concurrency);
}

static bool inspectFetchUrl(const std::string &url, FetchContext context, std::string &dns_host)
{
    if(!isPublicFetchRestricted(context))
        return true;
    if(url.empty() || url.front() == ' ' || url.back() == ' ' || has_control_character(url))
    {
        writeLog(LOG_LEVEL_WARNING, "已阻止公开请求获取格式异常的 URL：" + summarizeUrlForLog(url));
        return false;
    }

    // Match the inline decoder's scheme check before allowing a non-HTTP URL.
    if(startsWith(url, "data:"))
        return true;
    if(!curl_strnequal(url.c_str(), "http://", 7) && !curl_strnequal(url.c_str(), "https://", 8))
    {
        writeLog(LOG_LEVEL_WARNING, "已阻止公开请求获取不支持协议的 URL：" + summarizeUrlForLog(url));
        return false;
    }

    const HttpUrlTarget target = parse_http_url_target(url);
    if(!target.valid)
    {
        writeLog(LOG_LEVEL_WARNING,
                 "已阻止公开请求获取格式异常的 HTTP(S) URL：" + summarizeUrlForLog(url));
        return false;
    }

    if(!public_http_target_allowed(target))
    {
        writeLog(LOG_LEVEL_WARNING, "已阻止公开请求访问本地或私有主机：" + summarizeUrlForLog(url));
        return false;
    }

    if(!client_ip::parseAddress(target.host).valid())
        dns_host = target.host;
    return true;
}

struct PublicFetchGuard
{
    CURL *easy = nullptr;
    bool check_peer = false;
    bool check_redirects = false;
    bool denied = false;
    unsigned hops = 0;
    std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)> cross_origin_headers{nullptr, curl_slist_free_all};
};

static int public_fetch_prereq_callback(void *clientp, char *peer, char *, int, int) noexcept
{
    auto &guard = *static_cast<PublicFetchGuard *>(clientp);
    try
    {
        if(guard.check_peer && (!peer || !client_ip::parseAddress(peer).valid() || is_blocked_ip_address(peer, true)))
        {
            guard.denied = true;
            return CURL_PREREQFUNC_ABORT;
        }
        long redirects = 0;
        curl_easy_getinfo(guard.easy, CURLINFO_REDIRECT_COUNT, &redirects);
        if(redirects > 0)
        {
            char *url = nullptr;
            if(curl_easy_getinfo(guard.easy, CURLINFO_EFFECTIVE_URL, &url) != CURLE_OK ||
               !url || !public_http_target_allowed(parse_http_url_target(url)))
            {
                guard.denied = true;
                return CURL_PREREQFUNC_ABORT;
            }
        }
        guard.denied = false;
        return CURL_PREREQFUNC_OK;
    }
    catch(...)
    {
        return CURL_PREREQFUNC_ABORT;
    }
}

static curl_socket_t open_public_socket(void *data, curlsocktype, curl_sockaddr *address) noexcept
{
    try
    {
        auto &guard = *static_cast<PublicFetchGuard *>(data);
        if(guard.check_peer)
        {
            char host[INET6_ADDRSTRLEN];
            if(!numeric_socket_address(&address->addr, host) || is_blocked_ip_address(host, true))
            {
                guard.denied = true;
                return CURL_SOCKET_BAD;
            }
        }
#ifdef SOCK_CLOEXEC
        return ::socket(address->family, address->socktype | SOCK_CLOEXEC, address->protocol);
#elif defined(_WIN32) && defined(WSA_FLAG_NO_HANDLE_INHERIT)
        return WSASocketW(address->family, address->socktype, address->protocol,
                          nullptr, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
#else
        return ::socket(address->family, address->socktype, address->protocol);
#endif
    }
    catch(...) { return CURL_SOCKET_BAD; }
}

static CURLcode configure_public_fetch(CURL *easy, PublicFetchGuard &guard,
                                       const ResolvedProxyRoute &route, bool restricted)
{
    if(!restricted)
        return CURLE_OK;
    guard.easy = easy;
    guard.check_peer = route.proxy.mode == ProxyMode::Direct ||
        (route.proxy.mode == ProxyMode::System && route.proxy.endpoint.empty());
    guard.check_redirects = !guard.check_peer;
    const bool direct_transport = guard.check_peer || route.proxy.mode == ProxyMode::Cors;
    CURLcode code = CURLE_OK;
    if(direct_transport)
    {
        code = curl_easy_setopt(easy, CURLOPT_OPENSOCKETFUNCTION, open_public_socket);
        if(code == CURLE_OK)
            code = curl_easy_setopt(easy, CURLOPT_OPENSOCKETDATA, &guard);
        if(code == CURLE_OK)
            code = curl_easy_setopt(easy, CURLOPT_PREREQFUNCTION, public_fetch_prereq_callback);
        if(code == CURLE_OK)
            code = curl_easy_setopt(easy, CURLOPT_PREREQDATA, &guard);
    }
    // A proxy's peer address identifies the proxy. Stop at each visible
    // redirect and use libcurl's resolved next URL before following it.
    if(code == CURLE_OK && guard.check_redirects)
        code = curl_easy_setopt(easy, CURLOPT_MAXREDIRS, 0L);
    return code;
}

static CURLcode prepare_public_redirect(PublicFetchGuard &guard, const std::string &first_url,
                                        curl_slist *headers, const ResolvedProxyRoute &route,
                                        std::string &dns_host)
{
    char *next = nullptr;
    char *current = nullptr;
    if(guard.hops >= 20 || curl_easy_getinfo(guard.easy, CURLINFO_REDIRECT_URL, &next) != CURLE_OK ||
       !next || curl_easy_getinfo(guard.easy, CURLINFO_EFFECTIVE_URL, &current) != CURLE_OK || !current)
        return CURLE_TOO_MANY_REDIRECTS;
    const std::string url(next);
    const auto target = parse_http_url_target(url);
    const auto origin = parse_http_url_target(first_url);
    const bool same_origin = same_http_origin(target, origin);
    const bool cors = route.proxy.mode == ProxyMode::Cors;
    // Compare the relay's path separately from its normalized authority: a
    // redirect may spell the default port explicitly or change host case.
    auto relay_upstream = [&](const std::string &wire_url, const HttpUrlTarget &wire_target) {
        if(!cors || !same_http_origin(wire_target, origin))
            return std::string();
        auto path = [](const std::string &value) {
            const auto offset = value.find_first_of("/?#", value.find("://") + 3);
            return offset == std::string::npos ? std::string_view() : std::string_view(value).substr(offset);
        };
        const auto relay_path = path(route.proxy.endpoint);
        const auto wire_path = path(wire_url);
        return wire_path.starts_with(relay_path) ? std::string(wire_path.substr(relay_path.size())) : std::string();
    };
    const std::string upstream = relay_upstream(url, target);
    const bool relayed = !upstream.empty();
    const auto logical = relayed ? parse_http_url_target(upstream) : target;
    if(!public_http_target_allowed(logical))
        return CURLE_REMOTE_ACCESS_DENIED;
    const auto previous = parse_http_url_target(current);
    const auto previous_upstream = relay_upstream(current, previous);
    const auto previous_logical = previous_upstream.empty() ? previous : parse_http_url_target(previous_upstream);
    if(logical.host != previous_logical.host &&
       !client_ip::parseAddress(logical.host).valid())
        dns_host = logical.host;
    if(relayed && !same_http_origin(logical, previous_logical))
    {
        // curl associates these cookies with the relay's wire domain.
        const CURLcode code = curl_easy_setopt(guard.easy, CURLOPT_COOKIELIST, "ALL");
        if(code != CURLE_OK)
            return code;
    }
    const bool same_upstream = !cors || (relayed &&
        same_http_origin(logical, parse_http_url_target(first_url.substr(route.proxy.endpoint.size()))));
    if(!same_origin || !same_upstream)
    {
        if(!guard.cross_origin_headers)
        {
            for(auto *entry = headers; entry; entry = entry->next)
            {
                const std::string_view line(entry->data);
                const auto name = toLower(std::string(line.substr(0, line.find_first_of(":;"))));
                if(name == "authorization" || name == "cookie" || name == "host")
                    continue;
                auto *list = curl_slist_append(guard.cross_origin_headers.get(), entry->data);
                if(!list)
                    return CURLE_OUT_OF_MEMORY;
                guard.cross_origin_headers.release();
                guard.cross_origin_headers.reset(list);
            }
        }
        headers = guard.cross_origin_headers.get();
    }
    CURLcode code = curl_easy_setopt(guard.easy, CURLOPT_HTTPHEADER, headers);
    if(code == CURLE_OK)
        code = curl_easy_setopt(guard.easy, CURLOPT_URL, url.c_str());
    if(cors)
        guard.check_peer = !relayed;
    ++guard.hops;
    return code;
}

static CURLcode set_remaining_fetch_time(CURL *easy, const curl_progress_data &progress)
{
    if(progress.cancellation.isCancellationRequested() ||
       outbound_fetch_shutdown_requested.load(std::memory_order_relaxed))
        return CURLE_ABORTED_BY_CALLBACK;
    if(progress.deadline == std::chrono::steady_clock::time_point::max())
        return CURLE_OK;
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        progress.deadline - std::chrono::steady_clock::now()).count();
    if(left <= 0)
        return CURLE_OPERATION_TIMEDOUT;
    return curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, static_cast<long>(std::min<int64_t>(left, LONG_MAX)));
}

static CURLcode public_fetch_result(CURLcode code, const PublicFetchGuard &guard)
{
    if(guard.denied && (code == CURLE_COULDNT_CONNECT || code == CURLE_ABORTED_BY_CALLBACK))
        return CURLE_REMOTE_ACCESS_DENIED;
    return code;
}

static bool should_try_jsdelivr_fallback(CURLcode ret_code, int status_code)
{
    if(ret_code != CURLE_OK)
    {
        switch(ret_code)
        {
        case CURLE_UNSUPPORTED_PROTOCOL:
        case CURLE_URL_MALFORMAT:
        case CURLE_FAILED_INIT:
        case CURLE_OUT_OF_MEMORY:
        case CURLE_ABORTED_BY_CALLBACK:
        case CURLE_REMOTE_ACCESS_DENIED:
        case CURLE_FILESIZE_EXCEEDED:
        case CURLE_WRITE_ERROR:
            return false;
        default:
            return true;
        }
    }

    return status_code == 0 || status_code == 429 || status_code >= 500;
}

static void remove_origin_credentials(string_icase_map &headers)
{
    headers.erase("Authorization");
    headers.erase("Cookie");
    headers.erase("Host");
}

static void clear_fetch_output(FetchResult &result)
{
    if(result.content)
        result.content->clear();
    if(result.response_headers)
        result.response_headers->clear();
    if(result.cookies)
        result.cookies->clear();
}

struct curl_writer_data
{
    std::string *output = nullptr;
    curl_progress_data *progress = nullptr;
};

static bool appendFetchOutput(std::string &output, const char *data,
                              size_t bytes, curl_progress_data &progress,
                              FetchMemoryLease *fetch = nullptr,
                              RetainedResponseByteLease *owned = nullptr) noexcept
{
    if(bytes > output.max_size() - output.size())
        return false;
    const bool force_max = force_max_memory::limit.load() != 0;
    const size_t needed = output.size() + bytes;
    size_t capacity = output.capacity();
    uint64_t charge = bytes;
    uint64_t previous_storage = 0;
    if(force_max)
    {
        const size_t inline_capacity = std::string().capacity();
        const size_t old_storage = capacity > inline_capacity ? capacity + 1 : 0;
        if(needed > capacity)
            capacity = std::max(needed, capacity > output.max_size() / 2
                                          ? needed : capacity * 2);
        const size_t new_storage = capacity > inline_capacity ? capacity + 1 : 0;
        // Both old and new allocations coexist during reserve(). Charge the
        // whole new buffer before reallocating, then give the old one back.
        charge = new_storage == old_storage ? 0 : new_storage;
        previous_storage = charge == 0 ? 0 : old_storage;
    }
    const auto retain = [&](uint64_t amount) {
        return progress.request_context
            ? progress.request_context->retainResponseBytes(amount)
            : (owned ? owned->retain(amount) : progress.retained_bytes.retain(amount));
    };
    if(!retain(charge))
    {
        if(!force_max) return false;
        force_max_memory::reclaimCaches();
        if(!retain(charge)) return false;
    }
    if(progress.request_context)
        progress.context_retained_bytes += charge;
    // Fetch bytes are a view of the same payload already in the shared ledger.
    // They are not another reservation for the maximum possible download.
    if(fetch && !fetch->acquire(force_max ? charge : 0))
        return false;
    try
    {
        if(force_max && needed > output.capacity())
        {
            output.reserve(capacity);
            // Check the allocator's capacity rather than assuming reserve()
            // must allocate exactly its argument.
            if(output.capacity() > capacity)
            {
                const uint64_t extra = output.capacity() - capacity;
                if(!(progress.request_context
                         ? progress.request_context->retainResponseBytes(extra)
                         : (owned ? owned->retain(extra)
                                  : progress.retained_bytes.retain(extra))))
                    return false;
                if(progress.request_context)
                    progress.context_retained_bytes += extra;
                if(fetch && !fetch->acquire(extra))
                    return false;
            }
        }
        output.append(data, bytes);
        if(previous_storage != 0)
        {
            if(progress.request_context)
            {
                progress.request_context->releaseResponseBytes(previous_storage);
                progress.context_retained_bytes -= previous_storage;
            }
            else if(owned)
                owned->release(previous_storage);
            else
                progress.retained_bytes.release(previous_storage);
            if(fetch)
                fetch->release(previous_storage);
        }
        return true;
    }
    catch(...) { return false; }
}

void clearSubscriptionCacheAdmissionHistory() noexcept
{
    subscriptionCacheDoorkeeper().clear();
}

static size_t writer(char *data, size_t size, size_t nmemb, void *user_data)
{
    auto *writerData = static_cast<curl_writer_data *>(user_data);
    if(writerData == nullptr || writerData->output == nullptr)
        return 0;
    const size_t bytes = size * nmemb;
    if(writerData->progress)
    {
        auto &progress = *writerData->progress;
        if(!appendFetchOutput(*writerData->output, data, bytes, progress))
        {
            progress.abort_reason = AsyncFetchFailure::Capacity;
            return 0;
        }
        return bytes;
    }
    writerData->output->append(data, bytes);
    return bytes;
}

static size_t dummy_writer(char *, size_t size, size_t nmemb, void *)
{
    /// dummy writer, do not save anything
    return size * nmemb;
}

//static int size_checker(void *clientp, curl_off_t dltotal, curl_off_t dlnow, curl_off_t ultotal, curl_off_t ulnow)
static int size_checker(void *clientp, curl_off_t, curl_off_t dlnow, curl_off_t, curl_off_t)
{
    if(outbound_fetch_shutdown_requested.load(std::memory_order_relaxed))
    {
        if(clientp)
            reinterpret_cast<curl_progress_data*>(clientp)->abort_reason =
                AsyncFetchFailure::Shutdown;
        return 1;
    }
    if(clientp)
    {
        auto *data = reinterpret_cast<curl_progress_data*>(clientp);
        if(data->cancellation.isCancellationRequested())
        {
            data->abort_reason = AsyncFetchFailure::Cancelled;
            return 1;
        }
        if(data->deadline != std::chrono::steady_clock::time_point::max() &&
           std::chrono::steady_clock::now() >= data->deadline)
        {
            data->abort_reason = AsyncFetchFailure::Deadline;
            return 1;
        }
        if(data->size_limit)
        {
            if(dlnow > data->size_limit)
            {
                data->abort_reason = AsyncFetchFailure::SizeLimit;
                return 1;
            }
        }
    }
    return 0;
}

static int logger(CURL *handle, curl_infotype type, char *data, size_t size, void *userptr)
{
    (void)handle;
    (void)userptr;
    std::string prefix;
    switch(type)
    {
    case CURLINFO_TEXT:
        prefix = "CURL 信息：";
        break;
    case CURLINFO_HEADER_IN:
        prefix = "CURL 响应头：< ";
        break;
    case CURLINFO_HEADER_OUT:
        prefix = "CURL 请求头：> ";
        break;
    case CURLINFO_DATA_IN:
    case CURLINFO_DATA_OUT:
    default:
        return 0;
    }
    std::string content(data, size);
    if(type == CURLINFO_TEXT)
        // Redact the complete callback before splitting physical lines. Curl
        // can decode escaped userinfo into CR/LF inside its auth diagnostic.
        content = redactSensitiveLogText(content);
    auto safe_header_line = [](const std::string &line) {
        std::string value = trimWhitespace(line);
        if(value.empty() || startsWith(value, "HTTP/"))
            return value;
        const std::string::size_type colon = value.find(':');
        if(colon != std::string::npos)
            return value.substr(0, colon) + ": <redacted>";
        const std::string::size_type first_space = value.find(' ');
        const std::string::size_type last_space = value.rfind(' ');
        if(first_space != std::string::npos && last_space > first_space)
            return value.substr(0, first_space) + " <redacted> " +
                   value.substr(last_space + 1);
        return std::string("<redacted>");
    };
    if(content.find("\r\n") != std::string::npos)
    {
        string_array lines = split(content, "\r\n");
        for(auto &x : lines)
        {
            std::string log_content = prefix;
            log_content += type == CURLINFO_TEXT ? x : safe_header_line(x);
            writeLog(LOG_LEVEL_VERBOSE, log_content);
        }
    }
    else
    {
        std::string log_content = prefix;
        log_content += type == CURLINFO_TEXT ? trimWhitespace(content)
                                             : safe_header_line(content);
        writeLog(LOG_LEVEL_VERBOSE, log_content);
    }
    return 0;
}

static CURLcode curl_set_platform_tls_trust(CURL *curl_handle)
{
#if defined(_WIN32) && LIBCURL_VERSION_NUM >= 0x074700
    // Official Windows artifacts use libcurl with OpenSSL.  Ask libcurl to
    // consult the Windows certificate stores in addition to any build-time CA
    // locations so a portable archive does not depend on an MSYS2 path that is
    // absent on the target machine.  Keep the runtime guard for installations
    // that provide an older libcurl DLL than the headers used to compile us.
    const curl_version_info_data *version = curl_version_info(CURLVERSION_NOW);
    if(version == nullptr || version->version_num < 0x074700)
        return CURLE_OK;

    const long ssl_options = static_cast<long>(CURLSSLOPT_NATIVE_CA);
    CURLcode result = curl_easy_setopt(curl_handle, CURLOPT_SSL_OPTIONS,
                                       ssl_options);
    if(result != CURLE_OK)
        return result;

    // HTTPS proxies have an independent TLS connection and option set.
    return curl_easy_setopt(curl_handle, CURLOPT_PROXY_SSL_OPTIONS,
                            ssl_options);
#else
    (void)curl_handle;
    return CURLE_OK;
#endif
}

static std::chrono::steady_clock::time_point networkFetchDeadline(
    std::chrono::steady_clock::time_point requested)
{
    const std::shared_ptr<RequestContext> context =
        captureCurrentRequestContext();
    const auto context_deadline =
        context ? context->deadline()
                : std::chrono::steady_clock::time_point::max();
    if(requested == std::chrono::steady_clock::time_point::max())
    {
        if(context_deadline !=
           std::chrono::steady_clock::time_point::max())
            requested = context_deadline;
        else
            requested = std::chrono::steady_clock::now() +
                        std::chrono::seconds(15);
    }
    if(context_deadline != std::chrono::steady_clock::time_point::max())
        requested = std::min(requested, context_deadline);
    return requested;
}

struct PublicDnsWait {
    std::mutex mutex;
    std::condition_variable changed;
    std::atomic<CURLcode> code{CURLE_AGAIN};
};

static std::shared_ptr<PublicDnsWait> beginPublicDns(std::string host,
    std::chrono::steady_clock::time_point deadline, const RequestCancellationToken &cancellation)
{
    auto result = std::make_shared<PublicDnsWait>();
    publicDnsResolver().resolve(std::move(host), deadline, cancellation, [result](CURLcode code) {
        std::lock_guard lock(result->mutex);
        result->code.store(code, std::memory_order_release);
        result->changed.notify_one();
    });
    return result;
}

static CURLcode awaitPublicDns(const std::shared_ptr<PublicDnsWait> &result,
    std::chrono::steady_clock::time_point deadline, const RequestCancellationToken &cancellation)
{
    if(result->code.load(std::memory_order_acquire) == CURLE_AGAIN) {
        auto registration = cancellation.registerCallback([result] {
            std::lock_guard lock(result->mutex);
            result->changed.notify_one();
        });
        waitWithoutCpuPermit([&] {
            std::unique_lock lock(result->mutex);
            result->changed.wait_until(lock, deadline, [&] {
                return result->code.load(std::memory_order_relaxed) != CURLE_AGAIN || cancellation.isCancellationRequested();
            });
        });
    }
    if(cancellation.isCancellationRequested())
        return cancellation.reason() == RequestCancellationReason::Deadline ?
            CURLE_OPERATION_TIMEDOUT : CURLE_ABORTED_BY_CALLBACK;
    if(std::chrono::steady_clock::now() >= deadline) return CURLE_OPERATION_TIMEDOUT;
    return result->code.load(std::memory_order_acquire);
}

static CURLcode waitForPublicDns(std::string host, std::chrono::steady_clock::time_point deadline,
                                const RequestCancellationToken &cancellation)
{
    return awaitPublicDns(beginPublicDns(std::move(host), deadline, cancellation), deadline, cancellation);
}

bool isFetchUrlAllowed(const std::string &url, FetchContext context)
{
    std::string host;
    if(!inspectFetchUrl(url, context, host)) return false;
    if(host.empty()) return true;
    auto current = captureCurrentRequestContext();
    return waitForPublicDns(std::move(host), networkFetchDeadline(std::chrono::steady_clock::time_point::max()),
                            current ? current->cancellationToken() : RequestCancellationToken{}) == CURLE_OK;
}

static inline void curl_set_common_options(CURL *curl_handle, const char *url,
                                           curl_progress_data *data,
                                           bool allow_insecure_tls)
{
    curl_easy_setopt(curl_handle, CURLOPT_URL, url);
    curl_easy_setopt(curl_handle, CURLOPT_VERBOSE, shouldLog(LOG_LEVEL_VERBOSE) ? 1L : 0L);
    curl_easy_setopt(curl_handle, CURLOPT_DEBUGFUNCTION, logger);
    curl_easy_setopt(curl_handle, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(curl_handle, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(curl_handle, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(curl_handle, CURLOPT_MAXREDIRS, 20L);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(curl_handle, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(curl_handle, CURLOPT_REDIR_PROTOCOLS,
                     static_cast<long>(CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif
    curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYPEER,
                     allow_insecure_tls ? 0L : 1L);
    curl_easy_setopt(curl_handle, CURLOPT_SSL_VERIFYHOST,
                     allow_insecure_tls ? 0L : 2L);
    long timeout_ms = 15000L;
    if(data && data->deadline !=
                   std::chrono::steady_clock::time_point::max())
    {
        const auto remaining = std::chrono::duration_cast<
            std::chrono::milliseconds>(data->deadline -
                                      std::chrono::steady_clock::now());
        timeout_ms = static_cast<long>(
            std::clamp<int64_t>(remaining.count(), 1,
                                static_cast<int64_t>(LONG_MAX)));
    }
    curl_easy_setopt(curl_handle, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(curl_handle, CURLOPT_COOKIEFILE, "");
    if(data)
    {
        if(data->size_limit)
            curl_easy_setopt(curl_handle, CURLOPT_MAXFILESIZE, data->size_limit);
        curl_easy_setopt(curl_handle, CURLOPT_XFERINFOFUNCTION, size_checker);
        curl_easy_setopt(curl_handle, CURLOPT_XFERINFODATA, data);
    }
}

static CURLcode apply_curl_proxy_policy(CURL *curl_handle,
                                         const ResolvedProxyRoute &route,
                                         std::string &url)
{
    const ResolvedProxyPolicy &effective = route.proxy;
    if(!effective.valid)
    {
        writeLog(LOG_LEVEL_ERROR, "出站代理配置无效：" + effective.describe() + "。");
        return CURLE_URL_MALFORMAT;
    }

    switch(effective.mode)
    {
    case ProxyMode::Direct:
        // CURLOPT_PROXY="" is libcurl's documented way to suppress every
        // environment-derived proxy for this request.
        curl_easy_setopt(curl_handle, CURLOPT_PROXY, "");
        break;
    case ProxyMode::System:
        if(effective.endpoint.empty())
            curl_easy_setopt(curl_handle, CURLOPT_PROXY, "");
        else
            curl_easy_setopt(curl_handle, CURLOPT_PROXY,
                             effective.endpoint.c_str());
        if(route.no_proxy == NoProxyDirective::ForceProxy)
            curl_easy_setopt(curl_handle, CURLOPT_NOPROXY, "");
        else if(route.no_proxy == NoProxyDirective::InheritEnvironment)
            // Apply the value captured with the proxy snapshot so the cache
            // identity and actual transfer cannot observe different state.
            curl_easy_setopt(curl_handle, CURLOPT_NOPROXY,
                             route.inherited_no_proxy.c_str());
        break;
    case ProxyMode::Explicit:
        curl_easy_setopt(curl_handle, CURLOPT_PROXY, effective.endpoint.c_str());
        if(route.no_proxy == NoProxyDirective::InitialBypass)
            curl_easy_setopt(curl_handle, CURLOPT_NOPROXY,
                             route.no_proxy_pattern.c_str());
        else
            // An explicitly configured proxy is fail-closed and must not be
            // bypassed by an inherited NO_PROXY/no_proxy environment variable.
            curl_easy_setopt(curl_handle, CURLOPT_NOPROXY, "");
        break;
    case ProxyMode::Cors:
        // cors: names an HTTP relay URL, not a libcurl network proxy.  Its
        // transport is direct so ambient proxy variables cannot alter it.
        curl_easy_setopt(curl_handle, CURLOPT_PROXY, "");
        url = effective.endpoint + url;
        break;
    }

    if(shouldLog(LOG_LEVEL_VERBOSE))
    {
        std::string description = "出站代理策略：" + effective.describe();
        if(effective.mode == ProxyMode::Explicit)
            description += "；proxy_bypass：" +
                           effective.bypass.describe();
        if(route.no_proxy == NoProxyDirective::InitialBypass)
            description += "；初始主机按 proxy_bypass 直连：" +
                           route.bypass_host + "；匹配规则：" +
                           route.bypass_rule;
        writeLog(LOG_LEVEL_VERBOSE, description + "。");
    }
    return CURLE_OK;
}

static const char *classify_curl_error(CURLcode code)
{
    switch(code)
    {
    case CURLE_OK:
        return "none";
    case CURLE_COULDNT_RESOLVE_PROXY:
        return "proxy_dns";
#if LIBCURL_VERSION_NUM >= 0x074900
    case CURLE_PROXY:
        return "proxy";
#endif
    case CURLE_SSL_CONNECT_ERROR:
    case CURLE_PEER_FAILED_VERIFICATION:
        return "tls";
    case CURLE_SSL_CACERT_BADFILE:
        return "tls_trust_store";
    case CURLE_LOGIN_DENIED:
        return "authentication";
    default:
        return "transport";
    }
}

// A single retry is intentionally limited to idempotent transfers and errors
// that can plausibly be transient.  Authentication, TLS, policy validation,
// HTTP status failures, and non-idempotent uploads never take this path.
static bool is_recoverable_curl_error(CURLcode code)
{
    switch(code)
    {
    case CURLE_COULDNT_RESOLVE_PROXY:
    case CURLE_COULDNT_RESOLVE_HOST:
    case CURLE_COULDNT_CONNECT:
    case CURLE_OPERATION_TIMEDOUT:
    case CURLE_RECV_ERROR:
    case CURLE_SEND_ERROR:
    case CURLE_GOT_NOTHING:
    case CURLE_PARTIAL_FILE:
        return true;
    default:
        return false;
    }
}

static bool performanceFetchMode(const ResourceControlSnapshot &resources)
{
    return (resources.effective_mode == "force_max" &&
            resources.startup_budget_applied) ||
           resources.effective_mode == "adaptive";
}

static std::chrono::milliseconds recoverableRetryDelay(
    const std::string &url, uint8_t retry_attempt, uint64_t unique_seed,
    bool performance_mode) noexcept
{
    if(!performance_mode)
        return std::chrono::milliseconds(200);
    static constexpr std::array<uint64_t, 3> base_delays{200, 500, 1000};
    const size_t index = std::min<size_t>(
        retry_attempt, base_delays.size() - 1);
    const uint64_t base = base_delays[index];
    const uint64_t spread = std::max<uint64_t>(1, base / 2);
    const uint64_t mixed =
        std::hash<std::string>{}(url) ^
        (unique_seed + UINT64_C(0x9e3779b97f4a7c15) +
         (unique_seed << 6) + (unique_seed >> 2));
    return std::chrono::milliseconds(base + mixed % spread);
}

static void resetAttemptRetention(curl_progress_data &progress) noexcept
{
    if(progress.request_context && progress.context_retained_bytes != 0)
        progress.request_context->releaseResponseBytes(
            std::exchange(progress.context_retained_bytes, 0));
    progress.retained_bytes.reset();
    progress.abort_reason = AsyncFetchFailure::None;
}

static bool waitForRecoverableRetry(
    std::chrono::milliseconds delay,
    std::chrono::steady_clock::time_point deadline,
    const RequestCancellationToken &cancellation) noexcept
{
    const auto retry_at = std::chrono::steady_clock::now() + delay;
    for(;;)
    {
        if(outbound_fetch_shutdown_requested.load(std::memory_order_relaxed) ||
           cancellation.isCancellationRequested())
            return false;
        const auto now = std::chrono::steady_clock::now();
        if(now >= retry_at)
            return deadline == std::chrono::steady_clock::time_point::max() ||
                   now < deadline;
        if(deadline != std::chrono::steady_clock::time_point::max() &&
           now >= deadline)
            return false;
        const auto remaining = std::chrono::duration_cast<
            std::chrono::milliseconds>(retry_at - now);
        sleepMs(static_cast<int>(std::clamp<int64_t>(
            remaining.count(), 1, 25)));
    }
}

static AsyncFetchFailure classify_async_failure(
    CURLcode code, const curl_progress_data &progress)
{
    if(progress.abort_reason != AsyncFetchFailure::None)
        return progress.abort_reason;
    switch(code)
    {
    case CURLE_OK:
        return AsyncFetchFailure::None;
    case CURLE_ABORTED_BY_CALLBACK:
        return AsyncFetchFailure::Cancelled;
    case CURLE_OPERATION_TIMEDOUT:
        return AsyncFetchFailure::Deadline;
    case CURLE_FILESIZE_EXCEEDED:
        return AsyncFetchFailure::SizeLimit;
    case CURLE_WRITE_ERROR:
        return progress.abort_reason == AsyncFetchFailure::None
                   ? AsyncFetchFailure::Transport
                   : progress.abort_reason;
    case CURLE_COULDNT_RESOLVE_HOST:
    case CURLE_COULDNT_RESOLVE_PROXY:
        return AsyncFetchFailure::Dns;
    case CURLE_SSL_CONNECT_ERROR:
    case CURLE_PEER_FAILED_VERIFICATION:
    case CURLE_SSL_CACERT_BADFILE:
        return AsyncFetchFailure::Tls;
#if LIBCURL_VERSION_NUM >= 0x074900
    case CURLE_PROXY:
#endif
    case CURLE_LOGIN_DENIED:
        return AsyncFetchFailure::Proxy;
    default:
        return AsyncFetchFailure::Transport;
    }
}

namespace {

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
        CURL *easy = nullptr;
        curl_slist *header_list = nullptr;
        std::string effective_url;
        PublicFetchGuard public_guard;
        std::shared_ptr<std::atomic<int>> dns_result;
        bool handle_detached = false;
        curl_progress_data progress;
        RequestCancellationRegistration cancellation_registration;
        SharedAsyncFetchResult result =
            std::make_shared<AsyncFetchResult>();
        AsyncFetchCompletion completion;
        std::atomic<bool> completed{false};
        uint8_t retry_attempts = 0;
        uint64_t retry_jitter_seed = 0;
        std::chrono::steady_clock::time_point retry_at =
            std::chrono::steady_clock::time_point::max();
        uint64_t fetch_reservation_bytes = 0;
        bool fetch_memory_waiting = false;
    };

public:
    CurlMultiEngine()
    {
        dns_wake_->engine = this;
        if(curl_init() != CURLE_OK)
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
        const ForceMaxBudget &force_max =
            resources.calculated_force_max_budget;
        const bool deterministic_force_max =
            resources.effective_mode == "force_max" && force_max.valid;
        deterministic_force_max_ = deterministic_force_max;
        const long total_connections = deterministic_force_max
            ? static_cast<long>(std::min<uint64_t>(
                  force_max.outbound_active, LONG_MAX))
            : (performance_mode_
                   ? static_cast<long>(std::clamp<uint64_t>(
                         resources.suggested_outbound_connections,
                         1, 1024))
                   : 64L);
        const long host_connections = deterministic_force_max
            ? static_cast<long>(std::min<uint64_t>(
                  force_max.outbound_per_host, LONG_MAX))
            : (performance_mode_ ? total_connections
                                 : std::min(16L, total_connections));
        const uint64_t active_limit = static_cast<uint64_t>(total_connections);
        uint64_t cached_connections = deterministic_force_max
                                          ? force_max.outbound_idle_cache
                                          : active_limit;
        uint64_t open_connections = deterministic_force_max
                                        ? force_max.outbound_open
                                        : active_limit;
        // Performance mode can keep extra idle connections for reuse across
        // bursts, within the descriptor and memory budgets. force_max already
        // supplies explicit limits for both active and cached connections.
        if(performance_mode_ && !deterministic_force_max)
        {
            const RequestAdmissionSnapshot admission =
                requestAdmissionSnapshot();
            const uint64_t scaled = active_limit > UINT64_MAX / 16
                                        ? UINT64_MAX
                                        : active_limit * 16;
            const uint64_t desired = std::max<uint64_t>(
                active_limit,
                std::min<uint64_t>(
                    scaled, std::max<uint64_t>(1, admission.max_entries)));
            cached_connections = std::min<uint64_t>(1024, desired);
            if(resources.nofile_soft != 0)
                cached_connections = std::min<uint64_t>(
                    cached_connections,
                    std::max<uint64_t>(active_limit,
                                       resources.nofile_soft / 4));
            uint64_t memory_boundary = 0;
            for(const uint64_t candidate : {
                    resources.memory_high_bytes,
                    resources.memory_max_bytes,
                    resources.host_total_memory_bytes})
            {
                if(candidate != 0)
                    memory_boundary = memory_boundary == 0
                                          ? candidate
                                          : std::min(memory_boundary,
                                                     candidate);
            }
            if(memory_boundary != 0)
                cached_connections = std::min<uint64_t>(
                    cached_connections,
                    std::max<uint64_t>(
                        std::min<uint64_t>(active_limit, 1024),
                        memory_boundary / (UINT64_C(512) * 1024)));
            handle_window_ = static_cast<size_t>(std::min<uint64_t>(
                active_limit, std::numeric_limits<size_t>::max()));
        }
        else if(deterministic_force_max)
            handle_window_ = static_cast<size_t>(std::min<uint64_t>(
                active_limit, std::numeric_limits<size_t>::max()));
        const long max_cached_connections = static_cast<long>(
            std::min<uint64_t>(cached_connections,
                               static_cast<uint64_t>(LONG_MAX)));
        const long max_open_connections = static_cast<long>(
            std::min<uint64_t>(
                deterministic_force_max
                    ? open_connections
                    : std::max<uint64_t>(active_limit,
                                         cached_connections),
                static_cast<uint64_t>(LONG_MAX)));
        active_connection_limit_ = active_limit;
        per_host_connection_limit_ =
            static_cast<uint64_t>(std::max(1L, host_connections));
        open_connection_limit_ = static_cast<uint64_t>(max_open_connections);
        connection_cache_limit_ =
            static_cast<uint64_t>(max_cached_connections);
        max_retries_ = performance_mode_ ? 3 : 1;
        runtime_limit_generation_ = 1;
        last_fetch_capacity_generation_ =
            globalFetchMemoryCapacityGeneration();
        curl_multi_setopt(multi_, CURLMOPT_MAX_TOTAL_CONNECTIONS,
                          max_open_connections);
        curl_multi_setopt(multi_, CURLMOPT_MAX_HOST_CONNECTIONS,
                          host_connections);
        curl_multi_setopt(multi_, CURLMOPT_MAXCONNECTS,
                          max_cached_connections);
#ifdef CURLPIPE_MULTIPLEX
        curl_multi_setopt(multi_, CURLMOPT_PIPELINING,
                          static_cast<long>(CURLPIPE_MULTIPLEX));
#endif
        available_.store(true, std::memory_order_release);
        worker_ = std::thread([this]() { run(); });
        if(outbound_fetch_shutdown_requested.load(std::memory_order_seq_cst))
        {
            shutdown();
            return;
        }
        writeLog(LOG_LEVEL_INFO,
                 "OUTBOUND_MULTI_ENGINE resolver=asynchronous "
                  "active_total=" + std::to_string(total_connections) +
                  " active_host=" + std::to_string(host_connections) +
                  " open_connection_limit=" +
                  std::to_string(max_open_connections) +
                  " connection_cache=" +
                  std::to_string(max_cached_connections) +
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

    void submit(
        AsyncFetchRequest request, ResolvedProxyRoute route,
        bool allow_insecure_tls, long size_limit,
        AsyncFetchCompletion completion, std::string dns_host = {})
    {
        auto transfer = std::make_shared<Transfer>();
        transfer->request = std::move(request);
        transfer->route = std::move(route);
        transfer->allow_insecure_tls = allow_insecure_tls;
        transfer->size_limit = size_limit;
        transfer->completion = std::move(completion);
        if(!dns_host.empty() && available())
            transfer->dns_result = resolveForTransfer(std::move(dns_host));
        transfer->retry_jitter_seed =
            next_retry_jitter_seed_.fetch_add(1, std::memory_order_relaxed);
        transfer->cancellation_registration =
            transfer->request.cancellation.registerCallback(
                [this] {
                    pending_prune_requested_.store(
                        true, std::memory_order_release);
                    wakeWorker();
                });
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

    AsyncFetchFuture submit(
        AsyncFetchRequest request, ResolvedProxyRoute route,
        bool allow_insecure_tls, long size_limit, std::string dns_host = {})
    {
        auto promise =
            std::make_shared<std::promise<SharedAsyncFetchResult>>();
        AsyncFetchFuture future = promise->get_future().share();
        submit(std::move(request), std::move(route), allow_insecure_tls,
               size_limit,
               [promise](SharedAsyncFetchResult result) noexcept {
                   try
                   {
                       promise->set_value(std::move(result));
                   }
                   catch(...)
                   {
                   }
               }, std::move(dns_host));
        return future;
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

    static size_t bodyWriter(char *data, size_t size, size_t nmemb,
                             void *user_data)
    {
        auto *transfer = static_cast<Transfer *>(user_data);
        const size_t bytes = size * nmemb;
        if(!transfer->request.capture_content)
            return bytes;
        if(transfer->size_limit > 0 &&
           bytes > static_cast<size_t>(transfer->size_limit) -
                       std::min<size_t>(
                           transfer->result->content.size(),
                           static_cast<size_t>(transfer->size_limit)))
        {
            transfer->progress.abort_reason = AsyncFetchFailure::SizeLimit;
            return 0;
        }
        if(!appendFetchOutput(transfer->result->content, data, bytes,
                              transfer->progress,
                              &transfer->result->fetch_memory,
                              &transfer->result->retained_bytes))
        {
            transfer->progress.abort_reason = AsyncFetchFailure::Capacity;
            return 0;
        }
        return bytes;
    }

    static size_t headerWriter(char *data, size_t size, size_t nmemb,
                               void *user_data)
    {
        auto *transfer = static_cast<Transfer *>(user_data);
        const size_t bytes = size * nmemb;
        if(transfer->request.capture_response_headers)
        {
            if(!appendFetchOutput(transfer->result->response_headers, data,
                                  bytes, transfer->progress,
                                  &transfer->result->fetch_memory,
                                  &transfer->result->retained_bytes))
            {
                transfer->progress.abort_reason = AsyncFetchFailure::Capacity;
                return 0;
            }
        }
        return bytes;
    }

    CURLcode configure(const std::shared_ptr<Transfer> &transfer)
    {
        transfer->easy = curl_easy_init();
        if(transfer->easy == nullptr)
            return CURLE_FAILED_INIT;
        transfer->effective_url = transfer->request.url;
        CURLcode code = apply_curl_proxy_policy(
            transfer->easy, transfer->route, transfer->effective_url);
        if(code != CURLE_OK)
            return code;

        transfer->progress.size_limit = transfer->size_limit;
        transfer->progress.deadline = transfer->request.deadline;
        transfer->progress.cancellation = transfer->request.cancellation;
        if(transfer->request.request_context &&
           !transfer->request.retain_result_bytes)
            transfer->progress.request_context =
                transfer->request.request_context;
        curl_set_common_options(transfer->easy,
                                transfer->effective_url.c_str(),
                                &transfer->progress,
                                transfer->allow_insecure_tls);
        code = curl_set_platform_tls_trust(transfer->easy);
        if(code != CURLE_OK)
            return code;

        if(transfer->route.proxy.mode == ProxyMode::Cors)
            transfer->header_list = curl_slist_append(
                transfer->header_list,
                "X-Requested-With: SubConverter-Extended " VERSION);
        transfer->header_list = curl_slist_append(
            transfer->header_list,
            "Content-Type: application/json;charset=utf-8");
        for(const auto &header : transfer->request.request_headers)
        {
            const std::string value = header.first + ": " + header.second;
            transfer->header_list = curl_slist_append(
                transfer->header_list, value.c_str());
        }
        if(!transfer->request.request_headers.contains("User-Agent"))
            curl_easy_setopt(transfer->easy, CURLOPT_USERAGENT,
                             user_agent_str);
        if(transfer->header_list)
            curl_easy_setopt(transfer->easy, CURLOPT_HTTPHEADER,
                             transfer->header_list);

        curl_easy_setopt(transfer->easy, CURLOPT_WRITEFUNCTION, bodyWriter);
        curl_easy_setopt(transfer->easy, CURLOPT_WRITEDATA, transfer.get());
        curl_easy_setopt(transfer->easy, CURLOPT_HEADERFUNCTION, headerWriter);
        curl_easy_setopt(transfer->easy, CURLOPT_HEADERDATA, transfer.get());

        if(!transfer->request.cookies.empty())
        {
            for(const std::string &cookie :
                split(transfer->request.cookies, "\r\n"))
                curl_easy_setopt(transfer->easy, CURLOPT_COOKIELIST,
                                 cookie.c_str());
        }

        code = configure_public_fetch(transfer->easy, transfer->public_guard, transfer->route,
                                      transfer->request.public_fetch_restricted);
        if(code != CURLE_OK)
            return code;

        switch(transfer->request.method)
        {
        case HTTP_POST:
            curl_easy_setopt(transfer->easy, CURLOPT_POST, 1L);
            if(transfer->request.has_post_data)
            {
                curl_easy_setopt(transfer->easy, CURLOPT_POSTFIELDS,
                                 transfer->request.post_data.data());
                curl_easy_setopt(transfer->easy, CURLOPT_POSTFIELDSIZE,
                                 transfer->request.post_data.size());
            }
            break;
        case HTTP_PATCH:
            curl_easy_setopt(transfer->easy, CURLOPT_CUSTOMREQUEST, "PATCH");
            if(transfer->request.has_post_data)
            {
                curl_easy_setopt(transfer->easy, CURLOPT_POSTFIELDS,
                                 transfer->request.post_data.data());
                curl_easy_setopt(transfer->easy, CURLOPT_POSTFIELDSIZE,
                                 transfer->request.post_data.size());
            }
            break;
        case HTTP_HEAD:
            curl_easy_setopt(transfer->easy, CURLOPT_NOBODY, 1L);
            break;
        case HTTP_GET:
            break;
        }
        return CURLE_OK;
    }

    static void clearFetchMemoryWaiter(
        const std::shared_ptr<Transfer> &transfer, bool resumed) noexcept
    {
        if(transfer && transfer->fetch_memory_waiting)
        {
            transfer->fetch_memory_waiting = false;
            noteGlobalFetchMemoryWaiterRemoved(resumed);
        }
    }

    void finish(std::shared_ptr<Transfer> transfer, CURLcode code,
                bool added)
    {
        code = public_fetch_result(code, transfer->public_guard);
        clearFetchMemoryWaiter(transfer, false);
        transfer->cancellation_registration.reset();
        // A transfer waiting for DNS can hold an active slot while its easy
        // handle is detached from the multi handle.
        if(added)
            active_count_.fetch_sub(1, std::memory_order_relaxed);
        if(added && multi_ && transfer->easy && !transfer->handle_detached)
            curl_multi_remove_handle(multi_, transfer->easy);
        transfer->handle_detached = false;
        if(transfer->easy)
        {
            long status = 0;
            curl_easy_getinfo(transfer->easy, CURLINFO_HTTP_CODE, &status);
            transfer->result->status_code = static_cast<int>(status);
            if(code == CURLE_REMOTE_ACCESS_DENIED)
                transfer->result->status_code = 403;
#if LIBCURL_VERSION_NUM >= 0x080700
            long used_proxy = 0;
            if(curl_easy_getinfo(transfer->easy, CURLINFO_USED_PROXY,
                                 &used_proxy) == CURLE_OK)
                transfer->result->used_proxy = used_proxy != 0;
#endif
#if LIBCURL_VERSION_NUM >= 0x074900
            curl_easy_getinfo(transfer->easy, CURLINFO_PROXY_ERROR,
                              &transfer->result->proxy_error);
#endif
            if(transfer->request.capture_cookies)
            {
                curl_slist *cookies = nullptr;
                curl_easy_getinfo(transfer->easy, CURLINFO_COOKIELIST,
                                  &cookies);
                for(curl_slist *item = cookies; item; item = item->next)
                {
                    transfer->result->cookies.append(item->data);
                    transfer->result->cookies += "\r\n";
                }
                curl_slist_free_all(cookies);
            }
        }
        transfer->result->transport_code = static_cast<int>(code);
        transfer->result->failure = classify_async_failure(
            code, transfer->progress);
        if(transfer->dns_result && transfer->public_guard.hops == 0) {
            if(code == CURLE_REMOTE_ACCESS_DENIED) transfer->result->failure = AsyncFetchFailure::None;
            if(code == CURLE_OUT_OF_MEMORY) transfer->result->failure = AsyncFetchFailure::Capacity;
        }
        const bool recoverable = code != CURLE_OK &&
            (transfer->request.method == HTTP_GET ||
             transfer->request.method == HTTP_HEAD) &&
            is_recoverable_curl_error(code);
        const bool performance_retry =
            performance_mode_ && transfer->request.method == HTTP_GET;
        const uint8_t retry_limit = performance_retry ? max_retries_ : 1;
        const std::chrono::milliseconds retry_delay =
            recoverable
                ? recoverableRetryDelay(
                      transfer->request.url, transfer->retry_attempts,
                      transfer->retry_jitter_seed, performance_retry)
                        : std::chrono::milliseconds(0);
        // Backoff counts against the original request deadline. A retry still
        // belongs to the same caller and observes its cancellation token.
        const bool retry = recoverable &&
            transfer->retry_attempts < retry_limit &&
            !stopping_.load(std::memory_order_acquire) &&
            !outbound_fetch_shutdown_requested.load(
                std::memory_order_relaxed) &&
            !transfer->request.cancellation.isCancellationRequested() &&
            std::chrono::steady_clock::now() + retry_delay <
                transfer->request.deadline;
        if(!transfer->request.keep_resp_on_fail &&
           (code != CURLE_OK || transfer->result->status_code != 200))
            transfer->result->content.clear();
        curl_slist_free_all(transfer->header_list);
        transfer->header_list = nullptr;
        if(transfer->easy)
        {
            active_.erase(transfer->easy);
            curl_easy_cleanup(transfer->easy);
            transfer->easy = nullptr;
        }
        if(retry)
        {
            SharedAsyncFetchResult next_result;
            RequestCancellationRegistration next_registration;
            try
            {
                next_result = std::make_shared<AsyncFetchResult>();
                next_registration =
                    transfer->request.cancellation.registerCallback(
                        [this] {
                            pending_prune_requested_.store(
                                true, std::memory_order_release);
                            wakeWorker();
                        });
            }
            catch(...)
            {
                complete(transfer);
                return;
            }
            writeLog(LOG_LEVEL_WARNING,
                     "出站请求遇到可恢复网络错误，正在分散退避后重试："
                     " attempt=" +
                         std::to_string(transfer->retry_attempts + 1) +
                         " delay_ms=" +
                         std::to_string(retry_delay.count()) +
                         " code=" + std::to_string(static_cast<int>(code)) +
                         "。");
            if(!transfer->result->cookies.empty())
                transfer->request.cookies = transfer->result->cookies;
            resetAttemptRetention(transfer->progress);
            // The previous attempt's buffers die with its result. Do not
            // carry their capacity charge into an empty retry result.
            transfer->result->fetch_memory.reset();
            transfer->result = std::move(next_result);
            transfer->progress = {};
            transfer->public_guard = {};
            transfer->cancellation_registration =
                std::move(next_registration);
            ++transfer->retry_attempts;
            transfer->retry_at = std::chrono::steady_clock::now() +
                                 retry_delay;
            delayed_.emplace_back(std::move(transfer));
            pending_count_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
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
        {
            const RequestCancellationReason reason =
                transfer->request.cancellation.reason();
            if(reason == RequestCancellationReason::Shutdown)
                transfer->progress.abort_reason =
                    AsyncFetchFailure::Shutdown;
            else if(reason == RequestCancellationReason::Deadline ||
                    now >= transfer->request.deadline)
                transfer->progress.abort_reason =
                    AsyncFetchFailure::Deadline;
            else
                transfer->progress.abort_reason =
                    AsyncFetchFailure::Cancelled;
            finish(transfer,
                   transfer->progress.abort_reason ==
                           AsyncFetchFailure::Deadline
                       ? CURLE_OPERATION_TIMEDOUT
                       : CURLE_ABORTED_BY_CALLBACK,
                   false);
        }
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
        if(fetch_admission_blocked_ &&
           globalFetchMemoryCapacityGeneration() ==
               last_fetch_capacity_generation_)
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
            bool oversized = false;
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if(pending_.empty() ||
                   (handle_window_ != 0 &&
                    active_.size() >= handle_window_))
                    return;
                transfer = pending_.front();
                const FetchMemoryBudgetSnapshot fetch_budget =
                    globalFetchMemoryBudgetSnapshot();
                if(fetch_budget.enabled &&
                   transfer->fetch_reservation_bytes > fetch_budget.limit)
                {
                    oversized = true;
                }
                else if(fetch_budget.enabled &&
                        transfer->fetch_reservation_bytes != 0 &&
                        !transfer->result->fetch_memory.acquire(
                            transfer->fetch_reservation_bytes))
                {
                    if(!transfer->fetch_memory_waiting)
                    {
                        transfer->fetch_memory_waiting = true;
                        noteGlobalFetchMemoryWaiterAdded();
                    }
                    fetch_admission_blocked_ = true;
                    last_fetch_capacity_generation_ =
                        globalFetchMemoryCapacityGeneration();
                    return;
                }
                pending_.pop_front();
                pending_count_.fetch_sub(1, std::memory_order_relaxed);
            }
            clearFetchMemoryWaiter(transfer, !oversized);
            fetch_admission_blocked_ = false;
            if(oversized)
            {
                transfer->progress.abort_reason =
                    AsyncFetchFailure::SizeLimit;
                finish(transfer, CURLE_FILESIZE_EXCEEDED, false);
                continue;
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
            transfer->progress.abort_reason = AsyncFetchFailure::Shutdown;
            finish(transfer, CURLE_ABORTED_BY_CALLBACK, false);
            return;
        }
        if(transfer->request.cancellation.isCancellationRequested())
        {
            transfer->progress.abort_reason =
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
            transfer->progress.abort_reason = AsyncFetchFailure::Deadline;
            finish(transfer, CURLE_OPERATION_TIMEDOUT, false);
            return;
        }
        const CURLcode code = configure(transfer);
        if(code != CURLE_OK)
        {
            finish(transfer, code, false);
            return;
        }
        if(transfer->dns_result) {
            const CURLcode policy = observeDns(transfer);
            if(policy == CURLE_AGAIN) {
                transfer->handle_detached = true;
                active_[transfer->easy] = transfer;
                active_count_.fetch_add(1, std::memory_order_relaxed);
                return;
            }
            if(policy != CURLE_OK) return finish(transfer, policy, false);
            transfer->dns_result.reset();
        }
        const CURLMcode multi_code =
            curl_multi_add_handle(multi_, transfer->easy);
        if(multi_code != CURLM_OK)
        {
            finish(transfer, CURLE_FAILED_INIT, false);
            return;
        }
        active_[transfer->easy] = transfer;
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
                if(stopping_ || transfer->request.cancellation.reason() ==
                                     RequestCancellationReason::Shutdown)
                    transfer->progress.abort_reason =
                        AsyncFetchFailure::Shutdown;
                else if(transfer->request.cancellation.reason() ==
                            RequestCancellationReason::Deadline ||
                        now >= transfer->request.deadline)
                    transfer->progress.abort_reason =
                        AsyncFetchFailure::Deadline;
                else
                    transfer->progress.abort_reason =
                        AsyncFetchFailure::Cancelled;
                finish(transfer,
                       transfer->progress.abort_reason ==
                               AsyncFetchFailure::Deadline
                           ? CURLE_OPERATION_TIMEDOUT
                           : CURLE_ABORTED_BY_CALLBACK,
                       false);
                continue;
            }
            if(now < transfer->retry_at)
            {
                ++iter;
                continue;
            }
            if(handle_window_ != 0 && active_.size() >= handle_window_)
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
        const long open = static_cast<long>(std::min<uint64_t>(
            limits.open, static_cast<uint64_t>(LONG_MAX)));
        const long per_host = static_cast<long>(std::min<uint64_t>(
            limits.per_host, static_cast<uint64_t>(LONG_MAX)));
        const long cache = static_cast<long>(std::min<uint64_t>(
            limits.idle_cache, static_cast<uint64_t>(LONG_MAX)));
        if(curl_multi_setopt(multi_, CURLMOPT_MAX_TOTAL_CONNECTIONS,
                             open) != CURLM_OK ||
           curl_multi_setopt(multi_, CURLMOPT_MAX_HOST_CONNECTIONS,
                             per_host) != CURLM_OK ||
           curl_multi_setopt(multi_, CURLMOPT_MAXCONNECTS,
                             cache) != CURLM_OK)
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
        publicDnsResolver().dispatch(host, [pending] {
            return pending.expired() ? CURLE_ABORTED_BY_CALLBACK : CURLE_OK;
        }, [host, pending, wake = dns_wake_](CURLcode code) {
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
            code = set_remaining_fetch_time(transfer->easy, transfer->progress);
        }
        if(code == CURLE_OK && curl_multi_add_handle(multi_, transfer->easy) == CURLM_OK)
        {
            transfer->handle_detached = false;
            return;
        }
        finish(transfer, code == CURLE_OK ? CURLE_FAILED_INIT : code, true);
    }

    void followPublicRedirect(const std::shared_ptr<Transfer> &transfer)
    {
        curl_multi_remove_handle(multi_, transfer->easy);
        transfer->handle_detached = true;
        try
        {
            std::string host;
            const CURLcode code = prepare_public_redirect(transfer->public_guard, transfer->effective_url,
                                                          transfer->header_list, transfer->route, host);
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
                if(message->data.result == CURLE_TOO_MANY_REDIRECTS && transfer->public_guard.check_redirects)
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
            const uint64_t fetch_generation =
                globalFetchMemoryCapacityGeneration();
            if(stopping_ || dns_ready_.load(std::memory_order_acquire) ||
               (!pending_.empty() && !fetch_admission_blocked_))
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
            const auto awakened = [this, generation, fetch_generation]() {
                return stopping_ ||
                       (!pending_.empty() && !fetch_admission_blocked_) ||
                       wake_generation_.load(std::memory_order_acquire) !=
                           generation ||
                       globalFetchMemoryCapacityGeneration() !=
                           fetch_generation;
            };
            if(delayed_.empty() && !fetch_admission_blocked_)
                condition_.wait(lock, awakened);
            else if(delayed_.empty())
                condition_.wait_for(lock, std::chrono::milliseconds(25),
                                    awakened);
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
        if(fetch_admission_blocked_)
            timeout_ms = std::min(timeout_ms, 25);
        const auto now = std::chrono::steady_clock::now();
        for(const auto &[easy, transfer] : active_)
        {
            (void)easy;
            if(transfer->request.deadline ==
               std::chrono::steady_clock::time_point::max())
                continue;
            const auto remaining = std::chrono::duration_cast<
                std::chrono::milliseconds>(transfer->request.deadline - now);
            const int deadline_timeout = static_cast<int>(
                std::clamp<int64_t>(remaining.count(), 0, timeout_ms));
            timeout_ms = std::min(timeout_ms, deadline_timeout);
        }
        for(const auto &transfer : delayed_)
        {
            if(handle_window_ == 0 || active_.size() < handle_window_)
            {
                const auto remaining = std::chrono::duration_cast<
                    std::chrono::milliseconds>(transfer->retry_at - now);
                timeout_ms = std::min(
                    timeout_ms, static_cast<int>(std::clamp<int64_t>(
                                    remaining.count(), 0, timeout_ms)));
            }
            if(transfer->request.deadline !=
               std::chrono::steady_clock::time_point::max())
            {
                const auto remaining = std::chrono::duration_cast<
                    std::chrono::milliseconds>(
                        transfer->request.deadline - now);
                timeout_ms = std::min(
                    timeout_ms, static_cast<int>(std::clamp<int64_t>(
                                    remaining.count(), 0, timeout_ms)));
            }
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
            transfer->progress.abort_reason = AsyncFetchFailure::Shutdown;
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
                transfer->progress.abort_reason =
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
                transfer->progress.abort_reason = AsyncFetchFailure::Deadline;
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
            const uint64_t fetch_generation =
                globalFetchMemoryCapacityGeneration();
            if(fetch_generation != last_fetch_capacity_generation_)
            {
                last_fetch_capacity_generation_ = fetch_generation;
                fetch_admission_blocked_ = false;
            }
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
                    transfer->progress.abort_reason =
                        AsyncFetchFailure::Shutdown;
                    finish(transfer, CURLE_ABORTED_BY_CALLBACK, false);
                }
                while(!delayed_.empty())
                {
                    auto transfer = std::move(delayed_.front());
                    delayed_.pop_front();
                    pending_count_.fetch_sub(1, std::memory_order_relaxed);
                    transfer->progress.abort_reason =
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
    uint64_t last_fetch_capacity_generation_ = 0;
    bool fetch_admission_blocked_ = false;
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
    outbound_fetch_shutdown_requested.store(false,
                                             std::memory_order_release);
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

static AsyncFetchFailure dnsCheckFailure(CURLcode code, const RequestCancellationToken &token)
{
    if(code == CURLE_REMOTE_ACCESS_DENIED) return AsyncFetchFailure::None;
    if(code == CURLE_OUT_OF_MEMORY) return AsyncFetchFailure::Capacity;
    if(code == CURLE_ABORTED_BY_CALLBACK && (outbound_fetch_shutdown_requested.load() ||
       token.reason() == RequestCancellationReason::Shutdown)) return AsyncFetchFailure::Shutdown;
    return classify_async_failure(code, {});
}

void webGetAsync(AsyncFetchRequest request, AsyncFetchCompletion completion)
{
    if(!completion)
        return;
    if(!request.request_context && !request.retain_result_bytes)
        request.request_context = captureCurrentRequestContext();
    request.public_fetch_restricted =
        isPublicFetchRestricted(request.context);
    std::string dns_host;
    if(!inspectFetchUrl(request.url, request.context, dns_host))
    {
        AsyncFetchResult result;
        result.status_code = 403;
        completion(std::make_shared<AsyncFetchResult>(std::move(result)));
        return;
    }
    if(request.method == HTTP_GET)
    {
        const CocrSourceResolution source = resolveCocrSourceUrl(
            request.url,
            effectiveSettings().customOpenClashRulesSourceSwitch);
        request.url = source.effective_url;
    }
    if(startsWith(request.url, "data:"))
    {
        AsyncFetchResult result;
        if(request.capture_content)
            result.content = dataGet(request.url);
        if(!result.content.empty())
        {
            const bool retained =
                request.request_context && !request.retain_result_bytes
                    ? request.request_context->retainResponseBytes(
                          result.content.size())
                    : result.retained_bytes.retain(result.content.size());
            if(!retained)
            {
                result.content.clear();
                result.failure = AsyncFetchFailure::Capacity;
            }
        }
        result.status_code = !request.capture_content || !result.content.empty()
                                 ? 200
                                 : 400;
        completion(std::make_shared<AsyncFetchResult>(std::move(result)));
        return;
    }
    if(request.request_context)
        request.deadline = std::min(request.deadline, request.request_context->deadline());
    request.deadline = networkFetchDeadline(request.deadline);
    if(!request.cancellation.valid()) {
        auto context = request.request_context ? request.request_context : captureCurrentRequestContext();
        if(context) request.cancellation = context->cancellationToken();
    }
    const Settings &settings = effectiveSettings();
    const ResolvedProxyPolicy snapshot = request.proxy.snapshot();
    ResolvedProxyRoute route =
        resolveProxyRoute(snapshot, request.url, request.context);
    multiEngine().submit(std::move(request), std::move(route), settings.allowInsecureTls,
                         settings.maxAllowedDownloadSize, std::move(completion), std::move(dns_host));
}

AsyncFetchFuture webGetAsync(AsyncFetchRequest request)
{
    auto promise =
        std::make_shared<std::promise<SharedAsyncFetchResult>>();
    AsyncFetchFuture future = promise->get_future().share();
    webGetAsync(std::move(request),
                [promise](SharedAsyncFetchResult result) noexcept {
                    try
                    {
                        promise->set_value(std::move(result));
                    }
                    catch(...)
                    {
                    }
                });
    return future;
}

static void shutdownAsyncFetchEngine() noexcept
{
    if(CurlMultiEngine *engine =
           multi_engine_instance.load(std::memory_order_seq_cst))
        engine->requestShutdown();
}

static bool joinAsyncFetchEngine() noexcept
{
    if(CurlMultiEngine *engine =
           multi_engine_instance.load(std::memory_order_acquire))
        return engine->join();
    return true;
}

//static std::string curlGet(const std::string &url, const std::string &proxy, std::string &response_headers, CURLcode &return_code, const string_map &request_headers)
static int curlGetSyncLegacy(const FetchArgument &argument,
                             const ResolvedProxyRoute &route,
                             FetchResult &result,
                             CURLcode *return_code = nullptr,
                             AsyncFetchFailure *return_failure = nullptr)
{
    CURL *curl_handle;
    std::string new_url = argument.url;
    curl_slist *header_list = nullptr;
    defer(curl_slist_free_all(header_list);)
    CURLcode retVal;

    if(outbound_fetch_shutdown_requested.load(std::memory_order_relaxed))
    {
        *result.status_code = 0;
        if(return_code)
            *return_code = CURLE_ABORTED_BY_CALLBACK;
        if(return_failure)
            *return_failure = AsyncFetchFailure::Shutdown;
        return 0;
    }

    retVal = curl_init();
    if(retVal != CURLE_OK)
    {
        *result.status_code = 0;
        if(return_code)
            *return_code = retVal;
        if(return_failure)
        {
            curl_progress_data progress;
            *return_failure = classify_async_failure(retVal, progress);
        }
        writeLog(LOG_LEVEL_ERROR, "curl_global_init 失败：" + std::string(curl_easy_strerror(retVal)));
        return 0;
    }

    CurlHandleLease curl_lease =
        globalCurlHandlePool(
            static_cast<size_t>(
                std::max(1, effectiveSettings().maxConcurThreads)))
            .acquire();
    curl_handle = curl_lease.get();
    if(curl_handle == nullptr)
    {
        retVal = CURLE_FAILED_INIT;
        *result.status_code = 0;
        if(return_code)
            *return_code = retVal;
        if(return_failure)
        {
            curl_progress_data progress;
            *return_failure = classify_async_failure(retVal, progress);
        }
        writeLog(LOG_LEVEL_ERROR, "curl_easy_init 失败。");
        return 0;
    }
    retVal = apply_curl_proxy_policy(curl_handle, route, new_url);
    if(retVal != CURLE_OK)
    {
        *result.status_code = 0;
        if(return_code)
            *return_code = retVal;
        if(return_failure)
        {
            curl_progress_data progress;
            *return_failure = classify_async_failure(retVal, progress);
        }
        return 0;
    }
    if(route.proxy.mode == ProxyMode::Cors)
        header_list = curl_slist_append(header_list,
                                        "X-Requested-With: SubConverter-Extended " VERSION);
    curl_progress_data limit;
    limit.size_limit = effectiveSettings().maxAllowedDownloadSize;
    limit.deadline = networkFetchDeadline(argument.deadline);
    limit.cancellation = argument.cancellation.valid()
                             ? argument.cancellation
                             : (captureCurrentRequestContext()
                                    ? captureCurrentRequestContext()
                                          ->cancellationToken()
                                    : RequestCancellationToken());
    limit.request_context = captureCurrentRequestContext();
    curl_set_common_options(curl_handle, new_url.data(), &limit,
                            effectiveSettings().allowInsecureTls);
    retVal = curl_set_platform_tls_trust(curl_handle);
    if(retVal != CURLE_OK)
    {
        *result.status_code = 0;
        if(return_code)
            *return_code = retVal;
        if(return_failure)
            *return_failure = classify_async_failure(retVal, limit);
        writeLog(LOG_LEVEL_ERROR,
                 "Windows 原生 TLS 信任库配置失败：" +
                     std::string(curl_easy_strerror(retVal)));
        return 0;
    }
    PublicFetchGuard public_guard;
    retVal = configure_public_fetch(curl_handle, public_guard, route, isPublicFetchRestricted(argument.context));
    if(retVal != CURLE_OK)
    {
        *result.status_code = 0;
        if(return_code) *return_code = retVal;
        if(return_failure) *return_failure = classify_async_failure(retVal, limit);
        return 0;
    }
    header_list = curl_slist_append(header_list, "Content-Type: application/json;charset=utf-8");
    if(argument.request_headers)
    {
        for(auto &x : *argument.request_headers)
        {
            auto header = x.first + ": " + x.second;
            header_list = curl_slist_append(header_list, header.data());
        }
        if(!argument.request_headers->contains("User-Agent"))
            curl_easy_setopt(curl_handle, CURLOPT_USERAGENT, user_agent_str);
    }
    else
        curl_easy_setopt(curl_handle, CURLOPT_USERAGENT, user_agent_str);
    if(header_list)
        curl_easy_setopt(curl_handle, CURLOPT_HTTPHEADER, header_list);

    curl_writer_data content_writer {result.content, &limit};
    curl_writer_data header_writer {result.response_headers, &limit};
    if(result.content)
    {
        curl_easy_setopt(curl_handle, CURLOPT_WRITEFUNCTION, writer);
        curl_easy_setopt(curl_handle, CURLOPT_WRITEDATA, &content_writer);
    }
    else
        curl_easy_setopt(curl_handle, CURLOPT_WRITEFUNCTION, dummy_writer);
    if(result.response_headers)
    {
        curl_easy_setopt(curl_handle, CURLOPT_HEADERFUNCTION, writer);
        curl_easy_setopt(curl_handle, CURLOPT_HEADERDATA, &header_writer);
    }
    else
        curl_easy_setopt(curl_handle, CURLOPT_HEADERFUNCTION, dummy_writer);

    if(argument.cookies)
    {
        string_array cookies = split(*argument.cookies, "\r\n");
        for(auto &x : cookies)
            curl_easy_setopt(curl_handle, CURLOPT_COOKIELIST, x.c_str());
    }

    switch(argument.method)
    {
    case HTTP_POST:
        curl_easy_setopt(curl_handle, CURLOPT_POST, 1L);
        if(argument.post_data)
        {
            curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDS, argument.post_data->data());
            curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDSIZE, argument.post_data->size());
        }
        break;
    case HTTP_PATCH:
        curl_easy_setopt(curl_handle, CURLOPT_CUSTOMREQUEST, "PATCH");
        if(argument.post_data)
        {
            curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDS, argument.post_data->data());
            curl_easy_setopt(curl_handle, CURLOPT_POSTFIELDSIZE, argument.post_data->size());
        }
        break;
    case HTTP_HEAD:
        curl_easy_setopt(curl_handle, CURLOPT_NOBODY, 1L);
        break;
    case HTTP_GET:
        break;
    }

    auto perform = [&] {
        if(!public_guard.check_redirects)
            return public_fetch_result(curl_easy_perform(curl_handle), public_guard);
        public_guard.hops = 0;
        public_guard.check_peer = route.proxy.mode == ProxyMode::Direct ||
            (route.proxy.mode == ProxyMode::System && route.proxy.endpoint.empty());
        CURLcode code = curl_easy_setopt(curl_handle, CURLOPT_URL, new_url.c_str());
        if(code == CURLE_OK)
            code = curl_easy_setopt(curl_handle, CURLOPT_HTTPHEADER, header_list);
        while(code == CURLE_OK)
        {
            code = curl_easy_perform(curl_handle);
            if(code != CURLE_TOO_MANY_REDIRECTS)
                break;
            std::string dns_host;
            code = prepare_public_redirect(public_guard, new_url, header_list, route, dns_host);
            if(code == CURLE_OK && !dns_host.empty())
                code = waitForPublicDns(std::move(dns_host), limit.deadline, limit.cancellation);
            if(code == CURLE_OK)
                code = set_remaining_fetch_time(curl_handle, limit);
        }
        return public_fetch_result(code, public_guard);
    };
    retVal = perform();
    if(retVal != CURLE_OK &&
       !outbound_fetch_shutdown_requested.load(std::memory_order_relaxed) &&
       (argument.method == HTTP_GET || argument.method == HTTP_HEAD) &&
       is_recoverable_curl_error(retVal))
    {
        const ResourceControlSnapshot resources = resourceControlSnapshot();
        const bool performance_mode = performanceFetchMode(resources);
        const bool performance_retry =
            performance_mode && argument.method == HTTP_GET;
        const uint8_t retry_limit = performance_retry ? 3 : 1;
        uint64_t unique_seed = 1;
        if(limit.request_context)
            unique_seed = std::hash<std::string>{}(
                limit.request_context->requestId());
        for(uint8_t retry_attempt = 0;
            retVal != CURLE_OK && retry_attempt < retry_limit &&
            is_recoverable_curl_error(retVal);
            ++retry_attempt)
        {
            const std::chrono::milliseconds retry_delay =
                recoverableRetryDelay(new_url, retry_attempt, unique_seed,
                                      performance_retry);
            const auto now = std::chrono::steady_clock::now();
            if(limit.deadline !=
                   std::chrono::steady_clock::time_point::max() &&
               now + retry_delay >= limit.deadline)
                break;
            writeLog(LOG_LEVEL_WARNING,
                     "出站请求遇到可恢复网络错误，正在分散退避后重试："
                     " attempt=" + std::to_string(retry_attempt + 1) +
                         " delay_ms=" +
                         std::to_string(retry_delay.count()) +
                         " code=" +
                         std::to_string(static_cast<int>(retVal)) + "。");
            if(result.content)
                std::string().swap(*result.content);
            if(result.response_headers)
                std::string().swap(*result.response_headers);
            resetAttemptRetention(limit);
            if(!waitForRecoverableRetry(retry_delay, limit.deadline,
                                        limit.cancellation))
            {
                retVal = limit.cancellation.isCancellationRequested() ||
                                 outbound_fetch_shutdown_requested.load(
                                     std::memory_order_relaxed)
                             ? CURLE_ABORTED_BY_CALLBACK
                             : CURLE_OPERATION_TIMEDOUT;
                break;
            }
            const auto remaining = std::chrono::duration_cast<
                std::chrono::milliseconds>(limit.deadline -
                                           std::chrono::steady_clock::now());
            if(limit.deadline !=
                   std::chrono::steady_clock::time_point::max() &&
               remaining.count() <= 0)
            {
                retVal = CURLE_OPERATION_TIMEDOUT;
                break;
            }
            curl_easy_setopt(curl_handle, CURLOPT_TIMEOUT_MS,
                             limit.deadline ==
                                     std::chrono::steady_clock::time_point::max()
                                 ? LONG_MAX
                                 : static_cast<long>(std::clamp<int64_t>(
                                       remaining.count(), 1,
                                       static_cast<int64_t>(LONG_MAX))));
            retVal = perform();
        }
    }

    long code = 0;
    curl_easy_getinfo(curl_handle, CURLINFO_HTTP_CODE, &code);
    *result.status_code = retVal == CURLE_REMOTE_ACCESS_DENIED ? 403 : code;
    if(return_code)
        *return_code = retVal;
    if(return_failure)
        *return_failure = classify_async_failure(retVal, limit);

#if LIBCURL_VERSION_NUM >= 0x080700
    long used_proxy = 0;
    if(curl_easy_getinfo(curl_handle, CURLINFO_USED_PROXY, &used_proxy) == CURLE_OK &&
       shouldLog(LOG_LEVEL_VERBOSE))
        writeLog(LOG_LEVEL_VERBOSE, std::string("出站代理实际使用：") +
                        (used_proxy ? "是" : "否") + "。");
#endif
#if LIBCURL_VERSION_NUM >= 0x074900
    long proxy_error = 0;
    if(curl_easy_getinfo(curl_handle, CURLINFO_PROXY_ERROR, &proxy_error) == CURLE_OK &&
       proxy_error != 0 && shouldLog(LOG_LEVEL_VERBOSE))
        writeLog(LOG_LEVEL_VERBOSE, "出站代理错误代码：" + std::to_string(proxy_error) + "。");
#endif
    if(retVal != CURLE_OK && shouldLog(LOG_LEVEL_VERBOSE))
        writeLog(LOG_LEVEL_VERBOSE, "出站请求错误类别：" +
                        std::string(classify_curl_error(retVal)) + "。");
    if(retVal == CURLE_SSL_CACERT_BADFILE)
    {
        static std::atomic<bool> trust_store_warning_logged {false};
        bool expected = false;
        if(trust_store_warning_logged.compare_exchange_strong(expected, true))
            writeLog(LOG_LEVEL_WARNING,
                     "TLS 信任源不可用，无法验证远程证书；请检查当前系统的受信任根证书配置。");
    }

    if(result.cookies)
    {
        curl_slist *cookies = nullptr;
        curl_easy_getinfo(curl_handle, CURLINFO_COOKIELIST, &cookies);
        if(cookies)
        {
            auto each = cookies;
            while(each)
            {
                result.cookies->append(each->data);
                *result.cookies += "\r\n";
                each = each->next;
            }
        }
        curl_slist_free_all(cookies);
    }

    if(result.content && !argument.keep_resp_on_fail)
    {
        if(retVal != CURLE_OK || *result.status_code != 200)
            result.content->clear();
    }

    return *result.status_code;
}

static AsyncFetchRequest makeAsyncFetchRequest(
    const FetchArgument &argument, const FetchResult &result)
{
    AsyncFetchRequest request;
    request.method = argument.method;
    request.url = argument.url;
    request.proxy = argument.proxy;
    if(argument.post_data)
    {
        request.post_data = *argument.post_data;
        request.has_post_data = true;
    }
    if(argument.request_headers)
        request.request_headers = *argument.request_headers;
    if(argument.cookies)
        request.cookies = *argument.cookies;
    request.capture_content = result.content != nullptr;
    request.capture_response_headers = result.response_headers != nullptr;
    request.capture_cookies = result.cookies != nullptr;
    request.keep_resp_on_fail = argument.keep_resp_on_fail;
    request.context = argument.context;
    request.public_fetch_restricted =
        isPublicFetchRestricted(argument.context);
    request.deadline = networkFetchDeadline(argument.deadline);
    request.cancellation = argument.cancellation;
    request.request_context = captureCurrentRequestContext();
    if(!request.cancellation.valid())
    {
        if(auto context = captureCurrentRequestContext())
            request.cancellation = context->cancellationToken();
    }
    return request;
}

static void copyAsyncFetchResult(AsyncFetchResult &&source,
                                 FetchResult &destination,
                                 CURLcode *return_code)
{
    *destination.status_code = source.status_code;
    if(destination.content)
        *destination.content = std::move(source.content);
    if(destination.response_headers)
        *destination.response_headers = std::move(source.response_headers);
    if(destination.cookies)
        *destination.cookies = std::move(source.cookies);
    if(return_code)
        *return_code = static_cast<CURLcode>(source.transport_code);
}

static void applyAsyncFetchFailure(
    const std::shared_ptr<RequestContext> &context,
    AsyncFetchFailure failure,
    const RequestCancellationToken &cancellation) noexcept
{
    if(!context)
        return;
    switch(failure)
    {
    case AsyncFetchFailure::Cancelled:
        if(cancellation.reason() == RequestCancellationReason::None)
        {
            context->suggestFailure(RequestFailureAttribution::Upstream);
        }
        else if(cancellation.reason() == RequestCancellationReason::Shutdown)
        {
            context->requestCancellation(RequestCancellationReason::Shutdown);
            context->suggestFailure(RequestFailureAttribution::Server);
        }
        else if(cancellation.reason() == RequestCancellationReason::Deadline)
        {
            context->requestCancellation(RequestCancellationReason::Deadline);
            context->suggestFailure(RequestFailureAttribution::Client);
        }
        else
        {
            context->requestCancellation(
                RequestCancellationReason::ClientDisconnected);
            context->suggestFailure(RequestFailureAttribution::Client);
        }
        break;
    case AsyncFetchFailure::Deadline:
        if(cancellation.reason() == RequestCancellationReason::Deadline ||
           context->deadlineExceeded())
        {
            context->requestCancellation(RequestCancellationReason::Deadline);
            context->suggestFailure(RequestFailureAttribution::Client);
        }
        else
            context->suggestFailure(RequestFailureAttribution::Upstream);
        break;
    case AsyncFetchFailure::Shutdown:
        context->requestCancellation(RequestCancellationReason::Shutdown);
        context->suggestFailure(RequestFailureAttribution::Server);
        break;
    case AsyncFetchFailure::Dns:
    case AsyncFetchFailure::Tls:
    case AsyncFetchFailure::Proxy:
    case AsyncFetchFailure::Transport:
        context->suggestFailure(RequestFailureAttribution::Upstream);
        break;
    case AsyncFetchFailure::SizeLimit:
        context->suggestFailure(RequestFailureAttribution::User);
        break;
    case AsyncFetchFailure::Capacity:
        context->suggestFailure(RequestFailureAttribution::Capacity);
        break;
    case AsyncFetchFailure::None:
        break;
    }
}

static int curlGet(const FetchArgument &argument,
                   const ResolvedProxyRoute &route, FetchResult &result,
                   CURLcode *return_code = nullptr,
                   AsyncFetchFailure *return_failure = nullptr, std::string dns_host = {})
{
    const std::string engine = toLower(getEnv("SUBCONVERTER_FETCH_ENGINE"));
    bool use_sync = engine == "sync";
    if(!engine.empty() && engine != "sync" && engine != "multi")
    {
        static std::atomic<bool> invalid_engine_logged{false};
        bool expected = false;
        if(invalid_engine_logged.compare_exchange_strong(expected, true))
            writeLog(LOG_LEVEL_ERROR,
                     "FETCH_ENGINE_INVALID value_length=" +
                         std::to_string(engine.size()) +
                         " fallback=sync");
        use_sync = true;
    }
    if(use_sync || !asyncFetchEngineAvailable())
    {
        CURLcode sync_code = CURLE_OK;
        AsyncFetchFailure sync_failure = AsyncFetchFailure::None;
        const int status = waitWithoutCpuPermit([&] {
            if(!dns_host.empty()) {
                sync_code = waitForPublicDns(std::move(dns_host), networkFetchDeadline(argument.deadline),
                                             argument.cancellation);
                if(sync_code != CURLE_OK) {
                    sync_failure = dnsCheckFailure(sync_code, argument.cancellation);
                    *result.status_code = sync_code == CURLE_REMOTE_ACCESS_DENIED ? 403 : 0;
                    if(result.content) result.content->clear();
                    applyAsyncFetchFailure(captureCurrentRequestContext(), sync_failure, argument.cancellation);
                    return *result.status_code;
                }
            }
            return curlGetSyncLegacy(argument, route, result, &sync_code,
                                     &sync_failure);
        });
        if(return_code)
            *return_code = sync_code;
        if(return_failure)
            *return_failure = sync_failure;
        return status;
    }

    AsyncFetchRequest request = makeAsyncFetchRequest(argument, result);
    const auto cancellation = request.cancellation;
    const Settings &settings = effectiveSettings();
    AsyncFetchResult fetched;
    try
    {
        AsyncFetchFuture future = multiEngine().submit(
            std::move(request), route, settings.allowInsecureTls,
            settings.maxAllowedDownloadSize, std::move(dns_host));
        if(!future.valid())
            throw std::future_error(std::future_errc::no_state);
        SharedAsyncFetchResult shared =
            waitWithoutCpuPermit([&] { return future.get(); });
        if(!shared)
            throw std::future_error(std::future_errc::broken_promise);
        fetched = std::move(*shared);
    }
    catch(const std::future_error &error)
    {
        writeLog(LOG_LEVEL_ERROR, "ASYNC_FETCH_FUTURE_ERROR code=" +
                     std::to_string(error.code().value()));
        throw;
    }
    CURLcode code = static_cast<CURLcode>(fetched.transport_code);

    if(shouldLog(LOG_LEVEL_VERBOSE))
    {
        writeLog(LOG_LEVEL_VERBOSE,
                 std::string("出站代理实际使用：") +
                     (fetched.used_proxy ? "是" : "否") + "。");
        if(fetched.proxy_error != 0)
            writeLog(LOG_LEVEL_VERBOSE, "出站代理错误代码：" +
                         std::to_string(fetched.proxy_error) + "。");
        if(code != CURLE_OK)
            writeLog(LOG_LEVEL_VERBOSE, "出站请求错误类别：" +
                         std::string(classify_curl_error(code)) +
                         " code=" + std::to_string(static_cast<int>(code)) +
                         "。");
    }
    applyAsyncFetchFailure(captureCurrentRequestContext(), fetched.failure, cancellation);
    if(return_failure)
        *return_failure = fetched.failure;
    const int status = fetched.status_code;
    copyAsyncFetchResult(std::move(fetched), result, return_code);
    return status;
}

static int curlGetWithGitHubFallback(
    const FetchArgument &argument, const ResolvedProxyPolicy &snapshot,
    const ResolvedProxyRoute &initial_route, FetchResult &result,
    AsyncFetchFailure *return_failure = nullptr, std::string dns_host = {})
{
    CURLcode original_code = CURLE_OK;
    AsyncFetchFailure original_failure = AsyncFetchFailure::None;
    int original_status =
        curlGet(argument, initial_route, result, &original_code,
                &original_failure, std::move(dns_host));
    if(return_failure)
        *return_failure = original_failure;

    std::string fallback_url;
    if(argument.method != HTTP_GET || argument.keep_resp_on_fail ||
       original_status == 200 ||
       outbound_fetch_shutdown_requested.load(std::memory_order_relaxed) ||
       !should_try_jsdelivr_fallback(original_code, original_status) ||
       !build_jsdelivr_github_url(argument.url, fallback_url))
        return original_status;

    std::string original_headers, original_cookies;
    if(result.response_headers)
        original_headers = *result.response_headers;
    if(result.cookies)
        original_cookies = *result.cookies;

    writeLog(LOG_LEVEL_WARNING,
             "GitHub Raw 获取失败，正在尝试 jsDelivr 回退源：" +
                  summarizeUrlForLog(fallback_url));
    clear_fetch_output(result);

    string_icase_map public_headers;
    const auto *fallback_headers = argument.request_headers;
    if(fallback_headers && isPublicFetchRestricted(argument.context))
    {
        public_headers = *fallback_headers;
        remove_origin_credentials(public_headers);
        fallback_headers = &public_headers;
    }
    FetchArgument fallback_argument {HTTP_GET, fallback_url, argument.proxy,
                                     nullptr, fallback_headers,
                                     argument.cookies, argument.cache_ttl,
                                     argument.keep_resp_on_fail,
                                      argument.context, argument.deadline,
                                      argument.cancellation};
    const ResolvedProxyRoute fallback_route =
        resolveProxyRoute(snapshot, fallback_url, argument.context);
    CURLcode fallback_code = CURLE_OK;
    int fallback_status =
        curlGet(fallback_argument, fallback_route, result, &fallback_code);
    if(fallback_code == CURLE_OK && fallback_status == 200)
    {
        if(return_failure)
            *return_failure = AsyncFetchFailure::None;
        writeLog(LOG_LEVEL_INFO,
                 "GitHub Raw 已通过 jsDelivr 回退源获取成功：" +
                      summarizeUrlForLog(fallback_url));
        return fallback_status;
    }

    writeLog(LOG_LEVEL_WARNING,
             "GitHub Raw 通过 jsDelivr 回退源获取失败：" +
                 summarizeUrlForLog(fallback_url));
    clear_fetch_output(result);
    if(result.response_headers)
        *result.response_headers = original_headers;
    if(result.cookies)
        *result.cookies = original_cookies;
    *result.status_code = original_status;
    return original_status;
}

static int executeNetworkFetch(const FetchArgument &argument, FetchResult &result, std::string dns_host)
{
    const auto deadline = networkFetchDeadline(argument.deadline);
    RequestCancellationToken cancellation = argument.cancellation;
    if(!cancellation.valid())
    {
        if(auto context = captureCurrentRequestContext())
            cancellation = context->cancellationToken();
    }
    FetchArgument budgeted_argument {
        argument.method, argument.url, argument.proxy, argument.post_data,
        argument.request_headers, argument.cookies, argument.cache_ttl,
        argument.keep_resp_on_fail, argument.context, deadline, cancellation};
    const ResolvedProxyPolicy snapshot = budgeted_argument.proxy.snapshot();
    const ResolvedProxyRoute route =
        resolveProxyRoute(snapshot, budgeted_argument.url,
                          budgeted_argument.context);
    return curlGetWithGitHubFallback(budgeted_argument, snapshot, route,
                                     result, nullptr, std::move(dns_host));
}

// data:[<mediatype>][;base64],<data>
static std::string dataGet(const std::string &url)
{
    if (!startsWith(url, "data:"))
        return "";
    std::string::size_type comma = url.find(',');
    if (comma == std::string::npos || comma == url.size() - 1)
        return "";
    const bool base64 = comma >= 7 && url.compare(comma - 7, 7, ";base64") == 0;

    // Data URI payloads use percent escapes; '+' and control bytes are data.
    std::string data;
    if (url.find('%', comma + 1) == std::string::npos) {
        data.assign(url, comma + 1, std::string::npos);
        // Keep the existing tolerance for line-wrapped Base64 transport text.
        if (base64 && (data.find('\r') != std::string::npos ||
                       data.find('\n') != std::string::npos)) {
            data.erase(std::remove_if(data.begin(), data.end(), [](char ch) {
                return ch == '\r' || ch == '\n';
            }), data.end());
        }
    } else {
        const auto hex_digit = [](unsigned char ch) -> int {
            if (ch >= '0' && ch <= '9') return ch - '0';
            if (ch >= 'A' && ch <= 'F') return ch - 'A' + 10;
            if (ch >= 'a' && ch <= 'f') return ch - 'a' + 10;
            return -1;
        };
        for (size_t read = comma + 1; read < url.size(); ++read) {
            if (url[read] == '%' && url.size() - read >= 3) {
                const int high = hex_digit(url[read + 1]);
                const int low = hex_digit(url[read + 2]);
                if (high >= 0 && low >= 0) {
                    const char decoded = static_cast<char>(high * 16 + low);
                    if (!base64 || (decoded != '\r' && decoded != '\n'))
                        data.push_back(decoded);
                    read += 2;
                    continue;
                }
            }
            if (!base64 || (url[read] != '\r' && url[read] != '\n'))
                data.push_back(url[read]);
        }
    }
    const long max_download_size = effectiveSettings().maxAllowedDownloadSize;
    if (max_download_size > 0 &&
        data.size() > static_cast<size_t>(max_download_size)) {
        writeLog(LOG_LEVEL_WARNING, "已阻止 data URL：内容超过最大下载大小。");
        return "";
    }
    if (base64) {
        std::string decoded = urlSafeBase64Decode(data);
        if (max_download_size > 0 &&
            decoded.size() > static_cast<size_t>(max_download_size)) {
            writeLog(LOG_LEVEL_WARNING,
                     "已阻止解码后的 data URL：内容超过最大下载大小。");
            return "";
        }
        return decoded;
    } else {
        return data;
    }
}

static bool retainCurrentFetchBytes(uint64_t bytes)
{
    if(auto context = captureCurrentRequestContext())
        return context->retainResponseBytes(bytes);
    return true;
}

namespace
{

class OwnedWebGetState
{
public:
    explicit OwnedWebGetState(OwnedWebGetRequest request)
        : request_(std::move(request))
    {
        request_context_ = captureCurrentRequestContext();
        if(request_context_) network_deadline_ = request_context_->deadline();
        if(request_.capture_response_headers)
            result_.response_headers = request_.initial_response_headers;
    }

    OwnedWebGetResult runSync()
    {
        RequestStageTimer fetch_timer(RequestStage::Fetch);
        if(!prepare())
            return std::move(result_);
        if(prepared_data_)
            return std::move(result_);
        if(request_.cache_ttl > 0)
            executeCached();
        else
            executeNetwork();
        return std::move(result_);
    }

    bool prepare()
    {
        if(!inspectFetchUrl(request_.url, request_.context, dns_host_)) return false;
        if(!dns_host_.empty()) {
            network_deadline_ = networkFetchDeadline(network_deadline_);
            if(request_.cache_ttl > 0) {
                const auto token = request_context_ ? request_context_->cancellationToken() : RequestCancellationToken{};
                pending_dns_ = beginPublicDns(std::move(dns_host_), network_deadline_, token);
            }
        }
        const CocrSourceResolution source = resolveCocrSourceUrl(
            request_.url,
            effectiveSettings().customOpenClashRulesSourceSwitch);
        effective_url_ = source.effective_url;
        if(source.rewritten && shouldLog(LOG_LEVEL_VERBOSE))
            writeLog(LOG_LEVEL_VERBOSE,
                     "COCR 服务端取源切换：" +
                         summarizeUrlForLog(request_.url) + " -> " +
                         summarizeUrlForLog(effective_url_) + "。");
        if(startsWith(effective_url_, "data:"))
        {
            result_.content = dataGet(effective_url_);
            if(!retainBytes(result_.content.size()))
                handleRetentionFailure();
            result_.status_code = result_.content.empty() ? 400 : 200;
            prepared_data_ = true;
            return true;
        }
        proxy_snapshot_ = request_.proxy.snapshot();
        initial_route_ = resolveProxyRoute(
            proxy_snapshot_, effective_url_, request_.context);
        return true;
    }

    bool loadFreshCache(const std::string &path,
                        const std::string &header_path)
    {
        struct stat information {};
        if(stat(path.c_str(), &information) != 0)
            return false;
        const time_t now = time(nullptr);
        if(difftime(now, information.st_mtime) > request_.cache_ttl)
        {
            if(shouldLog(LOG_LEVEL_VERBOSE))
                writeLog(LOG_LEVEL_VERBOSE,
                         "缓存过期：" + summarizeUrlForLog(effective_url_) +
                             "，正在创建新缓存。");
            return false;
        }
        if(shouldLog(LOG_LEVEL_VERBOSE))
            writeLog(LOG_LEVEL_VERBOSE,
                     "缓存命中：" + summarizeUrlForLog(effective_url_) +
                         "，使用本地缓存。");
        std::shared_lock lock(cache_files_mutex);
        std::string cached_content = readCacheFile(path);
        if(cached_content.empty())
            return false;
        std::string cached_headers;
        if(request_.capture_response_headers)
        {
            cached_headers = readCachedResponseHeaders(header_path);
            result_.response_headers = cached_headers;
            result_.response_headers_touched = true;
        }
        result_.content = std::move(cached_content);
        if(!retainBytes(result_.content.size() + cached_headers.size()))
            handleRetentionFailure();
        result_.status_code = result_.content.empty() ? 0 : 200;
        return true;
    }

    void finalizeCached(const std::string &path,
                        const std::string &header_path,
                        const CacheFetchPayload &fetched, bool owner)
    {
        if(result_.status_code == 200)
        {
            if(!owner)
                return;
            const CacheUpdateResult cache_update = updateCacheFiles(
                path, header_path, result_.content,
                fetched.response_headers);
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
            return;
        }

        if(fileExist(path) && effectiveSettings().serveCacheOnFetchFail)
        {
            if(shouldLog(LOG_LEVEL_VERBOSE))
                writeLog(LOG_LEVEL_VERBOSE, "获取失败，返回缓存内容。");
            std::shared_lock lock(cache_files_mutex);
            result_.retained_bytes.reset();
            result_.content = readCacheFile(path);
            if(request_.capture_response_headers)
            {
                result_.response_headers = readCachedResponseHeaders(
                    header_path);
                result_.response_headers_touched = true;
            }
            if(!retainBytes(
                   result_.content.size() + result_.response_headers.size()))
                handleRetentionFailure();
        }
        else if(shouldLog(LOG_LEVEL_VERBOSE))
            writeLog(LOG_LEVEL_VERBOSE,
                     "获取失败，且没有可用的本地缓存。");
    }

    const OwnedWebGetRequest &request() const noexcept { return request_; }
    const std::string &effectiveUrl() const noexcept { return effective_url_; }
    const ResolvedProxyPolicy &proxySnapshot() const noexcept {
        return proxy_snapshot_;
    }
    const ResolvedProxyRoute &initialRoute() const noexcept {
        return initial_route_;
    }

public:
    string_icase_map *requestHeaders() noexcept
    {
        return request_.has_request_headers ? &request_.request_headers
                                            : nullptr;
    }

    FetchArgument fetchArgument() const
    {
        return FetchArgument{
            HTTP_GET, effective_url_, request_.proxy, nullptr,
            request_.has_request_headers ? &request_.request_headers : nullptr,
            nullptr, request_.cache_ttl, false, request_.context,
            network_deadline_,
            request_context_ ? request_context_->cancellationToken()
                             : RequestCancellationToken{}};
    }

    void executeNetwork()
    {
        FetchArgument argument = fetchArgument();
        FetchResult fetch_result{
            &result_.status_code, &result_.content,
            request_.capture_response_headers ? &result_.response_headers
                                              : nullptr,
            nullptr};
        AsyncFetchFailure failure = AsyncFetchFailure::None;
        if(request_.retention ==
           OwnedWebGetRequest::RetentionPolicy::Result)
        {
            ScopedRequestContext no_request_context(
                std::shared_ptr<RequestContext>{});
            curlGetWithGitHubFallback(argument, proxy_snapshot_,
                                      initial_route_, fetch_result, &failure, std::move(dns_host_));
            result_.failure = failure;
            applyAsyncFetchFailure(request_context_, failure,
                                   argument.cancellation);
        }
        else
            curlGetWithGitHubFallback(argument, proxy_snapshot_,
                                      initial_route_, fetch_result, nullptr, std::move(dns_host_));
        if(request_.capture_response_headers &&
           result_.response_headers != request_.initial_response_headers)
            result_.response_headers_touched = true;
        if(request_.retention ==
               OwnedWebGetRequest::RetentionPolicy::Result &&
           !retainBytes(result_.content.size() +
                        result_.response_headers.size()))
            handleRetentionFailure();
    }

    bool retainBytes(uint64_t bytes)
    {
        if(request_.retention ==
           OwnedWebGetRequest::RetentionPolicy::CurrentRequest)
            return retainCurrentFetchBytes(bytes);
        return result_.retained_bytes.retain(bytes);
    }

    void handleRetentionFailure()
    {
        if(request_.retention ==
           OwnedWebGetRequest::RetentionPolicy::Result)
        {
            std::string().swap(result_.content);
            std::string().swap(result_.response_headers);
            result_.response_headers_touched =
                request_.capture_response_headers;
            result_.retained_bytes.reset();
            result_.failure = AsyncFetchFailure::Capacity;
            return;
        }
        result_.content.clear();
    }

    void executeCached()
    {
        md("cache");
        const std::string cache_key = build_cache_key(
            effective_url_, initial_route_, requestHeaders(), isPublicFetchRestricted(request_.context));
        const std::string path = "cache/" + cache_key;
        const std::string header_path = path + "_header";
        if(pending_dns_) {
            const auto token = request_context_ ? request_context_->cancellationToken() : RequestCancellationToken{};
            const CURLcode policy = awaitPublicDns(pending_dns_, network_deadline_, token);
            if(policy != CURLE_OK) {
                result_.failure = dnsCheckFailure(policy, token);
                applyAsyncFetchFailure(request_context_, result_.failure, token);
                return;
            }
        }
        if(loadFreshCache(path, header_path))
            return;
        const bool cache_file_exists = fileExist(path);
        if(!cache_file_exists && shouldLog(LOG_LEVEL_VERBOSE))
            writeLog(LOG_LEVEL_VERBOSE,
                     "缓存不存在：" + summarizeUrlForLog(effective_url_) +
                         "，正在创建新缓存。");
        const bool admission_cold_operation =
            subscriptionCacheAdmissionEnabled() && !cache_file_exists;
        const bool gated_cache_persistence =
            admission_cold_operation &&
            request_.high_cardinality_cache_admission;
        bool persist_cache = true;
        if(gated_cache_persistence)
            persist_cache = subscriptionCacheDoorkeeper().admit(
                cache_key, request_.cache_ttl);

        std::shared_ptr<CacheFetchOperation> operation;
        bool owner = false;
        const CacheFetchRegistryKey registry_key{
            cache_key, CacheFetchOwnerKind::Sync};
        CacheFetchOperation::AttachResult attach_result =
            CacheFetchOperation::AttachResult::Abandoned;
        for(;;)
        {
            {
                std::lock_guard<std::mutex> lock(cache_fetch_mutex);
                auto iter = cache_fetches.find(registry_key);
                if(iter == cache_fetches.end())
                {
                    operation = std::make_shared<CacheFetchOperation>();
                    cache_fetches.emplace(registry_key, operation);
                    owner = true;
                }
                else
                {
                    operation = iter->second;
                    owner = false;
                }
            }
            attach_result = operation->attachConsumer();
            if(attach_result != CacheFetchOperation::AttachResult::Abandoned &&
               attach_result != CacheFetchOperation::AttachResult::Retired)
                break;
            std::lock_guard<std::mutex> lock(cache_fetch_mutex);
            auto iter = cache_fetches.find(registry_key);
            if(iter != cache_fetches.end() && iter->second == operation)
                cache_fetches.erase(iter);
        }
        const bool consumer_attached =
            attach_result == CacheFetchOperation::AttachResult::Attached;
        CacheFetchConsumerGuard consumer_guard(operation, consumer_attached);
        CacheFetchOwnerCleanup owner_cleanup(owner, registry_key, operation);
        if(owner)
        {
            try
            {
                auto fetched = std::make_shared<CacheFetchPayload>();
                FetchArgument argument = fetchArgument();
                FetchResult fetch_result{
                    &fetched->status_code, &fetched->content,
                    &fetched->response_headers, nullptr};
                {
                    ScopedRequestContext no_request_context(
                        std::shared_ptr<RequestContext>{});
                    curlGetWithGitHubFallback(argument, proxy_snapshot_,
                                              initial_route_, fetch_result,
                                              &fetched->failure);
                }
                if(!fetched->retainPayloadBytes())
                {
                    std::string().swap(fetched->content);
                    std::string().swap(fetched->response_headers);
                    fetched->status_code = 0;
                    fetched->failure = AsyncFetchFailure::Capacity;
                }
                operation->publish(
                    std::static_pointer_cast<const CacheFetchPayload>(fetched));
            }
            catch(...)
            {
                operation->publishException(std::current_exception());
            }
        }

        SharedCacheFetchPayload fetched =
            waitWithoutCpuPermit([&] { return operation->wait(); });
        if(!fetched)
            throw std::future_error(std::future_errc::broken_promise);
        applyAsyncFetchFailure(request_context_, fetched->failure,
                               request_context_
                                   ? request_context_->cancellationToken()
                                   : RequestCancellationToken{});
        result_.status_code = fetched->status_code;
        result_.failure = fetched->failure;
        result_.content = fetched->content;
        if(request_.capture_response_headers)
        {
            result_.response_headers = fetched->response_headers;
            result_.response_headers_touched = true;
        }
        if(!retainBytes(result_.content.size() + result_.response_headers.size()))
        {
            handleRetentionFailure();
            return;
        }
        const bool commit_cache = admission_cold_operation
                                      ? operation->claimCachePersistence(
                                            gated_cache_persistence
                                                ? persist_cache
                                                : true)
                                      : owner;
        finalizeCached(path, header_path, *fetched, commit_cache);
    }

private:
    OwnedWebGetRequest request_;
    OwnedWebGetResult result_;
    std::string dns_host_;
    std::shared_ptr<PublicDnsWait> pending_dns_;
    std::chrono::steady_clock::time_point network_deadline_ = std::chrono::steady_clock::time_point::max();
    std::shared_ptr<RequestContext> request_context_;
    std::string effective_url_;
    ResolvedProxyPolicy proxy_snapshot_;
    ResolvedProxyRoute initial_route_;
    bool prepared_data_ = false;
};

} // namespace

OwnedWebGetResult webGetOwned(OwnedWebGetRequest request)
{
    return OwnedWebGetState(std::move(request)).runSync();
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

namespace
{
struct OwnedWebGetAsyncConsumer
{
    std::shared_ptr<RequestContext> context;
    OwnedWebGetAsyncCompletion completion;
    RequestCancellationRegistration cancellation_registration;
    std::mutex subscription_mutex;
    std::shared_ptr<CacheFetchOperation> operation;
    uint64_t subscription_id = 0;
    bool operation_attached = false;
    bool subscription_detached = false;
    std::atomic<bool> completion_claimed{false};
};

OwnedWebGetAsyncOutcome cancellationOutcome(
    RequestCancellationReason reason) noexcept;

void detachOwnedWebGetAsyncConsumer(
    const std::shared_ptr<OwnedWebGetAsyncConsumer> &consumer) noexcept
{
    if(!consumer)
        return;
    std::shared_ptr<CacheFetchOperation> operation;
    uint64_t subscription_id = 0;
    bool operation_attached = false;
    {
        std::lock_guard<std::mutex> lock(consumer->subscription_mutex);
        if(consumer->subscription_detached)
            return;
        consumer->subscription_detached = true;
        operation = std::move(consumer->operation);
        subscription_id = consumer->subscription_id;
        consumer->subscription_id = 0;
        operation_attached = consumer->operation_attached;
        consumer->operation_attached = false;
    }
    if(operation && subscription_id != 0)
        (void)operation->unsubscribe(subscription_id);
    if(operation && operation_attached)
        operation->releaseConsumer();
}

bool attachOwnedWebGetAsyncConsumer(
    const std::shared_ptr<OwnedWebGetAsyncConsumer> &consumer,
    const std::shared_ptr<CacheFetchOperation> &operation,
    bool operation_attached) noexcept
{
    if(!consumer || !operation)
        return false;
    std::lock_guard<std::mutex> lock(consumer->subscription_mutex);
    if(consumer->subscription_detached ||
       consumer->completion_claimed.load(std::memory_order_acquire))
        return false;
    consumer->operation = operation;
    consumer->operation_attached = operation_attached;
    return true;
}

void setOwnedWebGetAsyncSubscription(
    const std::shared_ptr<OwnedWebGetAsyncConsumer> &consumer,
    const std::shared_ptr<CacheFetchOperation> &operation,
    uint64_t subscription_id) noexcept
{
    if(!consumer || !operation || subscription_id == 0)
        return;
    bool detach = false;
    {
        std::lock_guard<std::mutex> lock(consumer->subscription_mutex);
        if(consumer->subscription_detached || consumer->operation != operation)
            detach = true;
        else
            consumer->subscription_id = subscription_id;
    }
    if(detach)
        (void)operation->unsubscribe(subscription_id);
}

bool completeOwnedWebGetAsyncConsumer(
    std::shared_ptr<OwnedWebGetAsyncConsumer> consumer,
    OwnedWebGetAsyncOutcome outcome) noexcept
{
    if(!consumer ||
       consumer->completion_claimed.exchange(true, std::memory_order_acq_rel))
        return false;
    if(consumer->context)
    {
        const RequestCancellationReason reason =
            consumer->context->cancellationToken().reason();
        if(reason != RequestCancellationReason::None)
            outcome = cancellationOutcome(reason);
        else
            applyAsyncFetchFailure(consumer->context, outcome.failure,
                                   consumer->context->cancellationToken());
    }
    detachOwnedWebGetAsyncConsumer(consumer);
    try
    {
        if(consumer->completion)
            consumer->completion(std::move(outcome));
    }
    catch(...)
    {
    }
    return true;
}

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

void registerOwnedWebGetAsyncCancellation(
    std::shared_ptr<OwnedWebGetAsyncConsumer> consumer)
{
    if(!consumer || !consumer->context)
        return;
    const std::weak_ptr<OwnedWebGetAsyncConsumer> weak = consumer;
    RequestCancellationRegistration registration =
        consumer->context->registerCancellationCallback([weak] {
            if(auto current = weak.lock())
                completeOwnedWebGetAsyncConsumer(
                    current,
                    cancellationOutcome(
                        current->context->cancellationToken().reason()));
        });
    consumer->cancellation_registration = std::move(registration);
}

struct AsyncOwnedCacheFetch
{
    OwnedWebGetRequest request;
    SettingsSnapshot settings;
    std::string effective_url;
    ResolvedProxyPolicy proxy_snapshot;
    ResolvedProxyRoute initial_route;
    bool allow_insecure_tls = false;
    long max_download_size = 0;
    bool serve_cache_on_fetch_fail = false;
    std::string path;
    std::string header_path;
    bool admission_cold_operation = false;
    bool gated_cache_persistence = false;
    CacheFetchRegistryKey registry_key;
    std::shared_ptr<CacheFetchOperation> operation;
};

void eraseAsyncOwnedCacheFetch(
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

void eraseAsyncOwnedCacheFetch(
    const std::shared_ptr<AsyncOwnedCacheFetch> &state) noexcept
{
    if(state)
        eraseAsyncOwnedCacheFetch(state->registry_key, state->operation);
}

void publishAsyncOwnedCacheException(
    const std::shared_ptr<AsyncOwnedCacheFetch> &state,
    std::exception_ptr error) noexcept
{
    if(!state || !state->operation)
        return;
    if(!error)
    {
        try
        {
            error = std::make_exception_ptr(
                std::runtime_error("async owned cache continuation failed"));
        }
        catch(...)
        {
            error = std::current_exception();
        }
    }
    if(state->operation->publishException(std::move(error)))
        eraseAsyncOwnedCacheFetch(state);
}

void publishAsyncOwnedCachePayload(
    const std::shared_ptr<AsyncOwnedCacheFetch> &state,
    std::shared_ptr<CacheFetchPayload> payload) noexcept
{
    if(!state || !state->operation || !payload)
        return;
    if(state->operation->publish(
           std::static_pointer_cast<const CacheFetchPayload>(payload)))
        eraseAsyncOwnedCacheFetch(state);
}

AsyncFetchFailure asyncOwnedCacheFailure(
    const std::shared_ptr<AsyncOwnedCacheFetch> &state) noexcept
{
    if(!state || !state->operation)
        return AsyncFetchFailure::Capacity;
    switch(state->operation->workCancellationToken().reason())
    {
    case RequestCancellationReason::Shutdown:
        return AsyncFetchFailure::Shutdown;
    case RequestCancellationReason::Deadline:
        return AsyncFetchFailure::Deadline;
    case RequestCancellationReason::ClientDisconnected:
    case RequestCancellationReason::NoConsumers:
        return AsyncFetchFailure::Cancelled;
    case RequestCancellationReason::None:
        return AsyncFetchFailure::Cancelled;
    }
    return AsyncFetchFailure::Cancelled;
}

void publishAsyncOwnedCacheFailure(
    const std::shared_ptr<AsyncOwnedCacheFetch> &state,
    AsyncFetchFailure failure, int status = 0) noexcept
{
    try
    {
        auto payload = std::make_shared<CacheFetchPayload>();
        payload->status_code = status;
        payload->failure = failure;
        publishAsyncOwnedCachePayload(state, std::move(payload));
    }
    catch(...)
    {
        publishAsyncOwnedCacheException(state, std::current_exception());
    }
}

void completeAsyncOwnedCacheContinuation(
    const std::shared_ptr<AsyncOwnedCacheFetch> &state,
    SchedulerSubmitStatus status, std::exception_ptr error) noexcept
{
    if(status == SchedulerSubmitStatus::Accepted && !error)
        return;
    switch(status)
    {
    case SchedulerSubmitStatus::Deadline:
        publishAsyncOwnedCacheFailure(state, AsyncFetchFailure::Deadline);
        return;
    case SchedulerSubmitStatus::Cancelled:
        publishAsyncOwnedCacheFailure(state, asyncOwnedCacheFailure(state));
        return;
    case SchedulerSubmitStatus::Stopping:
        publishAsyncOwnedCacheFailure(state, AsyncFetchFailure::Shutdown);
        return;
    case SchedulerSubmitStatus::EntryLimit:
    case SchedulerSubmitStatus::ByteLimit:
        writeLog(LOG_LEVEL_ERROR,
                 "OWNED_WEBGET_CONTINUATION_INVARIANT_BROKEN status=" +
                     std::to_string(static_cast<int>(status)));
        publishAsyncOwnedCacheFailure(state, AsyncFetchFailure::Capacity);
        return;
    case SchedulerSubmitStatus::Accepted:
        break;
    }
    publishAsyncOwnedCacheFailure(
        state, error ? AsyncFetchFailure::Transport
                     : AsyncFetchFailure::Capacity);
}

bool loadFreshAsyncOwnedCache(
    const std::shared_ptr<AsyncOwnedCacheFetch> &state)
{
    auto payload = std::make_shared<CacheFetchPayload>();
    bool reserved_payload = true;
    bool cache_is_fresh = false;
    {
        std::shared_lock lock(cache_files_mutex);
        struct stat body_information {};
        struct stat header_information {};
        if(stat(state->path.c_str(), &body_information) != 0 ||
           difftime(time(nullptr), body_information.st_mtime) >
               state->request.cache_ttl)
            return false;
        cache_is_fresh = true;
        const uint64_t body_bytes =
            body_information.st_size > 0
                ? static_cast<uint64_t>(body_information.st_size)
                : 0;
        const uint64_t header_bytes =
            stat(state->header_path.c_str(), &header_information) == 0 &&
                    header_information.st_size > 0
                ? static_cast<uint64_t>(header_information.st_size)
                : 0;
        const uint64_t reserved =
            body_bytes > UINT64_MAX - header_bytes
                ? UINT64_MAX : body_bytes + header_bytes;
        if(!payload->reservePayloadBytes(reserved))
        {
            reserved_payload = false;
        }
        else
        {
            payload->response_headers =
                readCachedResponseHeaders(state->header_path);
            payload->content = readCacheFile(state->path);
            if(payload->content.empty())
                return false;
        }
    }
    if(!cache_is_fresh)
        return false;
    if(!reserved_payload)
        payload->failure = AsyncFetchFailure::Capacity;
    payload->response_headers_touched = true;
    payload->status_code = payload->content.empty() ? 0 : 200;
    publishAsyncOwnedCachePayload(state, std::move(payload));
    return true;
}

void commitOrServeStaleAsyncOwnedCache(
    const std::shared_ptr<AsyncOwnedCacheFetch> &state,
    const std::shared_ptr<CacheFetchPayload> &payload)
{
    if(state->operation->workCancellationToken().reason() ==
       RequestCancellationReason::NoConsumers)
    {
        payload->releasePayloadBytes();
        std::string().swap(payload->content);
        std::string().swap(payload->response_headers);
        payload->status_code = 0;
        payload->failure = AsyncFetchFailure::Cancelled;
        return;
    }
    if(payload->status_code == 200 &&
       payload->failure == AsyncFetchFailure::None)
    {
        if(state->admission_cold_operation &&
           state->gated_cache_persistence &&
           !state->operation->asyncCachePersistenceRequested())
            return;
        {
            const CacheUpdateResult cache_update = updateCacheFiles(
                state->path, state->header_path, payload->content,
                payload->response_headers);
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
        return;
    }

    if(!state->serve_cache_on_fetch_fail)
        return;
    std::string stale_content;
    std::string stale_headers;
    const int original_status = payload->status_code;
    const AsyncFetchFailure original_failure = payload->failure;
    {
        std::shared_lock lock(cache_files_mutex);
        struct stat body_information {};
        struct stat header_information {};
        if(stat(state->path.c_str(), &body_information) != 0 ||
           body_information.st_size <= 0)
            return;
        const uint64_t body_bytes =
            static_cast<uint64_t>(body_information.st_size);
        const uint64_t header_bytes =
            stat(state->header_path.c_str(), &header_information) == 0 &&
                    header_information.st_size > 0
                ? static_cast<uint64_t>(header_information.st_size)
                : 0;
        const uint64_t reserved =
            body_bytes > UINT64_MAX - header_bytes
                ? UINT64_MAX : body_bytes + header_bytes;
        payload->releasePayloadBytes();
        std::string().swap(payload->content);
        std::string().swap(payload->response_headers);
        if(!payload->reservePayloadBytes(reserved))
        {
            std::string().swap(payload->content);
            std::string().swap(payload->response_headers);
            payload->status_code = 0;
            payload->failure = AsyncFetchFailure::Capacity;
            return;
        }
        stale_content = readCacheFile(state->path);
        stale_headers = readCachedResponseHeaders(state->header_path);
    }
    if(stale_content.empty())
    {
        payload->releasePayloadBytes();
        payload->status_code = original_status;
        payload->failure = original_failure;
        return;
    }
    payload->content = std::move(stale_content);
    payload->response_headers = std::move(stale_headers);
    payload->response_headers_touched = true;
    payload->status_code = 200;
    payload->failure = AsyncFetchFailure::None;
}

void submitAsyncOwnedCacheFinalize(
    const std::shared_ptr<AsyncOwnedCacheFetch> &state,
    SharedAsyncFetchResult result)
{
    const uint64_t bytes = result
                               ? static_cast<uint64_t>(result->content.size()) +
                                     result->response_headers.size()
                               : 0;
    (void)submitOwnedWebGetContinuation(
        RequestCostClass::Low, bytes,
        state->operation->workDeadline(),
        state->operation->workCancellationToken(),
        [state, result = std::move(result)]() mutable {
            ScopedSettingsView settings_view(state->settings);
            auto payload = std::make_shared<CacheFetchPayload>();
            if(result)
            {
                payload->status_code = result->status_code;
                payload->failure = result->failure;
                payload->content = std::move(result->content);
                payload->response_headers =
                    std::move(result->response_headers);
                payload->response_headers_touched = true;
                payload->adoptPayloadBytes(
                    std::move(result->retained_bytes));
            }
            else
                payload->failure = AsyncFetchFailure::Transport;
            commitOrServeStaleAsyncOwnedCache(state, payload);
            publishAsyncOwnedCachePayload(state, std::move(payload));
        },
        [state](SchedulerSubmitStatus status,
                std::exception_ptr error) noexcept {
            completeAsyncOwnedCacheContinuation(
                state, status, std::move(error));
        });
}

AsyncFetchRequest makeAsyncOwnedCacheRequest(
    const std::shared_ptr<AsyncOwnedCacheFetch> &state,
    std::string url)
{
    AsyncFetchRequest request;
    request.method = HTTP_GET;
    request.url = std::move(url);
    request.proxy = state->request.proxy;
    if(state->request.has_request_headers)
        request.request_headers = state->request.request_headers;
    request.capture_content = true;
    request.capture_response_headers = true;
    request.keep_resp_on_fail = false;
    request.context = state->request.context;
    request.deadline = state->operation->workDeadline();
    request.cancellation = state->operation->workCancellationToken();
    request.retain_result_bytes = true;
    request.public_fetch_restricted =
        isPublicFetchRestricted(request.context);
    return request;
}

void finishAsyncOwnedCacheNetwork(
    const std::shared_ptr<AsyncOwnedCacheFetch> &state,
    SharedAsyncFetchResult result) noexcept
{
    try
    {
        submitAsyncOwnedCacheFinalize(state, std::move(result));
    }
    catch(...)
    {
        publishAsyncOwnedCacheException(state, std::current_exception());
    }
}

void startAsyncOwnedCacheNetwork(
    const std::shared_ptr<AsyncOwnedCacheFetch> &state)
{
    AsyncFetchRequest request = makeAsyncOwnedCacheRequest(
        state, state->effective_url);
    multiEngine().submit(
        std::move(request), state->initial_route,
        state->allow_insecure_tls, state->max_download_size,
        [state](SharedAsyncFetchResult original) mutable noexcept {
            try
            {
                const CURLcode original_code = original
                    ? static_cast<CURLcode>(original->transport_code)
                    : CURLE_FAILED_INIT;
                const int original_status = original
                    ? original->status_code : 0;
                std::string fallback_url;
                if(original && original_status != 200 &&
                   !outbound_fetch_shutdown_requested.load(
                       std::memory_order_relaxed) &&
                   should_try_jsdelivr_fallback(original_code,
                                                 original_status) &&
                   build_jsdelivr_github_url(state->effective_url,
                                             fallback_url))
                {
                    writeLog(LOG_LEVEL_WARNING,
                             "GitHub Raw 获取失败，正在尝试 jsDelivr 回退源：" +
                                 summarizeUrlForLog(fallback_url));
                    ScopedSettingsView settings_view(state->settings);
                    const ResolvedProxyRoute fallback_route =
                        resolveProxyRoute(state->proxy_snapshot,
                                          fallback_url,
                                          state->request.context);
                    AsyncFetchRequest fallback_request =
                        makeAsyncOwnedCacheRequest(state, fallback_url);
                    if(fallback_request.public_fetch_restricted)
                        remove_origin_credentials(fallback_request.request_headers);
                    // The original body remains charged to retained_bytes (or
                    // its request context) while the fallback is in flight.
                    // Release the fetch reservation first so one sequential
                    // fallback cannot deadlock against its own full-size
                    // reservation.
                    original->fetch_memory.reset();
                    multiEngine().submit(
                        std::move(fallback_request), fallback_route,
                        state->allow_insecure_tls,
                        state->max_download_size,
                        [state, original = std::move(original)](
                            SharedAsyncFetchResult fallback) mutable noexcept {
                            if(fallback &&
                               fallback->transport_code == CURLE_OK &&
                               fallback->status_code == 200)
                            {
                                writeLog(LOG_LEVEL_INFO,
                                         "GitHub Raw 已通过 jsDelivr 回退源获取成功。" );
                                finishAsyncOwnedCacheNetwork(
                                    state, std::move(fallback));
                            }
                            else
                            {
                                writeLog(LOG_LEVEL_WARNING,
                                         "GitHub Raw 通过 jsDelivr 回退源获取失败。" );
                                finishAsyncOwnedCacheNetwork(
                                    state, std::move(original));
                            }
                        });
                    return;
                }
                finishAsyncOwnedCacheNetwork(state, std::move(original));
            }
            catch(...)
            {
                publishAsyncOwnedCacheException(
                    state, std::current_exception());
            }
        });
}

void startAsyncOwnedCacheOwner(
    const std::shared_ptr<AsyncOwnedCacheFetch> &state) noexcept
{
    try
    {
        (void)submitOwnedWebGetContinuation(
            RequestCostClass::Low, 0,
            state->operation->workDeadline(),
            state->operation->workCancellationToken(),
            [state] {
                ScopedSettingsView settings_view(state->settings);
                md("cache");
                if(!loadFreshAsyncOwnedCache(state))
                    startAsyncOwnedCacheNetwork(state);
            },
            [state](SchedulerSubmitStatus status,
                    std::exception_ptr error) noexcept {
                completeAsyncOwnedCacheContinuation(
                    state, status, std::move(error));
            });
    }
    catch(...)
    {
        publishAsyncOwnedCacheException(state, std::current_exception());
    }
}

struct AsyncOwnedDirectFetch
{
    OwnedWebGetRequest request;
    SettingsSnapshot settings;
    std::shared_ptr<OwnedWebGetAsyncConsumer> consumer;
    std::string effective_url;
    ResolvedProxyPolicy proxy_snapshot;
    ResolvedProxyRoute initial_route;
    bool allow_insecure_tls = false;
    long max_download_size = 0;
};

AsyncFetchRequest makeAsyncOwnedDirectRequest(
    const std::shared_ptr<AsyncOwnedDirectFetch> &state,
    std::string url)
{
    AsyncFetchRequest request;
    request.method = HTTP_GET;
    request.url = std::move(url);
    request.proxy = state->request.proxy;
    if(state->request.has_request_headers)
        request.request_headers = state->request.request_headers;
    request.capture_content = true;
    request.capture_response_headers =
        state->request.capture_response_headers;
    request.keep_resp_on_fail = false;
    request.context = state->request.context;
    request.deadline = state->consumer->context->deadline();
    request.cancellation =
        state->consumer->context->cancellationToken();
    request.request_context = state->consumer->context;
    request.retain_result_bytes = true;
    request.public_fetch_restricted =
        isPublicFetchRestricted(request.context);
    return request;
}

void completeAsyncOwnedDirectFetch(
    const std::shared_ptr<AsyncOwnedDirectFetch> &state,
    SharedAsyncFetchResult result) noexcept
{
    try
    {
        auto payload = std::make_shared<OwnedWebGetAsyncPayload>();
        if(result)
        {
            payload->status_code = result->status_code;
            payload->failure = result->failure;
            payload->content = std::move(result->content);
            payload->response_headers =
                std::move(result->response_headers);
            payload->response_headers_touched =
                state->request.capture_response_headers;
            payload->retained_bytes =
                std::move(result->retained_bytes);
        }
        else
            payload->failure = AsyncFetchFailure::Transport;
        completeOwnedWebGetAsyncConsumer(
            state->consumer,
            {std::static_pointer_cast<const OwnedWebGetAsyncPayload>(payload),
             payload->failure, RequestCancellationReason::None});
    }
    catch(...)
    {
        completeOwnedWebGetAsyncConsumer(
            state->consumer,
            {{}, AsyncFetchFailure::Capacity,
             RequestCancellationReason::None});
    }
}

void startAsyncOwnedDirectFetch(
    const std::shared_ptr<AsyncOwnedDirectFetch> &state, std::string dns_host)
{
    AsyncFetchRequest request = makeAsyncOwnedDirectRequest(
        state, state->effective_url);
    if(!dns_host.empty()) request.deadline = networkFetchDeadline(request.deadline);
    multiEngine().submit(
        std::move(request), state->initial_route,
        state->allow_insecure_tls, state->max_download_size,
        [state](SharedAsyncFetchResult original) mutable noexcept {
            try
            {
                const CURLcode original_code = original
                    ? static_cast<CURLcode>(original->transport_code)
                    : CURLE_FAILED_INIT;
                const int original_status = original
                    ? original->status_code : 0;
                std::string fallback_url;
                if(original && original_status != 200 &&
                   !outbound_fetch_shutdown_requested.load(
                       std::memory_order_relaxed) &&
                   should_try_jsdelivr_fallback(original_code,
                                                 original_status) &&
                   build_jsdelivr_github_url(state->effective_url,
                                             fallback_url))
                {
                    ScopedSettingsView settings_view(state->settings);
                    const ResolvedProxyRoute fallback_route =
                        resolveProxyRoute(state->proxy_snapshot,
                                          fallback_url,
                                          state->request.context);
                    AsyncFetchRequest fallback_request =
                        makeAsyncOwnedDirectRequest(state, fallback_url);
                    if(fallback_request.public_fetch_restricted)
                        remove_origin_credentials(fallback_request.request_headers);
                    original->fetch_memory.reset();
                    multiEngine().submit(
                        std::move(fallback_request), fallback_route,
                        state->allow_insecure_tls,
                        state->max_download_size,
                        [state, original = std::move(original)](
                            SharedAsyncFetchResult fallback) mutable noexcept {
                            if(fallback &&
                               fallback->transport_code == CURLE_OK &&
                               fallback->status_code == 200)
                                completeAsyncOwnedDirectFetch(
                                    state, std::move(fallback));
                            else
                                completeAsyncOwnedDirectFetch(
                                    state, std::move(original));
                        });
                    return;
                }
                completeAsyncOwnedDirectFetch(state, std::move(original));
            }
            catch(...)
            {
                completeOwnedWebGetAsyncConsumer(
                    state->consumer,
                    {{}, AsyncFetchFailure::Transport,
                     RequestCancellationReason::None});
            }
        }, std::move(dns_host));
}
} // namespace

static void startOwnedFetch(OwnedWebGetRequest request, const SettingsSnapshot &settings_snapshot,
                               const std::shared_ptr<OwnedWebGetAsyncConsumer> &consumer, CURLcode policy,
                               std::string dns_host = {})
{
    if(consumer->completion_claimed.load(std::memory_order_acquire))
        return;
    try
    {
    if(policy != CURLE_OK)
    {
        auto payload = std::make_shared<OwnedWebGetAsyncPayload>();
        payload->status_code = policy == CURLE_REMOTE_ACCESS_DENIED ? 403 : 0;
        payload->failure = dnsCheckFailure(policy, consumer->context->cancellationToken());
        completeOwnedWebGetAsyncConsumer(consumer, {payload, payload->failure, RequestCancellationReason::None});
        return;
    }

    const CocrSourceResolution source = resolveCocrSourceUrl(
        request.url,
        settings_snapshot->customOpenClashRulesSourceSwitch);
    request.url = source.effective_url;
    request.retention = OwnedWebGetRequest::RetentionPolicy::Result;
    // An uncached transfer uses its own consumer's deadline and cancellation.
    // Cacheable transfers can share work across consumers.
    if(!startsWith(request.url, "data:") && request.cache_ttl == 0)
    {
        try
        {
            auto state = std::make_shared<AsyncOwnedDirectFetch>();
            state->request = std::move(request);
            state->settings = settings_snapshot;
            state->consumer = consumer;
            state->effective_url = state->request.url;
            state->proxy_snapshot = state->request.proxy.snapshot();
            state->initial_route = resolveProxyRoute(
                state->proxy_snapshot, state->effective_url,
                state->request.context);
            state->allow_insecure_tls =
                settings_snapshot->allowInsecureTls;
            state->max_download_size =
                settings_snapshot->maxAllowedDownloadSize;
            startAsyncOwnedDirectFetch(state, std::move(dns_host));
        }
        catch(...)
        {
            completeOwnedWebGetAsyncConsumer(
                consumer, {{}, AsyncFetchFailure::Transport,
                           RequestCancellationReason::None});
        }
        return;
    }
    if(!startsWith(request.url, "data:"))
    {
        std::shared_ptr<CacheFetchOperation> operation;
        CacheFetchRegistryKey registry_key;
        bool owner = false;
        bool operation_attached = false;
        try
        {
            const auto work_deadline = consumer->context->deadline();
            const ResolvedProxyPolicy proxy_snapshot =
                request.proxy.snapshot();
            const ResolvedProxyRoute initial_route = resolveProxyRoute(
                proxy_snapshot, request.url, request.context);
            const std::string legacy_cache_key = build_cache_key(
                request.url, initial_route,
                request.has_request_headers ? &request.request_headers : nullptr,
                isPublicFetchRestricted(request.context));
            std::string registry_identity = build_async_cache_identity(request, request.url, initial_route);
            // Different original hosts can be rewritten to the same download URL.
            if(source.rewritten && !dns_host.empty())
                registry_identity += "\npublic-dns:" + dns_host;
            const std::string disk_identity =
                build_async_disk_cache_identity(request, request.url,
                                                initial_route);
            const std::string cache_key = getMD5(
                "owned-async-cache:" + disk_identity +
                ":legacy:" + legacy_cache_key);
            const std::string async_cache_path = "cache/" + cache_key;
            const bool admission_cold_operation =
                subscriptionCacheAdmissionEnabled() &&
                !fileExist(async_cache_path);
            const bool gated_cache_persistence =
                admission_cold_operation &&
                request.high_cardinality_cache_admission;
            const bool request_cache_persistence =
                gated_cache_persistence
                    ? subscriptionCacheDoorkeeper().admit(
                          legacy_cache_key, request.cache_ttl)
                    : admission_cold_operation;
            registry_key = CacheFetchRegistryKey{
                registry_identity,
                CacheFetchOwnerKind::Async};
            CacheFetchOperation::AttachResult attach_result =
                CacheFetchOperation::AttachResult::Abandoned;
            for(;;)
            {
                {
                    std::lock_guard<std::mutex> lock(cache_fetch_mutex);
                    const auto iter = cache_fetches.find(registry_key);
                    if(iter == cache_fetches.end())
                    {
                        operation = std::make_shared<CacheFetchOperation>(
                            work_deadline);
                        cache_fetches.emplace(registry_key, operation);
                        owner = true;
                    }
                    else
                    {
                        operation = iter->second;
                        owner = false;
                    }
                }
                // The operation can become unusable after the registry lookup.
                // Reuse a completed result only when this request has no DNS
                // check pending.
                attach_result = operation->attachConsumer();
                if(attach_result != CacheFetchOperation::AttachResult::Abandoned &&
                   attach_result != CacheFetchOperation::AttachResult::Retired &&
                   (attach_result != CacheFetchOperation::AttachResult::Completed || dns_host.empty()))
                    break;
                std::lock_guard<std::mutex> lock(cache_fetch_mutex);
                const auto iter = cache_fetches.find(registry_key);
                if(iter != cache_fetches.end() &&
                   iter->second == operation)
                    cache_fetches.erase(iter);
            }

            operation_attached =
                attach_result ==
                CacheFetchOperation::AttachResult::Attached;
            if(!attachOwnedWebGetAsyncConsumer(
                   consumer, operation, operation_attached))
            {
                if(operation_attached)
                    operation->releaseConsumer();
                if(owner)
                {
                    std::exception_ptr error;
                    try
                    {
                        error = std::make_exception_ptr(std::runtime_error(
                            "async owned cache owner cancelled before start"));
                    }
                    catch(...)
                    {
                        error = std::current_exception();
                    }
                    (void)operation->publishException(std::move(error));
                    eraseAsyncOwnedCacheFetch(registry_key, operation);
                }
                return;
            }
            operation->requestAsyncCachePersistence(
                request_cache_persistence);
            // The consumer subscription owns the operation attachment now.
            operation_attached = false;

            const uint64_t subscription_id = operation->subscribe(
                [consumer](SharedCacheFetchPayload payload,
                           std::exception_ptr error) mutable {
                    if(error || !payload)
                    {
                        completeOwnedWebGetAsyncConsumer(
                            consumer,
                            {{}, AsyncFetchFailure::Transport,
                             RequestCancellationReason::None});
                        return;
                    }
                    completeOwnedWebGetAsyncConsumer(
                        consumer,
                        {std::static_pointer_cast<
                             const OwnedWebGetAsyncPayload>(payload),
                         payload->failure,
                         RequestCancellationReason::None});
                });
            setOwnedWebGetAsyncSubscription(
                consumer, operation, subscription_id);

            if(owner)
            {
                auto state = std::make_shared<AsyncOwnedCacheFetch>();
                state->request = std::move(request);
                state->settings = settings_snapshot;
                state->effective_url = state->request.url;
                state->proxy_snapshot = proxy_snapshot;
                state->initial_route = initial_route;
                state->allow_insecure_tls =
                    settings_snapshot->allowInsecureTls;
                state->max_download_size =
                    settings_snapshot->maxAllowedDownloadSize;
                state->serve_cache_on_fetch_fail =
                    settings_snapshot->serveCacheOnFetchFail;
                state->path = async_cache_path;
                state->header_path = state->path + "_header";
                state->admission_cold_operation =
                    admission_cold_operation;
                state->gated_cache_persistence =
                    gated_cache_persistence;
                state->registry_key = registry_key;
                state->operation = operation;
                if(dns_host.empty()) {
                    startAsyncOwnedCacheOwner(state);
                } else {
                    // Use the shared operation's token so one consumer leaving
                    // does not stop DNS while other consumers are still attached.
                    const auto token = state->operation->workCancellationToken();
                    publicDnsResolver().check(std::move(dns_host), networkFetchDeadline(work_deadline), token,
                        [state, token](CURLcode code) {
                            if(code == CURLE_OK) return startAsyncOwnedCacheOwner(state);
                            publishAsyncOwnedCacheFailure(state, dnsCheckFailure(code, token),
                                                          code == CURLE_REMOTE_ACCESS_DENIED ? 403 : 0);
                        });
                }
            }
        }
        catch(...)
        {
            const std::exception_ptr error = std::current_exception();
            if(operation_attached && operation)
            {
                operation->releaseConsumer();
                operation_attached = false;
            }
            if(owner && operation)
            {
                (void)operation->publishException(error);
                eraseAsyncOwnedCacheFetch(registry_key, operation);
            }
            completeOwnedWebGetAsyncConsumer(
                consumer, {{}, owner ? AsyncFetchFailure::Transport
                                     : AsyncFetchFailure::Capacity,
                           RequestCancellationReason::None});
        }
        return;
    }

    try
    {
        ScopedSettingsView settings_view(settings_snapshot);
        ScopedRequestContext no_request_context(
            std::shared_ptr<RequestContext>{});
        OwnedWebGetResult result = webGetOwned(std::move(request));
        auto payload = std::make_shared<OwnedWebGetAsyncPayload>();
        payload->status_code = result.status_code;
        payload->failure = result.failure;
        payload->content = std::move(result.content);
        payload->response_headers = std::move(result.response_headers);
        payload->response_headers_touched = result.response_headers_touched;
        payload->retained_bytes = std::move(result.retained_bytes);
        completeOwnedWebGetAsyncConsumer(
            consumer,
            {std::static_pointer_cast<const OwnedWebGetAsyncPayload>(payload),
             payload->failure, RequestCancellationReason::None});
    }
    catch(...)
    {
        completeOwnedWebGetAsyncConsumer(
            consumer, {{}, AsyncFetchFailure::Capacity,
                       RequestCancellationReason::None});
    }
    }
    catch(...)
    {
        completeOwnedWebGetAsyncConsumer(
            consumer, {{}, AsyncFetchFailure::Capacity,
                       RequestCancellationReason::None});
    }
}

void webGetOwnedAsync(OwnedWebGetRequest request,
                      std::shared_ptr<RequestContext> consumer_context,
                      OwnedWebGetAsyncCompletion completion)
{
    std::shared_ptr<OwnedWebGetAsyncConsumer> consumer;
    SettingsSnapshot settings_snapshot;
    try
    {
        consumer = std::make_shared<OwnedWebGetAsyncConsumer>();
    }
    catch(...)
    {
        if(completion)
        {
            try
            {
                completion({{}, AsyncFetchFailure::Capacity,
                            RequestCancellationReason::None});
            }
            catch(...)
            {
            }
        }
        return;
    }
    consumer->context = std::move(consumer_context);
    consumer->completion = std::move(completion);
    if(!consumer->context)
    {
        completeOwnedWebGetAsyncConsumer(
            consumer, {{}, AsyncFetchFailure::Capacity,
                       RequestCancellationReason::None});
        return;
    }
    settings_snapshot = captureEffectiveSettingsSnapshot();
    if(!settings_snapshot)
    {
        completeOwnedWebGetAsyncConsumer(
            consumer, {{}, AsyncFetchFailure::Capacity,
                       RequestCancellationReason::None});
        return;
    }
    try
    {
        registerOwnedWebGetAsyncCancellation(consumer);
    }
    catch(...)
    {
        completeOwnedWebGetAsyncConsumer(
            consumer, {{}, AsyncFetchFailure::Capacity,
                       RequestCancellationReason::None});
        return;
    }
    if(consumer->completion_claimed.load(std::memory_order_acquire))
        return;
    if(consumer->context->deadline() !=
           RequestContext::Clock::time_point::max() &&
       RequestContext::Clock::now() >= consumer->context->deadline())
    {
        consumer->context->requestCancellation(
            RequestCancellationReason::Deadline);
        return;
    }

    std::string host;
    if(!inspectFetchUrl(request.url, request.context, host))
        return startOwnedFetch(std::move(request), settings_snapshot, consumer, CURLE_REMOTE_ACCESS_DENIED);
    return startOwnedFetch(std::move(request), settings_snapshot, consumer, CURLE_OK, std::move(host));
}

namespace
{
struct OwnedWebGetContinuationRuntime
{
    std::mutex mutex;
    std::condition_variable condition;
    OwnedWebGetContinuationBudget budget;
    bool initialized = false;
    bool stopping = false;
    bool joining = false;
    bool joined = false;
    std::atomic<uint64_t> completion_exception_total{0};
};

OwnedWebGetContinuationRuntime owned_webget_continuations;

struct OwnedWebGetContinuationCompletionState
{
    explicit OwnedWebGetContinuationCompletionState(
        OwnedWebGetContinuationCompletion callback)
        : completion(std::move(callback)) {}

    OwnedWebGetContinuationCompletion completion;
    std::atomic<bool> completed{false};
};

constexpr uint64_t kOwnedWebGetContinuationMetadataBytes = 256;

std::exception_ptr continuationStatusError(
    SchedulerSubmitStatus status) noexcept
{
    try
    {
        return std::make_exception_ptr(SchedulerSubmitError(status));
    }
    catch(...)
    {
        return std::current_exception();
    }
}

void completeOwnedWebGetContinuation(
    const std::shared_ptr<OwnedWebGetContinuationCompletionState> &state,
    SchedulerSubmitStatus status, std::exception_ptr error) noexcept
{
    if(!state || state->completed.exchange(true, std::memory_order_acq_rel) ||
       !state->completion)
        return;
    try
    {
        state->completion(status, std::move(error));
    }
    catch(...)
    {
        owned_webget_continuations.completion_exception_total.fetch_add(
            1, std::memory_order_relaxed);
    }
}
} // namespace

bool publishOwnedWebGetContinuationRuntime(
    OwnedWebGetContinuationBudget budget) noexcept
{
    if(budget.workers == 0 || budget.max_entries == 0 ||
       budget.max_bytes < kOwnedWebGetContinuationMetadataBytes ||
       !globalComputeExecutor())
        return false;
    std::lock_guard<std::mutex> lock(owned_webget_continuations.mutex);
    if(owned_webget_continuations.initialized ||
       owned_webget_continuations.stopping ||
       owned_webget_continuations.joining ||
       owned_webget_continuations.joined)
        return false;
    owned_webget_continuations.budget = budget;
    owned_webget_continuations.initialized = true;
    return true;
}

bool resetOwnedWebGetContinuationRuntime() noexcept
{
    std::lock_guard<std::mutex> lock(owned_webget_continuations.mutex);
    if(owned_webget_continuations.initialized &&
       !owned_webget_continuations.joined)
        return false;
    owned_webget_continuations.budget = {};
    owned_webget_continuations.initialized = false;
    owned_webget_continuations.stopping = false;
    owned_webget_continuations.joining = false;
    owned_webget_continuations.joined = false;
    owned_webget_continuations.completion_exception_total.store(
        0, std::memory_order_relaxed);
    return true;
}

SchedulerSubmitStatus submitOwnedWebGetContinuation(
    RequestCostClass cost, uint64_t bytes,
    std::chrono::steady_clock::time_point deadline,
    RequestCancellationToken cancellation,
    OwnedWebGetContinuation continuation,
    OwnedWebGetContinuationCompletion completion)
{
    std::shared_ptr<OwnedWebGetContinuationCompletionState> completion_state;
    try
    {
        completion_state =
            std::make_shared<OwnedWebGetContinuationCompletionState>(
                std::move(completion));
    }
    catch(...)
    {
        const std::exception_ptr error = std::current_exception();
        if(completion)
        {
            try
            {
                completion(SchedulerSubmitStatus::Stopping, error);
            }
            catch(...)
            {
                owned_webget_continuations.completion_exception_total.fetch_add(
                    1, std::memory_order_relaxed);
            }
        }
        return SchedulerSubmitStatus::Stopping;
    }
    bool available = false;
    {
        std::lock_guard<std::mutex> lock(owned_webget_continuations.mutex);
        available = owned_webget_continuations.initialized &&
                    !owned_webget_continuations.stopping;
    }
    ComputeExecutor *executor =
        available ? globalComputeExecutor() : nullptr;
    if(!executor)
    {
        completeOwnedWebGetContinuation(
            completion_state, SchedulerSubmitStatus::Stopping,
            continuationStatusError(SchedulerSubmitStatus::Stopping));
        return SchedulerSubmitStatus::Stopping;
    }
    const uint64_t charged_bytes =
        bytes > UINT64_MAX - kOwnedWebGetContinuationMetadataBytes
            ? UINT64_MAX
            : bytes + kOwnedWebGetContinuationMetadataBytes;
    try
    {
        ComputeTaskOptions options;
        options.cost = cost;
        options.bytes = charged_bytes;
        options.deadline = deadline;
        options.cancellation = std::move(cancellation);
        return executor->submitContinuation(
            std::move(options), std::move(continuation),
            [completion_state](SchedulerSubmitStatus status,
                               std::exception_ptr error) mutable {
                completeOwnedWebGetContinuation(
                    completion_state, status, std::move(error));
            });
    }
    catch(...)
    {
        completeOwnedWebGetContinuation(
            completion_state, SchedulerSubmitStatus::Stopping,
            std::current_exception());
        return SchedulerSubmitStatus::Stopping;
    }
}

OwnedWebGetContinuationRuntimeSnapshot
ownedWebGetContinuationRuntimeSnapshot()
{
    OwnedWebGetContinuationBudget budget;
    bool initialized = false;
    bool stopping = false;
    bool joining = false;
    bool joined = false;
    uint64_t completion_exception_total = 0;
    {
        std::lock_guard<std::mutex> lock(
            owned_webget_continuations.mutex);
        initialized = owned_webget_continuations.initialized;
        stopping = owned_webget_continuations.stopping;
        joining = owned_webget_continuations.joining;
        joined = owned_webget_continuations.joined;
        budget = owned_webget_continuations.budget;
        completion_exception_total =
            owned_webget_continuations.completion_exception_total.load(
                std::memory_order_relaxed);
    }
    if(!initialized)
        return {false,
                stopping,
                joining,
                joined,
                0,
                0,
                0,
                completion_exception_total,
                0,
                0,
                {}};
    const ComputeExecutorSnapshot compute =
        globalComputeExecutorSnapshot();
    WorkloadSchedulerSnapshot scheduler;
    scheduler.queued_entries = compute.queued_entries;
    scheduler.queued_bytes = compute.queued_bytes;
    scheduler.active = compute.active_workers;
    scheduler.accepted = compute.accepted_total;
    scheduler.rejected = compute.rejected_total;
    scheduler.cancelled = compute.cancelled_total;
    scheduler.oldest_queued_age_ms = compute.oldest_queue_age_ms;
    return {
        true,
        stopping,
        joining,
        joined,
        budget.workers,
        budget.max_entries,
        budget.max_bytes,
        completion_exception_total,
        compute.deadline_total,
        compute.shutdown_total,
        scheduler};
}

void requestOwnedWebGetContinuationShutdown() noexcept
{
    {
        std::lock_guard<std::mutex> lock(owned_webget_continuations.mutex);
        owned_webget_continuations.stopping = true;
    }
}

bool joinOwnedWebGetContinuationRuntime(bool shutdown_compute) noexcept
{
    ComputeExecutor *executor = globalComputeExecutor();
    {
        std::unique_lock<std::mutex> lock(owned_webget_continuations.mutex);
        if(executor && executor->isCurrentWorkerThread())
        {
            owned_webget_continuations.stopping = true;
            lock.unlock();
            if(shutdown_compute)
                requestGlobalComputeExecutorShutdown(true);
            return false;
        }
        while(owned_webget_continuations.joining &&
              !owned_webget_continuations.joined)
            owned_webget_continuations.condition.wait(lock);
        if(owned_webget_continuations.joined)
            return true;
        owned_webget_continuations.stopping = true;
        if(!owned_webget_continuations.initialized || !executor)
        {
            owned_webget_continuations.joined = true;
            owned_webget_continuations.condition.notify_all();
            return true;
        }
        owned_webget_continuations.joining = true;
    }
    bool joined = true;
    if(shutdown_compute)
    {
        requestGlobalComputeExecutorShutdown(true);
        joined = joinGlobalComputeExecutor();
    }
    {
        std::lock_guard<std::mutex> lock(owned_webget_continuations.mutex);
        owned_webget_continuations.joining = false;
        owned_webget_continuations.joined = joined;
    }
    owned_webget_continuations.condition.notify_all();
    return joined;
}

std::string webGet(const std::string &url, const ProxyPolicy &proxy,
                   unsigned int cache_ttl, std::string *response_headers,
                   string_icase_map *request_headers, FetchContext context)
{
    OwnedWebGetRequest request;
    request.url = url;
    request.proxy = proxy;
    request.cache_ttl = cache_ttl;
    request.capture_response_headers = response_headers != nullptr;
    if(response_headers)
        request.initial_response_headers = *response_headers;
    request.has_request_headers = request_headers != nullptr;
    if(request_headers)
        request.request_headers = *request_headers;
    request.context = context;
    request.high_cardinality_cache_admission =
        context == FetchContext::PublicRequest &&
        response_headers != nullptr && request_headers != nullptr;
    OwnedWebGetResult result = webGetOwned(std::move(request));
    if(response_headers && result.response_headers_touched)
        *response_headers = std::move(result.response_headers);
    return std::move(result.content);
}

int webPost(const std::string &url, const std::string &data, const ProxyPolicy &proxy, const string_icase_map &request_headers, std::string *retData)
{
    int return_code = 0;
    FetchArgument argument {HTTP_POST, url, proxy, &data, &request_headers, nullptr, 0, true};
    FetchResult fetch_res {&return_code, retData, nullptr, nullptr};
    return webGet(argument, fetch_res);
}

int webPatch(const std::string &url, const std::string &data, const ProxyPolicy &proxy, const string_icase_map &request_headers, std::string *retData)
{
    int return_code = 0;
    FetchArgument argument {HTTP_PATCH, url, proxy, &data, &request_headers, nullptr, 0, true};
    FetchResult fetch_res {&return_code, retData, nullptr, nullptr};
    return webGet(argument, fetch_res);
}

int webGet(const FetchArgument& argument, FetchResult &result)
{
    RequestStageTimer fetch_timer(RequestStage::Fetch);
    std::string dns_host;
    if (!inspectFetchUrl(argument.url, argument.context, dns_host)) {
        *result.status_code = 403;
        if (result.content)
            result.content->clear();
        return *result.status_code;
    }
    CocrSourceResolution source =
        argument.method == HTTP_GET
            ? resolveCocrSourceUrl(
                  argument.url,
                  effectiveSettings().customOpenClashRulesSourceSwitch)
            : CocrSourceResolution{argument.url, false};
    if (startsWith(source.effective_url, "data:")) {
        if (result.content)
            *result.content = dataGet(source.effective_url);
        *result.status_code =
            result.content && !result.content->empty() ? 200 : 400;
        return *result.status_code;
    }
    if (!source.rewritten)
        return executeNetworkFetch(argument, result, std::move(dns_host));

    if(shouldLog(LOG_LEVEL_VERBOSE))
        writeLog(LOG_LEVEL_VERBOSE, "COCR 服务端取源切换：" +
                        summarizeUrlForLog(argument.url) + " -> " +
                        summarizeUrlForLog(source.effective_url) + "。");
    FetchArgument effective_argument {
        argument.method, source.effective_url, argument.proxy,
        argument.post_data, argument.request_headers, argument.cookies,
        argument.cache_ttl, argument.keep_resp_on_fail, argument.context,
        argument.deadline, argument.cancellation};
    return executeNetworkFetch(effective_argument, result, std::move(dns_host));
}
