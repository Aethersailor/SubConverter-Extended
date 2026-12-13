#include "handler/webget.h"

#include <atomic>
#include <ctime>
#include <shared_mutex>
#include <sys/stat.h>

#include "handler/cache_storage.h"
#include "handler/cocr_source_url.h"
#include "handler/fetch_cache.h"
#include "handler/fetch_network.h"
#include "handler/fetch_policy.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "utils/cooperative_cpu.h"
#include "utils/defer.h"
#include "utils/file.h"
#include "utils/logger.h"
#include "utils/redact.h"

namespace
{
using namespace fetch;

class CacheFetchConsumerGuard
{
public:
    CacheFetchConsumerGuard(std::shared_ptr<CacheFetchOperation> operation,
                            bool attached)
        : operation_(std::move(operation)), attached_(attached) {}
    ~CacheFetchConsumerGuard() { release(); }

    void release() noexcept
    {
        if(attached_.exchange(false))
            operation_->releaseConsumer();
    }

private:
    std::shared_ptr<CacheFetchOperation> operation_;
    std::atomic<bool> attached_;
};

std::string resolveSource(const std::string &url)
{
    auto source = resolveCocrSourceUrl(url, effectiveSettings().customOpenClashRulesSourceSwitch);
    if(source.rewritten && shouldLog(LOG_LEVEL_VERBOSE))
        writeLog(LOG_LEVEL_VERBOSE, "COCR 服务端取源切换：" +
                     summarizeUrlForLog(url) + " -> " +
                     summarizeUrlForLog(source.effective_url) + "。");
    return std::move(source.effective_url);
}

class OwnedWebGetState
{
public:
    explicit OwnedWebGetState(OwnedWebGetRequest request)
        : request_(std::move(request)), request_context_(captureCurrentRequestContext())
    {
        if(request_context_)
        {
            network_deadline_ = request_context_->deadline();
            cancellation_ = request_context_->cancellationToken();
        }
        if(request_.capture_response_headers)
            result_.response_headers = request_.initial_response_headers;
    }

    OwnedWebGetResult runSync()
    {
        RequestStageTimer fetch_timer(RequestStage::Fetch);
        if(!inspectFetchUrl(request_.url, request_.context, dns_host_))
            return std::move(result_);
        if(!dns_host_.empty())
        {
            network_deadline_ = networkFetchDeadline(network_deadline_);
            if(request_.cache_ttl)
                pending_dns_ = beginPublicDns(std::move(dns_host_), network_deadline_, cancellation_);
        }
        request_.url = resolveSource(request_.url);
        if(startsWith(request_.url, "data:"))
        {
            result_.content = dataGet(request_.url);
            retainBytes(result_.content.size());
            result_.status_code = result_.content.empty() ? 400 : 200;
            return std::move(result_);
        }

        proxy_snapshot_ = request_.proxy.snapshot();
        initial_route_ = resolveProxyRoute(proxy_snapshot_, request_.url, request_.context);
        if(request_.cache_ttl)
            executeCached();
        else
            executeNetwork();
        return std::move(result_);
    }

private:
    const string_icase_map *requestHeaders() const noexcept
    {
        return request_.has_request_headers ? &request_.request_headers : nullptr;
    }

    FetchArgument fetchArgument(RequestCancellationToken cancellation) const
    {
        return {HTTP_GET, request_.url, request_.proxy, nullptr, requestHeaders(),
                nullptr, request_.cache_ttl, false, request_.context,
                network_deadline_, std::move(cancellation)};
    }

    bool retainBytes(uint64_t bytes)
    {
        if(request_.retention == OwnedWebGetRequest::RetentionPolicy::CurrentRequest)
        {
            if(!request_context_ || request_context_->retainResponseBytes(bytes))
                return true;
            result_.content.clear();
        }
        else
        {
            if(result_.retained_bytes.retain(bytes))
                return true;
            std::string().swap(result_.content);
            std::string().swap(result_.response_headers);
            result_.response_headers_touched =
                request_.capture_response_headers;
            result_.retained_bytes.reset();
            result_.failure = AsyncFetchFailure::Capacity;
        }
        return false;
    }

    void executeNetwork()
    {
        const auto argument = fetchArgument(cancellation_);
        FetchResult output{&result_.status_code, &result_.content,
                           request_.capture_response_headers ? &result_.response_headers : nullptr};
        const bool retain_result = request_.retention == OwnedWebGetRequest::RetentionPolicy::Result;
        if(retain_result)
        {
            ScopedRequestContext no_request_context(std::shared_ptr<RequestContext>{});
            result_.failure = fetchWithFallback(argument, proxy_snapshot_, initial_route_,
                                                output, std::move(dns_host_));
            applyAsyncFetchFailure(request_context_, result_.failure, cancellation_);
        }
        else
            fetchWithFallback(argument, proxy_snapshot_, initial_route_, output, std::move(dns_host_));
        result_.response_headers_touched = request_.capture_response_headers &&
            result_.response_headers != request_.initial_response_headers;
        if(retain_result)
            retainBytes(result_.content.size() + result_.response_headers.size());
    }

    bool loadCached(const std::string &path, const std::string &header_path, bool fresh)
    {
        std::shared_lock lock(cache_files_mutex);
        auto content = readCacheFile(path);
        if(fresh && content.empty())
            return false;
        result_.retained_bytes.reset();
        result_.content = std::move(content);
        if(request_.capture_response_headers)
        {
            result_.response_headers = readCachedResponseHeaders(header_path);
            result_.response_headers_touched = true;
        }
        retainBytes(result_.content.size() + result_.response_headers.size());
        if(fresh)
            result_.status_code = result_.content.empty() ? 0 : 200;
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
                         "缓存过期：" + summarizeUrlForLog(request_.url) +
                             "，正在创建新缓存。");
            return false;
        }
        if(shouldLog(LOG_LEVEL_VERBOSE))
            writeLog(LOG_LEVEL_VERBOSE,
                     "缓存命中：" + summarizeUrlForLog(request_.url) +
                         "，使用本地缓存。");
        return loadCached(path, header_path, true);
    }

    void finalizeCached(const std::string &path,
                        const std::string &header_path,
                        const CacheFetchPayload &fetched, bool commit_cache)
    {
        if(fetched.succeeded())
        {
            if(commit_cache)
                storeCachePayload(path, header_path, fetched);
            return;
        }

        if(fileExist(path) && effectiveSettings().serveCacheOnFetchFail)
        {
            if(shouldLog(LOG_LEVEL_VERBOSE))
                writeLog(LOG_LEVEL_VERBOSE, "获取失败，返回缓存内容。");
            loadCached(path, header_path, false);
        }
        else if(shouldLog(LOG_LEVEL_VERBOSE))
            writeLog(LOG_LEVEL_VERBOSE,
                     "获取失败，且没有可用的本地缓存。");
    }

    void executeCached()
    {
        md("cache");
        const std::string cache_key = cacheKey(
            request_.url, initial_route_, requestHeaders(), isPublicFetchRestricted(request_.context));
        const std::string path = "cache/" + cache_key;
        const std::string header_path = path + "_header";
        if(pending_dns_)
        {
            const auto policy = awaitPublicDns(pending_dns_, network_deadline_, cancellation_);
            if(policy != CURLE_OK)
            {
                result_.failure = dnsCheckFailure(policy, cancellation_);
                applyAsyncFetchFailure(request_context_, result_.failure, cancellation_);
                return;
            }
        }
        if(loadFreshCache(path, header_path))
            return;
        if(shouldLog(LOG_LEVEL_VERBOSE) && !fileExist(path))
            writeLog(LOG_LEVEL_VERBOSE,
                     "缓存不存在：" + summarizeUrlForLog(request_.url) +
                         "，正在创建新缓存。");
        const auto admission = cacheAdmission(request_, cache_key, path);
        const CacheFetchRegistryKey registry_key{cache_key, CacheFetchOwnerKind::Sync};
        auto attachment = attachCacheFetch(registry_key, network_deadline_, false);
        const auto &operation = attachment.operation;
        defer(if(attachment.owner) eraseCacheFetch(registry_key, operation);)
        auto consumer = std::make_shared<CacheFetchConsumerGuard>(operation, attachment.attached);
        auto registration = cancellation_.registerCallback([consumer] { consumer->release(); });
        auto fetched = waitWithoutCpuPermit([&] {
            if(attachment.owner)
                fetchAndPublish(operation);
            return operation->wait(network_deadline_, cancellation_);
        });
        if(!fetched)
        {
            result_.failure = cancellation_.isCancellationRequested()
                                  ? AsyncFetchFailure::Cancelled
                                  : AsyncFetchFailure::Deadline;
            applyAsyncFetchFailure(request_context_, result_.failure, cancellation_);
            return;
        }
        applyAsyncFetchFailure(request_context_, fetched->failure, cancellation_);
        result_.status_code = fetched->status_code;
        result_.failure = fetched->failure;
        result_.content = fetched->content;
        if(request_.capture_response_headers)
        {
            result_.response_headers = fetched->response_headers;
            result_.response_headers_touched = true;
        }
        if(!retainBytes(result_.content.size() + result_.response_headers.size()))
            return;
        finalizeCached(path, header_path, *fetched,
                       operation->claimCachePersistence(admission.persist));
    }

    // Publish before reacquiring the caller's CPU permit. Its cancellation
    // must not turn a completed shared transfer into an error for followers.
    void fetchAndPublish(const std::shared_ptr<CacheFetchOperation> &operation)
    {
        try
        {
            auto fetched = std::make_shared<CacheFetchPayload>();
            // The first caller supplies the hard deadline, but only the
            // last departing consumer can cancel a shared download.
            FetchArgument argument = fetchArgument(
                operation->workCancellationToken());
            FetchResult fetch_result{
                &fetched->status_code, &fetched->content,
                &fetched->response_headers, nullptr};
            {
                ScopedRequestContext no_request_context(
                    std::shared_ptr<RequestContext>{});
                fetched->failure = fetchWithFallback(argument, proxy_snapshot_, initial_route_, fetch_result);
            }
            if(!fetched->retainPayloadBytes())
            {
                std::string().swap(fetched->content);
                std::string().swap(fetched->response_headers);
                fetched->status_code = 0;
                fetched->failure = AsyncFetchFailure::Capacity;
            }
            operation->publish(std::move(fetched));
        }
        catch(...)
        {
            operation->publishException(std::current_exception());
        }
    }

    OwnedWebGetRequest request_;
    OwnedWebGetResult result_;
    std::string dns_host_;
    std::shared_ptr<PublicDnsWait> pending_dns_;
    std::chrono::steady_clock::time_point network_deadline_ = std::chrono::steady_clock::time_point::max();
    std::shared_ptr<RequestContext> request_context_;
    RequestCancellationToken cancellation_;
    ResolvedProxyPolicy proxy_snapshot_;
    ResolvedProxyRoute initial_route_;
};

int upload(http_method method, const std::string &url, const std::string &data,
           const ProxyPolicy &proxy, const string_icase_map &headers, std::string *content)
{
    int status = 0;
    FetchArgument argument{method, url, proxy, &data, &headers, nullptr, 0, true};
    FetchResult result{&status, content};
    return webGet(argument, result);
}
} // namespace

OwnedWebGetResult webGetOwned(OwnedWebGetRequest request)
{
    return OwnedWebGetState(std::move(request)).runSync();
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

int webPost(const std::string &url, const std::string &data, const ProxyPolicy &proxy,
            const string_icase_map &request_headers, std::string *retData)
{
    return upload(HTTP_POST, url, data, proxy, request_headers, retData);
}

int webPatch(const std::string &url, const std::string &data, const ProxyPolicy &proxy,
             const string_icase_map &request_headers, std::string *retData)
{
    return upload(HTTP_PATCH, url, data, proxy, request_headers, retData);
}

int webGet(const FetchArgument &argument, FetchResult &result)
{
    RequestStageTimer fetch_timer(RequestStage::Fetch);
    std::string dns_host;
    if(!fetch::inspectFetchUrl(argument.url, argument.context, dns_host))
    {
        *result.status_code = 403;
        if(result.content)
            result.content->clear();
        return *result.status_code;
    }
    auto url = argument.method == HTTP_GET ? resolveSource(argument.url) : argument.url;
    if(startsWith(url, "data:"))
    {
        if(result.content)
            *result.content = fetch::dataGet(url);
        *result.status_code = result.content && !result.content->empty() ? 200 : 400;
        return *result.status_code;
    }

    const auto deadline = fetch::networkFetchDeadline(argument.deadline);
    RequestCancellationToken cancellation = argument.cancellation;
    if(!cancellation.valid())
    {
        if(auto context = captureCurrentRequestContext())
            cancellation = context->cancellationToken();
    }
    FetchArgument budgeted_argument {
        argument.method, std::move(url), argument.proxy, argument.post_data,
        argument.request_headers, argument.cookies, argument.cache_ttl,
        argument.keep_resp_on_fail, argument.context, deadline, cancellation};
    const auto snapshot = budgeted_argument.proxy.snapshot();
    const auto route = resolveProxyRoute(snapshot, budgeted_argument.url, argument.context);
    fetch::fetchWithFallback(budgeted_argument, snapshot, route, result, std::move(dns_host));
    return *result.status_code;
}
