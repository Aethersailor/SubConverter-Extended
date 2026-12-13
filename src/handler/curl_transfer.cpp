#include "handler/curl_transfer.h"

#include <algorithm>
#include <array>
#include <climits>

#include "handler/curl_handle_pool.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "utils/force_max_memory.h"
#include "utils/logger.h"
#include "utils/redact.h"
#include "utils/resource_control.h"
#include "utils/system.h"
#include "version.h"

namespace fetch
{
CURLcode CurlTransfer::setRemainingTime() const
{
    if(cancellation.isCancellationRequested() ||
       shutdownRequested.load(std::memory_order_relaxed))
        return CURLE_ABORTED_BY_CALLBACK;
    if(deadline == std::chrono::steady_clock::time_point::max())
        return CURLE_OK;
    const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(
        deadline - std::chrono::steady_clock::now()).count();
    if(left <= 0)
        return CURLE_OPERATION_TIMEDOUT;
    return curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, static_cast<long>(std::min<int64_t>(left, LONG_MAX)));
}

static bool appendFetchOutput(std::string &output, const char *data,
                              size_t bytes, CurlTransfer &progress) noexcept
{
    auto *result = progress.owned_result;
    auto *fetch = result ? &result->fetch_memory : nullptr;
    auto &lease = result ? result->retained_bytes : progress.retained_bytes;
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
            : lease.retain(amount);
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
                if(!retain(extra))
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
            else
                lease.release(previous_storage);
            if(fetch)
                fetch->release(previous_storage);
        }
        return true;
    }
    catch(...) { return false; }
}

template<bool Body>
static size_t writeResponse(char *data, size_t size, size_t count, void *user_data)
{
    auto &transfer = *static_cast<CurlTransfer *>(user_data);
    auto *output = Body ? transfer.body : transfer.response_headers;
    const size_t bytes = size * count;
    if(!output)
        return bytes;
    // Multi counts the whole accumulated body, including earlier redirects.
    // A pooled sync handle may append to an existing caller-owned buffer.
    if(Body && transfer.owned_result && transfer.size_limit > 0)
    {
        const size_t limit = static_cast<size_t>(transfer.size_limit);
        if(bytes > limit - std::min(output->size(), limit))
        {
            transfer.abort_reason = AsyncFetchFailure::SizeLimit;
            return 0;
        }
    }
    if(appendFetchOutput(*output, data, bytes, transfer))
        return bytes;
    transfer.abort_reason = AsyncFetchFailure::Capacity;
    return 0;
}

static int checkProgress(void *clientp, curl_off_t, curl_off_t dlnow, curl_off_t, curl_off_t)
{
    auto &data = *static_cast<CurlTransfer *>(clientp);
    if(shutdownRequested.load(std::memory_order_relaxed))
        data.abort_reason = AsyncFetchFailure::Shutdown;
    else if(data.cancellation.isCancellationRequested())
        data.abort_reason = AsyncFetchFailure::Cancelled;
    else if(data.deadline != std::chrono::steady_clock::time_point::max() &&
            std::chrono::steady_clock::now() >= data.deadline)
        data.abort_reason = AsyncFetchFailure::Deadline;
    else if(data.size_limit && dlnow > data.size_limit)
        data.abort_reason = AsyncFetchFailure::SizeLimit;
    else
        return 0;
    return 1;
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

CURLcode CurlTransfer::configure(const CurlRequest &request, const ResolvedProxyRoute &route)
{
    effective_url = request.url;
    CURLcode code = apply_curl_proxy_policy(easy, route, effective_url);
    if(code != CURLE_OK)
        return code;

    curl_easy_setopt(easy, CURLOPT_URL, effective_url.c_str());
    curl_easy_setopt(easy, CURLOPT_VERBOSE, shouldLog(LOG_LEVEL_VERBOSE) ? 1L : 0L);
    curl_easy_setopt(easy, CURLOPT_DEBUGFUNCTION, logger);
    curl_easy_setopt(easy, CURLOPT_NOPROGRESS, 0L);
    curl_easy_setopt(easy, CURLOPT_NOSIGNAL, 1L);
    curl_easy_setopt(easy, CURLOPT_FOLLOWLOCATION, 1L);
    curl_easy_setopt(easy, CURLOPT_MAXREDIRS, 20L);
#if LIBCURL_VERSION_NUM >= 0x075500
    curl_easy_setopt(easy, CURLOPT_REDIR_PROTOCOLS_STR, "http,https");
#else
    curl_easy_setopt(easy, CURLOPT_REDIR_PROTOCOLS,
                     static_cast<long>(CURLPROTO_HTTP | CURLPROTO_HTTPS));
#endif
    curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER,
                     request.allow_insecure_tls ? 0L : 1L);
    curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST,
                     request.allow_insecure_tls ? 0L : 2L);
    long timeout_ms = 15000L;
    if(deadline != std::chrono::steady_clock::time_point::max())
    {
        const auto remaining = std::chrono::duration_cast<
            std::chrono::milliseconds>(deadline -
                                      std::chrono::steady_clock::now());
        timeout_ms = static_cast<long>(
            std::clamp<int64_t>(remaining.count(), 1,
                                static_cast<int64_t>(LONG_MAX)));
    }
    curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, timeout_ms);
    curl_easy_setopt(easy, CURLOPT_COOKIEFILE, "");
    if(size_limit)
        curl_easy_setopt(easy, CURLOPT_MAXFILESIZE, size_limit);
    curl_easy_setopt(easy, CURLOPT_XFERINFOFUNCTION, checkProgress);
    curl_easy_setopt(easy, CURLOPT_XFERINFODATA, this);
    code = curl_set_platform_tls_trust(easy);
    if(code != CURLE_OK)
    {
        writeLog(LOG_LEVEL_ERROR, "Windows 原生 TLS 信任库配置失败：" +
                     std::string(curl_easy_strerror(code)));
        return code;
    }
    code = guard.configure(easy, route, request.public_restricted);
    if(code != CURLE_OK)
        return code;

    auto append = [&](const char *value) {
        auto *list = curl_slist_append(headers.get(), value);
        if(!list)
            return false;
        headers.release();
        headers.reset(list);
        return true;
    };
    if(route.proxy.mode == ProxyMode::Cors &&
       !append("X-Requested-With: SubConverter-Extended " VERSION))
        return CURLE_OUT_OF_MEMORY;
    if(!append("Content-Type: application/json;charset=utf-8"))
        return CURLE_OUT_OF_MEMORY;
    if(request.headers)
    {
        for(const auto &[name, value] : *request.headers)
            if(!append((name + ": " + value).c_str()))
                return CURLE_OUT_OF_MEMORY;
    }
    if(!request.headers || !request.headers->contains("User-Agent"))
        curl_easy_setopt(easy, CURLOPT_USERAGENT, kFetchUserAgent);
    curl_easy_setopt(easy, CURLOPT_HTTPHEADER, headers.get());
    curl_easy_setopt(easy, CURLOPT_WRITEFUNCTION, writeResponse<true>);
    curl_easy_setopt(easy, CURLOPT_WRITEDATA, this);
    curl_easy_setopt(easy, CURLOPT_HEADERFUNCTION, writeResponse<false>);
    curl_easy_setopt(easy, CURLOPT_HEADERDATA, this);

    if(request.cookies)
        for(const auto &cookie : split(*request.cookies, "\r\n"))
            curl_easy_setopt(easy, CURLOPT_COOKIELIST, cookie.c_str());

    if(request.method == HTTP_HEAD)
        curl_easy_setopt(easy, CURLOPT_NOBODY, 1L);
    else if(request.method == HTTP_POST || request.method == HTTP_PATCH)
    {
        if(request.method == HTTP_POST)
            curl_easy_setopt(easy, CURLOPT_POST, 1L);
        else
            curl_easy_setopt(easy, CURLOPT_CUSTOMREQUEST, "PATCH");
        if(request.post_data)
        {
            curl_easy_setopt(easy, CURLOPT_POSTFIELDS, request.post_data->data());
            curl_easy_setopt(easy, CURLOPT_POSTFIELDSIZE, request.post_data->size());
        }
    }
    return CURLE_OK;
}

TransferStatus CurlTransfer::collect(CURLcode code, int &status, std::string *cookies) const
{
    TransferStatus result{code, classifyFailure(code, abort_reason)};
    if(!easy)
        return result;
    long response = 0;
    curl_easy_getinfo(easy, CURLINFO_HTTP_CODE, &response);
    status = code == CURLE_REMOTE_ACCESS_DENIED ? 403 : static_cast<int>(response);
#if LIBCURL_VERSION_NUM >= 0x080700
    long used_proxy = 0;
    if(curl_easy_getinfo(easy, CURLINFO_USED_PROXY, &used_proxy) == CURLE_OK)
        result.used_proxy = used_proxy != 0;
#endif
#if LIBCURL_VERSION_NUM >= 0x074900
    curl_easy_getinfo(easy, CURLINFO_PROXY_ERROR, &result.proxy_error);
#endif
    if(cookies)
    {
        curl_slist *items = nullptr;
        curl_easy_getinfo(easy, CURLINFO_COOKIELIST, &items);
        CurlList owned(items, curl_slist_free_all);
        for(auto *item = items; item; item = item->next)
        {
            cookies->append(item->data);
            *cookies += "\r\n";
        }
    }
    return result;
}

bool recoverableError(http_method method, CURLcode code)
{
    if(method != HTTP_GET && method != HTTP_HEAD)
        return false;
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

bool performanceFetchMode(const ResourceControlSnapshot &resources)
{
    return (resources.effective_mode == "force_max" &&
            resources.startup_budget_applied) ||
           resources.effective_mode == "adaptive";
}

std::chrono::milliseconds retryDelay(
    const std::string &url, uint8_t retry_attempt, uint64_t unique_seed,
    bool performance_retry) noexcept
{
    if(!performance_retry)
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

void logRetry(CURLcode code, uint8_t attempt, std::chrono::milliseconds delay)
{
    writeLog(LOG_LEVEL_WARNING,
             "出站请求遇到可恢复网络错误，正在分散退避后重试："
             " attempt=" + std::to_string(attempt + 1) +
                 " delay_ms=" + std::to_string(delay.count()) +
                 " code=" + std::to_string(static_cast<int>(code)) + "。");
}

void CurlTransfer::resetRetention() noexcept
{
    if(request_context && context_retained_bytes != 0)
        request_context->releaseResponseBytes(
            std::exchange(context_retained_bytes, 0));
    retained_bytes.reset();
    abort_reason = AsyncFetchFailure::None;
}

static bool waitForRecoverableRetry(
    std::chrono::milliseconds delay,
    std::chrono::steady_clock::time_point deadline,
    const RequestCancellationToken &cancellation) noexcept
{
    const auto retry_at = std::chrono::steady_clock::now() + delay;
    for(;;)
    {
        if(shutdownRequested.load(std::memory_order_relaxed) ||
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

static CURLcode performAttempt(CurlTransfer &transfer, const ResolvedProxyRoute &route)
{
    auto &guard = transfer.guard;
    CURL *easy = transfer.easy;
    if(!guard.check_redirects)
        return guard.result(curl_easy_perform(easy));

    // A manual redirect may have left this handle pointing at a different
    // origin. Each retry starts from the original URL and header set.
    guard.hops = 0;
    guard.check_peer = false;
    CURLcode code = curl_easy_setopt(easy, CURLOPT_URL, transfer.effective_url.c_str());
    if(code == CURLE_OK)
        code = curl_easy_setopt(easy, CURLOPT_HTTPHEADER, transfer.headers.get());
    while(code == CURLE_OK)
    {
        code = curl_easy_perform(easy);
        if(code != CURLE_TOO_MANY_REDIRECTS)
            break;
        std::string host;
        code = guard.redirect(transfer.effective_url, transfer.headers.get(), route, host);
        if(code == CURLE_OK && !host.empty())
            code = waitForPublicDns(std::move(host), transfer.deadline, transfer.cancellation);
        if(code == CURLE_OK)
            code = transfer.setRemainingTime();
    }
    return guard.result(code);
}

static CURLcode performWithRetries(CurlTransfer &transfer, const ResolvedProxyRoute &route,
                                   http_method method)
{
    CURLcode code = performAttempt(transfer, route);
    if(!recoverableError(method, code) || shutdownRequested.load(std::memory_order_relaxed))
        return code;

    const auto limit = retryLimit(performanceFetchMode(resourceControlSnapshot()), method);
    const uint64_t seed = transfer.request_context
        ? std::hash<std::string>{}(transfer.request_context->requestId()) : 1;
    for(uint8_t attempt = 0; attempt < limit && recoverableError(method, code); ++attempt)
    {
        const auto delay = retryDelay(transfer.effective_url, attempt, seed, limit > 1);
        if(std::chrono::steady_clock::now() + delay >= transfer.deadline)
            break;
        logRetry(code, attempt, delay);
        if(transfer.body)
            std::string().swap(*transfer.body);
        if(transfer.response_headers)
            std::string().swap(*transfer.response_headers);
        transfer.resetRetention();
        if(!waitForRecoverableRetry(delay, transfer.deadline, transfer.cancellation))
            return transfer.cancellation.isCancellationRequested() ||
                           shutdownRequested.load(std::memory_order_relaxed)
                       ? CURLE_ABORTED_BY_CALLBACK : CURLE_OPERATION_TIMEDOUT;
        code = transfer.setRemainingTime();
        if(code != CURLE_OK)
            break;
        code = performAttempt(transfer, route);
    }
    return code;
}

TransferStatus performSync(const FetchArgument &argument, const ResolvedProxyRoute &route,
                           FetchResult &result)
{
    *result.status_code = 0;
    if(shutdownRequested.load(std::memory_order_relaxed))
        return {CURLE_ABORTED_BY_CALLBACK, AsyncFetchFailure::Shutdown};

    CURLcode code = initializeFetchCurl();
    if(code != CURLE_OK)
    {
        writeLog(LOG_LEVEL_ERROR, "curl_global_init 失败：" + std::string(curl_easy_strerror(code)));
        return {code, classifyFailure(code)};
    }

    CurlTransfer transfer;
    const Settings &settings = effectiveSettings();
    auto lease = globalCurlHandlePool(static_cast<size_t>(std::max(1, settings.maxConcurThreads))).acquire();
    transfer.easy = lease.get();
    if(!transfer.easy)
    {
        writeLog(LOG_LEVEL_ERROR, "curl_easy_init 失败。");
        return {CURLE_FAILED_INIT, AsyncFetchFailure::Transport};
    }
    transfer.size_limit = settings.maxAllowedDownloadSize;
    transfer.deadline = networkFetchDeadline(argument.deadline);
    transfer.request_context = captureCurrentRequestContext();
    transfer.cancellation = argument.cancellation;
    if(!transfer.cancellation.valid() && transfer.request_context)
        transfer.cancellation = transfer.request_context->cancellationToken();
    transfer.body = result.content;
    transfer.response_headers = result.response_headers;
    code = transfer.configure({argument.method, argument.url, argument.request_headers,
                               argument.cookies, argument.post_data,
                               isPublicFetchRestricted(argument.context), settings.allowInsecureTls},
                              route);
    if(code != CURLE_OK)
        return {code, classifyFailure(code)};
    code = performWithRetries(transfer, route, argument.method);
    if(code == CURLE_SSL_CACERT_BADFILE)
    {
        static std::atomic<bool> trust_store_warning_logged {false};
        bool expected = false;
        if(trust_store_warning_logged.compare_exchange_strong(expected, true))
            writeLog(LOG_LEVEL_WARNING,
                     "TLS 信任源不可用，无法验证远程证书；请检查当前系统的受信任根证书配置。");
    }

    auto status = transfer.collect(code, *result.status_code, result.cookies);
    if(result.content && !argument.keep_resp_on_fail && (code != CURLE_OK || *result.status_code != 200))
        result.content->clear();
    return status;
}
} // namespace fetch
