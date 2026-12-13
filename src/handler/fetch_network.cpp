#include "handler/fetch_network.h"

#include <algorithm>
#include <atomic>

#include "handler/cocr_source_url.h"
#include "handler/curl_transfer.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "utils/base64/base64.h"
#include "utils/cooperative_cpu.h"
#include "utils/logger.h"
#include "utils/redact.h"
#include "utils/system.h"

namespace fetch
{
// data:[<mediatype>][;base64],<data>
std::string dataGet(const std::string &url)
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

void applyAsyncFetchFailure(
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

static void logTransfer(const TransferStatus &status)
{
    if(!shouldLog(LOG_LEVEL_VERBOSE))
        return;
    if(status.used_proxy.has_value())
        writeLog(LOG_LEVEL_VERBOSE, std::string("出站代理实际使用：") +
                     (*status.used_proxy ? "是" : "否") + "。");
    if(status.proxy_error != 0)
        writeLog(LOG_LEVEL_VERBOSE, "出站代理错误代码：" +
                     std::to_string(status.proxy_error) + "。");
    if(status.code != CURLE_OK)
        writeLog(LOG_LEVEL_VERBOSE, "出站请求错误类别：" +
                     std::string(classify_curl_error(status.code)) +
                     " code=" + std::to_string(static_cast<int>(status.code)) + "。");
}

static AsyncFetchCompletion futureCompletion(AsyncFetchFuture &future)
{
    auto promise = std::make_shared<std::promise<SharedAsyncFetchResult>>();
    future = promise->get_future().share();
    return [promise](SharedAsyncFetchResult result) noexcept {
        try
        {
            promise->set_value(std::move(result));
        }
        catch(...)
        {
        }
    };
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
    if(!request.cancellation.valid() && request.request_context)
        request.cancellation = request.request_context->cancellationToken();
    return request;
}

static TransferStatus waitForMulti(const FetchArgument &argument,
                                   const ResolvedProxyRoute &route, FetchResult &result,
                                   std::string dns_host)
{
    auto request = makeAsyncFetchRequest(argument, result);
    const auto cancellation = request.cancellation;
    SharedAsyncFetchResult fetched;
    try
    {
        AsyncFetchFuture future;
        submitMultiFetch(std::move(request), route, effectiveSettings(),
                         futureCompletion(future), std::move(dns_host));
        fetched = waitWithoutCpuPermit([&] { return future.get(); });
        if(!fetched)
            throw std::future_error(std::future_errc::broken_promise);
    }
    catch(const std::future_error &error)
    {
        writeLog(LOG_LEVEL_ERROR, "ASYNC_FETCH_FUTURE_ERROR code=" +
                     std::to_string(error.code().value()));
        throw;
    }
    applyAsyncFetchFailure(captureCurrentRequestContext(), fetched->failure, cancellation);
    *result.status_code = fetched->status_code;
    if(result.content)
        *result.content = std::move(fetched->content);
    if(result.response_headers)
        *result.response_headers = std::move(fetched->response_headers);
    if(result.cookies)
        *result.cookies = std::move(fetched->cookies);
    return {static_cast<CURLcode>(fetched->transport_code), fetched->failure,
            fetched->used_proxy, fetched->proxy_error};
}

static TransferStatus download(const FetchArgument &argument, const ResolvedProxyRoute &route,
                               FetchResult &result, std::string dns_host)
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
    if(!use_sync && asyncFetchEngineAvailable())
        return waitForMulti(argument, route, result, std::move(dns_host));
    return waitWithoutCpuPermit([&]() -> TransferStatus {
        if(!dns_host.empty())
        {
            const auto code = waitForPublicDns(std::move(dns_host),
                networkFetchDeadline(argument.deadline), argument.cancellation);
            if(code != CURLE_OK)
            {
                const auto failure = dnsCheckFailure(code, argument.cancellation);
                *result.status_code = code == CURLE_REMOTE_ACCESS_DENIED ? 403 : 0;
                if(result.content)
                    result.content->clear();
                applyAsyncFetchFailure(captureCurrentRequestContext(), failure, argument.cancellation);
                return {code, failure};
            }
        }
        return performSync(argument, route, result);
    });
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

bool githubFallback(const std::string &url, CURLcode code, int status, std::string &fallback_url)
{
    return status != 200 && !shutdownRequested.load(std::memory_order_relaxed) &&
           should_try_jsdelivr_fallback(code, status) && buildJsDelivrGithubUrl(url, fallback_url);
}

void removeOriginCredentials(string_icase_map &headers)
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

AsyncFetchFailure fetchWithFallback(const FetchArgument &argument,
    const ResolvedProxyPolicy &snapshot, const ResolvedProxyRoute &initial_route,
    FetchResult &result, std::string dns_host)
{
    const auto original = download(argument, initial_route, result, std::move(dns_host));
    logTransfer(original);
    const int original_status = *result.status_code;
    std::string fallback_url;
    if(argument.method != HTTP_GET || argument.keep_resp_on_fail ||
       !githubFallback(argument.url, original.code, original_status, fallback_url))
        return original.failure;

    // The sync writer reuses the charged capacity of the caller's buffers.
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
        removeOriginCredentials(public_headers);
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
    const auto fallback = download(fallback_argument, fallback_route, result, {});
    logTransfer(fallback);
    if(fallback.code == CURLE_OK && *result.status_code == 200)
    {
        writeLog(LOG_LEVEL_INFO,
                 "GitHub Raw 已通过 jsDelivr 回退源获取成功：" +
                      summarizeUrlForLog(fallback_url));
        return AsyncFetchFailure::None;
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
    return original.failure;
}
} // namespace fetch

void webGetAsync(AsyncFetchRequest request, AsyncFetchCompletion completion)
{
    using namespace fetch;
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
        CocrSourceResolution source = resolveCocrSourceUrl(
            request.url,
            effectiveSettings().customOpenClashRulesSourceSwitch);
        request.url = std::move(source.effective_url);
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
    submitMultiFetch(std::move(request), std::move(route), settings,
                     std::move(completion), std::move(dns_host));
}

AsyncFetchFuture webGetAsync(AsyncFetchRequest request)
{
    AsyncFetchFuture future;
    webGetAsync(std::move(request), fetch::futureCompletion(future));
    return future;
}
