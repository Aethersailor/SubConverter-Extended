#include "handler/fetch_policy.h"

#include <algorithm>
#include <condition_variable>
#include <mutex>
#include <string_view>
#include <thread>
#include <boost/asio/executor_work_guard.hpp>
#include <boost/asio/io_context.hpp>
#include <boost/asio/post.hpp>
#include <boost/asio/steady_timer.hpp>

#include "handler/settings.h"
#include "handler/settings_view.h"
#include "server/client_ip.h"
#include "server/socket.h"
#include "utils/bounded_executor.h"
#include "utils/cooperative_cpu.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/redact.h"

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

namespace fetch
{
std::chrono::steady_clock::time_point networkFetchDeadline(
    std::chrono::steady_clock::time_point requested)
{
    using Clock = std::chrono::steady_clock;
    if(const auto context = captureCurrentRequestContext())
        requested = std::min(requested, context->deadline());
    return requested == Clock::time_point::max()
               ? Clock::now() + std::chrono::seconds(15)
               : requested;
}

AsyncFetchFailure classifyFailure(CURLcode code, AsyncFetchFailure abort_reason)
{
    if(abort_reason != AsyncFetchFailure::None)
        return abort_reason;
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

AsyncFetchFailure dnsCheckFailure(CURLcode code, const RequestCancellationToken &token)
{
    if(code == CURLE_REMOTE_ACCESS_DENIED) return AsyncFetchFailure::None;
    if(code == CURLE_OUT_OF_MEMORY) return AsyncFetchFailure::Capacity;
    if(code == CURLE_ABORTED_BY_CALLBACK && (shutdownRequested.load() ||
       token.reason() == RequestCancellationReason::Shutdown)) return AsyncFetchFailure::Shutdown;
    return classifyFailure(code);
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
            CURLcode code = shutdownRequested.load() ? CURLE_ABORTED_BY_CALLBACK : admission();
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

void checkPublicDns(std::string host, std::chrono::steady_clock::time_point deadline,
                    RequestCancellationToken token, std::function<void(CURLcode)> done)
{
    publicDnsResolver().check(std::move(host), deadline, std::move(token), std::move(done));
}

void dispatchPublicDns(std::string host, std::weak_ptr<void> pending,
                       std::function<void(CURLcode)> done)
{
    publicDnsResolver().dispatch(std::move(host), [pending = std::move(pending)] {
        return pending.expired() ? CURLE_ABORTED_BY_CALLBACK : CURLE_OK;
    }, std::move(done));
}

struct PublicDnsWait {
    std::mutex mutex;
    std::condition_variable changed;
    std::atomic<CURLcode> code{CURLE_AGAIN};
};

std::shared_ptr<PublicDnsWait> beginPublicDns(std::string host,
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

CURLcode awaitPublicDns(const std::shared_ptr<PublicDnsWait> &result,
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

CURLcode waitForPublicDns(std::string host, std::chrono::steady_clock::time_point deadline,
                                const RequestCancellationToken &cancellation)
{
    return awaitPublicDns(beginPublicDns(std::move(host), deadline, cancellation), deadline, cancellation);
}

bool inspectFetchUrl(const std::string &url, FetchContext context, std::string &dns_host)
{
    // Both sync and async fetches pass here before DNS, cache and proxy
    // selection. Inline data is decoded locally by the caller.
    if(!startsWith(url, "data:") && offline_generation::blockExternalAccess())
        return false;
    if(!isPublicFetchRestricted(context))
        return true;
    if(url.empty() || url.front() == ' ' || url.back() == ' ' || hasUrlControlCharacter(url))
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

    const HttpUrlTarget target = parseHttpUrlTarget(url);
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
               !url || !public_http_target_allowed(parseHttpUrlTarget(url)))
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

CURLcode PublicFetchGuard::configure(CURL *handle, const ResolvedProxyRoute &route, bool restricted)
{
    if(!restricted)
        return CURLE_OK;
    easy = handle;
    check_peer = route.proxy.mode == ProxyMode::Direct ||
        (route.proxy.mode == ProxyMode::System && route.proxy.endpoint.empty());
    check_redirects = !check_peer;
    const bool direct_transport = check_peer || route.proxy.mode == ProxyMode::Cors;
    CURLcode code = CURLE_OK;
    if(direct_transport)
    {
        code = curl_easy_setopt(easy, CURLOPT_OPENSOCKETFUNCTION, open_public_socket);
        if(code == CURLE_OK)
            code = curl_easy_setopt(easy, CURLOPT_OPENSOCKETDATA, this);
        if(code == CURLE_OK)
            code = curl_easy_setopt(easy, CURLOPT_PREREQFUNCTION, public_fetch_prereq_callback);
        if(code == CURLE_OK)
            code = curl_easy_setopt(easy, CURLOPT_PREREQDATA, this);
    }
    // A proxy's peer address identifies the proxy. Stop at each visible
    // redirect and use libcurl's resolved next URL before following it.
    if(code == CURLE_OK && check_redirects)
        code = curl_easy_setopt(easy, CURLOPT_MAXREDIRS, 0L);
    return code;
}

CURLcode PublicFetchGuard::redirect(const std::string &first_url, curl_slist *headers,
                                    const ResolvedProxyRoute &route, std::string &dns_host)
{
    char *next = nullptr;
    char *current = nullptr;
    if(hops >= 20 || curl_easy_getinfo(easy, CURLINFO_REDIRECT_URL, &next) != CURLE_OK ||
       !next || curl_easy_getinfo(easy, CURLINFO_EFFECTIVE_URL, &current) != CURLE_OK || !current)
        return CURLE_TOO_MANY_REDIRECTS;
    const std::string url(next);
    const auto target = parseHttpUrlTarget(url);
    const auto origin = parseHttpUrlTarget(first_url);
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
    const auto logical = relayed ? parseHttpUrlTarget(upstream) : target;
    if(!public_http_target_allowed(logical))
        return CURLE_REMOTE_ACCESS_DENIED;
    const auto previous = parseHttpUrlTarget(current);
    const auto previous_upstream = relay_upstream(current, previous);
    const auto previous_logical = previous_upstream.empty() ? previous : parseHttpUrlTarget(previous_upstream);
    if(logical.host != previous_logical.host &&
       !client_ip::parseAddress(logical.host).valid())
        dns_host = logical.host;
    if(relayed && !same_http_origin(logical, previous_logical))
    {
        // curl associates these cookies with the relay's wire domain.
        const CURLcode code = curl_easy_setopt(easy, CURLOPT_COOKIELIST, "ALL");
        if(code != CURLE_OK)
            return code;
    }
    const bool same_upstream = !cors || (relayed &&
        same_http_origin(logical, parseHttpUrlTarget(first_url.substr(route.proxy.endpoint.size()))));
    if(!same_origin || !same_upstream)
    {
        if(!cross_origin_headers)
        {
            for(auto *entry = headers; entry; entry = entry->next)
            {
                const std::string_view line(entry->data);
                const auto name = toLower(std::string(line.substr(0, line.find_first_of(":;"))));
                if(name == "authorization" || name == "cookie" || name == "host")
                    continue;
                auto *list = curl_slist_append(cross_origin_headers.get(), entry->data);
                if(!list)
                    return CURLE_OUT_OF_MEMORY;
                cross_origin_headers.release();
                cross_origin_headers.reset(list);
            }
        }
        headers = cross_origin_headers.get();
    }
    CURLcode code = curl_easy_setopt(easy, CURLOPT_HTTPHEADER, headers);
    if(code == CURLE_OK)
        code = curl_easy_setopt(easy, CURLOPT_URL, url.c_str());
    if(cors)
        check_peer = !relayed;
    ++hops;
    return code;
}

CURLcode PublicFetchGuard::result(CURLcode code) const
{
    if(denied && (code == CURLE_COULDNT_CONNECT || code == CURLE_ABORTED_BY_CALLBACK))
        return CURLE_REMOTE_ACCESS_DENIED;
    return code;
}
} // namespace fetch

void preparePublicDnsResolver(int concurrency)
{
    (void)fetch::publicDnsResolver(concurrency);
}

bool isFetchUrlAllowed(const std::string &url, FetchContext context)
{
    std::string host;
    if(!fetch::inspectFetchUrl(url, context, host)) return false;
    if(host.empty()) return true;
    auto current = captureCurrentRequestContext();
    return fetch::waitForPublicDns(std::move(host), fetch::networkFetchDeadline(std::chrono::steady_clock::time_point::max()),
                            current ? current->cancellationToken() : RequestCancellationToken{}) == CURLE_OK;
}
