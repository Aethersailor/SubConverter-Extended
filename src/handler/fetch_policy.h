#ifndef SUBCONVERTER_FETCH_POLICY_H
#define SUBCONVERTER_FETCH_POLICY_H

#include <atomic>

#include "handler/fetch_route.h"
#include "handler/webget.h"

namespace fetch
{
extern std::atomic_bool shutdownRequested;

std::chrono::steady_clock::time_point networkFetchDeadline(
    std::chrono::steady_clock::time_point requested);
AsyncFetchFailure classifyFailure(CURLcode code,
    AsyncFetchFailure abort_reason = AsyncFetchFailure::None);
AsyncFetchFailure dnsCheckFailure(CURLcode code, const RequestCancellationToken &token);

bool inspectFetchUrl(const std::string &url, FetchContext context, std::string &dns_host);

struct PublicDnsWait;
std::shared_ptr<PublicDnsWait> beginPublicDns(std::string host,
    std::chrono::steady_clock::time_point deadline, const RequestCancellationToken &cancellation);
CURLcode awaitPublicDns(const std::shared_ptr<PublicDnsWait> &result,
    std::chrono::steady_clock::time_point deadline, const RequestCancellationToken &cancellation);
CURLcode waitForPublicDns(std::string host, std::chrono::steady_clock::time_point deadline,
                          const RequestCancellationToken &cancellation);
void checkPublicDns(std::string host, std::chrono::steady_clock::time_point deadline,
                    RequestCancellationToken token, std::function<void(CURLcode)> done);
// A shared lookup has no single caller's deadline. The multi worker expires
// callers independently and drops the last reference when none remain.
void dispatchPublicDns(std::string host, std::weak_ptr<void> pending,
                       std::function<void(CURLcode)> done);

using CurlList = std::unique_ptr<curl_slist, decltype(&curl_slist_free_all)>;

struct PublicFetchGuard
{
    CURLcode configure(CURL *handle, const ResolvedProxyRoute &route, bool restricted);
    CURLcode redirect(const std::string &first_url, curl_slist *headers,
                      const ResolvedProxyRoute &route, std::string &dns_host);
    CURLcode result(CURLcode code) const;

    CURL *easy = nullptr;
    bool check_peer = false;
    bool check_redirects = false;
    bool denied = false;
    unsigned hops = 0;
    CurlList cross_origin_headers{nullptr, curl_slist_free_all};
};
} // namespace fetch

#endif
