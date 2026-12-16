#ifndef SUBCONVERTER_CURL_TRANSFER_H
#define SUBCONVERTER_CURL_TRANSFER_H

#include <optional>

#include "handler/fetch_policy.h"

struct ResourceControlSnapshot;

namespace fetch
{
struct TransferStatus
{
    CURLcode code;
    AsyncFetchFailure failure;
    std::optional<bool> used_proxy = std::nullopt;
    long proxy_error = 0;
};

struct CurlRequest
{
    http_method method;
    const std::string &url;
    const string_icase_map *headers;
    const std::string *cookies;
    const std::string *post_data;
    bool public_restricted;
    bool allow_insecure_tls;
};

// The caller owns the easy handle (pooled or multi) and the response buffers.
// Curl callbacks and header lists stay bound to this attempt until it ends.
struct CurlTransfer
{
    CURL *easy = nullptr;
    CurlList headers{nullptr, curl_slist_free_all};
    std::string effective_url;
    PublicFetchGuard guard;
    long size_limit = 0L;
    std::chrono::steady_clock::time_point deadline =
        std::chrono::steady_clock::time_point::max();
    RequestCancellationToken cancellation;
    std::shared_ptr<RequestContext> request_context;
    uint64_t context_retained_bytes = 0;
    RetainedResponseByteLease retained_bytes;
    AsyncFetchFailure abort_reason = AsyncFetchFailure::None;
    std::string *body = nullptr;
    std::string *response_headers = nullptr;
    AsyncFetchResult *owned_result = nullptr;

    CURLcode configure(const CurlRequest &request, const ResolvedProxyRoute &route);
    CURLcode setRemainingTime() const;
    TransferStatus collect(CURLcode code, int &status, std::string *cookies) const;
    void resetRetention() noexcept;
};

bool performanceFetchMode(const ResourceControlSnapshot &resources);
bool recoverableError(http_method method, CURLcode code);
constexpr uint8_t retryLimit(bool performance_mode, http_method method)
{
    return performance_mode && method == HTTP_GET ? 3 : 1;
}
std::chrono::milliseconds retryDelay(const std::string &url, uint8_t retry_attempt,
                                     uint64_t unique_seed, bool performance_retry) noexcept;
void logRetry(CURLcode code, uint8_t attempt, std::chrono::milliseconds delay);

TransferStatus performSync(const FetchArgument &argument, const ResolvedProxyRoute &route,
                           FetchResult &result);
} // namespace fetch

#endif
