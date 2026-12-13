#ifndef SUBCONVERTER_FETCH_NETWORK_H
#define SUBCONVERTER_FETCH_NETWORK_H

#include "handler/fetch_route.h"
#include "handler/webget.h"

struct Settings;

namespace fetch
{
void submitMultiFetch(AsyncFetchRequest &&request, ResolvedProxyRoute route,
                      const Settings &settings, AsyncFetchCompletion completion,
                      std::string dns_host = {});

AsyncFetchFailure fetchWithFallback(const FetchArgument &argument,
    const ResolvedProxyPolicy &snapshot, const ResolvedProxyRoute &route,
    FetchResult &result, std::string dns_host = {});
bool githubFallback(const std::string &url, CURLcode code, int status, std::string &fallback_url);
void removeOriginCredentials(string_icase_map &headers);
void applyAsyncFetchFailure(const std::shared_ptr<RequestContext> &context,
                            AsyncFetchFailure failure,
                            const RequestCancellationToken &cancellation) noexcept;
std::string dataGet(const std::string &url);
} // namespace fetch

#endif
