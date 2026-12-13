#ifndef SUBCONVERTER_FETCH_ROUTE_H
#define SUBCONVERTER_FETCH_ROUTE_H

#include <string>
#include <curl/curl.h>

#include "handler/fetch_context.h"
#include "handler/proxy_policy.h"

inline constexpr char kFetchUserAgent[] = "clash.meta";

struct HttpUrlTarget
{
    bool valid = false;
    std::string host;
    bool https = false;
    unsigned port = 0;
};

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

CURLcode initializeFetchCurl();
bool hasUrlControlCharacter(const std::string &value);
HttpUrlTarget parseHttpUrlTarget(const std::string &url);
ResolvedProxyRoute resolveProxyRoute(const ResolvedProxyPolicy &snapshot,
                                     const std::string &url,
                                     FetchContext context);
bool buildJsDelivrGithubUrl(const std::string &url, std::string &fallback_url);

#endif
