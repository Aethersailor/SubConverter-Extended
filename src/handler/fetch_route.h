#ifndef SUBCONVERTER_FETCH_ROUTE_H
#define SUBCONVERTER_FETCH_ROUTE_H

#include <string>

#include "handler/fetch_context.h"
#include "handler/proxy_policy.h"
#include "utils/http_url.h"

inline constexpr char kFetchUserAgent[] = "clash.meta";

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

ResolvedProxyRoute resolveProxyRoute(const ResolvedProxyPolicy &snapshot,
                                     const std::string &url,
                                     FetchContext context);
bool buildJsDelivrGithubUrl(const std::string &url, std::string &fallback_url);

#endif
