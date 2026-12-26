#ifndef NODEMANIP_H_INCLUDED
#define NODEMANIP_H_INCLUDED

#include <cstddef>
#include <functional>
#include <memory>
#include <string>
#include <vector>
#include <limits.h>

#ifndef NO_JS_RUNTIME
#include <quickjspp.hpp>
#endif // NO_JS_RUNTIME

#include "config/regmatch.h"
#include "handler/fetch_context.h"
#include "handler/proxy_policy.h"
#include "parser/config/proxy.h"
#include "policy/node.h"
#include "utils/map_extra.h"
#include "utils/string.h"

struct extra_settings;

struct NodeParserStats {
    std::size_t invocations = 0;
    std::size_t failures = 0;
};

struct UnresolvedSubscriptionSource
{
    std::string url;
    FetchContext context = FetchContext::TrustedConfig;
    string_icase_map request_headers;
};

struct OwnedWebGetAsyncPayload;

// A resolved failure has no payload but must not trigger another fetch.
using ResolvedSubscriptionLookup = std::function<bool(
    const std::string &, FetchContext, const string_icase_map &,
    std::shared_ptr<const OwnedWebGetAsyncPayload> &)>;

inline constexpr int kAddNodesNeedsFetch = -2;
inline constexpr int kAddNodesFetchDenied = -3;
enum class SubscriptionFetch { Allow, InlineOnly };

struct parse_settings
{
    ProxyPolicy *proxy = nullptr;
    string_array *exclude_remarks = nullptr;
    string_array *include_remarks = nullptr;
    const RegexMatchConfigs *stream_rules = nullptr;
    const RegexMatchConfigs *time_rules = nullptr;
    std::string *sub_info = nullptr;
    bool authorized = false;
    NodeParserMode parser_mode = NodeParserMode::LegacyOnly;
    bool surge_vless = false;
    bool force_direct_link = false;
    bool explicit_http_skip_cert_verify = false;
    NodeParserStats *parser_stats = nullptr;
    FetchContext fetch_context = FetchContext::TrustedConfig;
    string_icase_map *request_header = nullptr;
    ResolvedSubscriptionLookup resolved_subscription_lookup;
    std::vector<UnresolvedSubscriptionSource> *missing_subscription_sources =
        nullptr;
    bool require_resolved_subscription = false;
#ifndef NO_JS_RUNTIME
    qjs::Runtime *js_runtime = nullptr;
    qjs::Context *js_context = nullptr;
#endif // NO_JS_RUNTIME
};

bool insertRequiresSubscriptionFetch(const std::string &urls, NodeParserMode mode);
int addNodes(std::string link, std::vector<Proxy> &allNodes, int groupID, parse_settings &parse_set);
int addPolicyNodes(std::string link, std::vector<Proxy> &allNodes, int groupID,
                   parse_settings &parse_set, SubscriptionFetch access);
void preprocessNodes(std::vector<Proxy> &nodes, extra_settings &ext);

#endif // NODEMANIP_H_INCLUDED
