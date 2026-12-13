#include "fetch_route.h"

#include <algorithm>
#include <cctype>
#include <mutex>

#include "handler/settings.h"
#include "handler/webget.h"
#include "server/client_ip.h"
#include "utils/string.h"
#include "utils/system.h"

CURLcode initializeFetchCurl()
{
    static std::once_flag init_flag;
    static CURLcode init_result = CURLE_FAILED_INIT;
    std::call_once(init_flag, []() {
        init_result = curl_global_init(CURL_GLOBAL_ALL);
    });
    return init_result;
}

bool hasUrlControlCharacter(const std::string &value)
{
    for(unsigned char ch : value)
    {
        if(std::iscntrl(ch))
            return true;
    }
    return false;
}

static std::string normalize_http_host(std::string host)
{
    host = toLower(host);
    // A single trailing dot is the DNS absolute-name spelling of the same
    // host. Repeated dots remain distinct and are never granted a bypass.
    if(host.size() > 1 && host.back() == '.' && host[host.size() - 2] != '.')
        host.pop_back();
    return host;
}

static bool valid_http_port(const std::string &port)
{
    if(port.empty())
        return false;
    unsigned int value = 0;
    for(unsigned char ch : port)
    {
        if(!std::isdigit(ch))
            return false;
        value = value * 10u + static_cast<unsigned int>(ch - '0');
        if(value > 65535u)
            return false;
    }
    return value != 0;
}

static bool has_invalid_http_host_character(const std::string &host)
{
    for(unsigned char ch : host)
    {
        if(std::iscntrl(ch) || std::isspace(ch) || ch == '/' || ch == '?' ||
           ch == '#' || ch == '@' || ch == '[' || ch == ']' || ch == '%')
            return true;
    }
    return false;
}

#if LIBCURL_VERSION_NUM >= 0x073e00
static bool get_curl_url_part(CURLU *handle, CURLUPart part,
                              unsigned int flags, std::string &value)
{
    char *raw = nullptr;
    if(curl_url_get(handle, part, &raw, flags) != CURLUE_OK)
        return false;
    value.assign(raw);
    curl_free(raw);
    return true;
}
#endif

HttpUrlTarget parseHttpUrlTarget(const std::string &url)
{
    HttpUrlTarget result;
    if(url.empty() || hasUrlControlCharacter(url))
        return result;

#if LIBCURL_VERSION_NUM >= 0x073e00
    if(initializeFetchCurl() != CURLE_OK)
        return result;
    CURLU *handle = curl_url();
    if(handle == nullptr)
        return result;
    const CURLUcode set_result =
        curl_url_set(handle, CURLUPART_URL, url.c_str(), 0);
    std::string scheme;
    std::string host;
    bool valid = set_result == CURLUE_OK &&
                 get_curl_url_part(handle, CURLUPART_SCHEME, 0, scheme) &&
                 get_curl_url_part(handle, CURLUPART_HOST, 0, host);
    if(valid)
    {
        scheme = toLower(scheme);
        valid = scheme == "http" || scheme == "https";
        result.https = scheme == "https";
        result.port = result.https ? 443 : 80;
    }
    if(valid && host.size() >= 2 && host.front() == '[' && host.back() == ']')
        host = host.substr(1, host.size() - 2);
    if(valid && (host.empty() || has_invalid_http_host_character(host)))
        valid = false;

    char *raw_port = nullptr;
    if(valid)
    {
        const CURLUcode port_result =
            curl_url_get(handle, CURLUPART_PORT, &raw_port, 0);
        if(port_result == CURLUE_OK)
        {
            const std::string port(raw_port);
            curl_free(raw_port);
            raw_port = nullptr;
            valid = valid_http_port(port);
            if(valid)
                result.port = static_cast<unsigned>(to_int(port, 0));
        }
        else if(port_result != CURLUE_NO_PORT)
            valid = false;
    }
    if(raw_port != nullptr)
        curl_free(raw_port);
    curl_url_cleanup(handle);
    if(!valid)
        return result;
    result.host = normalize_http_host(host);
#else
    // curl's URL API was introduced in 7.62. Older supported builds use a
    // deliberately conservative parser: ambiguous or encoded hosts are not
    // eligible for a loopback bypass and restricted requests reject them.
    const size_t scheme_end = url.find("://");
    if(scheme_end == std::string::npos || scheme_end == 0)
        return result;
    const std::string scheme = toLower(url.substr(0, scheme_end));
    if(scheme != "http" && scheme != "https")
        return result;
    result.https = scheme == "https";
    const size_t authority_start = scheme_end + 3;
    const size_t authority_end = url.find_first_of("/?#", authority_start);
    std::string authority = url.substr(
        authority_start, authority_end == std::string::npos
                             ? std::string::npos
                             : authority_end - authority_start);
    const size_t userinfo_end = authority.rfind('@');
    if(userinfo_end != std::string::npos)
        authority.erase(0, userinfo_end + 1);
    if(authority.empty())
        return result;

    std::string host;
    std::string port;
    if(authority.front() == '[')
    {
        const size_t close = authority.find(']');
        if(close == std::string::npos || close == 1)
            return result;
        host = authority.substr(1, close - 1);
        if(close + 1 < authority.size())
        {
            if(authority[close + 1] != ':')
                return result;
            port = authority.substr(close + 2);
        }
    }
    else
    {
        const size_t colon = authority.rfind(':');
        if(colon != std::string::npos)
        {
            if(authority.find(':') != colon)
                return result;
            host = authority.substr(0, colon);
            port = authority.substr(colon + 1);
        }
        else
            host = authority;
    }
    if(host.empty() || has_invalid_http_host_character(host) ||
       (!port.empty() && !valid_http_port(port)) || authority.back() == ':')
        return result;
    result.host = normalize_http_host(host);
    result.port = port.empty() ? (result.https ? 443 : 80)
                               : static_cast<unsigned>(to_int(port, 0));
#endif

    result.valid = !result.host.empty();
    return result;
}

bool isValidHttpUrl(const std::string &url)
{
    return parseHttpUrlTarget(url).valid;
}

static std::string initial_bypass_no_proxy_pattern(const std::string &host)
{
    const client_ip::Address address = client_ip::parseAddress(host);
    if(!address.valid())
        // Hostname bypass rules use label-boundary matching before this point.
        // Passing only the actual initial host keeps redirect-time expansion
        // inside that already-authorized domain subtree.
        return host;

#if LIBCURL_VERSION_NUM >= 0x075600
    const curl_version_info_data *version = curl_version_info(CURLVERSION_NOW);
    if(version != nullptr && version->version_num >= 0x075600)
        return host + (host.find(':') == std::string::npos ? "/32" : "/128");
#endif
    // Before 7.86 libcurl cannot express an exact numeric NOPROXY match. A
    // plain IP entry also matches hostname suffixes, so fail closed instead.
    return "";
}

ResolvedProxyRoute resolveProxyRoute(
    const ResolvedProxyPolicy &snapshot, const std::string &url,
    FetchContext context)
{
    ResolvedProxyRoute route;
    route.proxy = snapshot;
    switch(snapshot.mode)
    {
    case ProxyMode::Direct:
    case ProxyMode::Cors:
        break;
    case ProxyMode::System:
        if(isPublicFetchRestricted(context) && !snapshot.endpoint.empty())
            // A public request must not inherit a redirect-time bypass that
            // can turn a proxied remote URL into a direct loopback request.
            route.no_proxy = NoProxyDirective::ForceProxy;
        else
        {
            route.no_proxy = NoProxyDirective::InheritEnvironment;
            route.inherited_no_proxy = getEnv("no_proxy");
            if(route.inherited_no_proxy.empty())
                route.inherited_no_proxy = getEnv("NO_PROXY");
        }
        break;
    case ProxyMode::Explicit:
        route.no_proxy = NoProxyDirective::ForceProxy;
        if(!isPublicFetchRestricted(context))
        {
            const HttpUrlTarget target = parseHttpUrlTarget(url);
            const ProxyBypassMatch match =
                target.valid ? snapshot.bypass.matchHost(target.host)
                             : ProxyBypassMatch {};
            const std::string pattern = match.matched
                                            ? initial_bypass_no_proxy_pattern(
                                                  target.host)
                                            : "";
            if(!pattern.empty())
            {
                route.no_proxy = NoProxyDirective::InitialBypass;
                route.bypass_host = target.host;
                route.bypass_rule = match.rule;
                route.no_proxy_pattern = pattern;
            }
        }
        break;
    }
    return route;
}

struct GitHubFileRef
{
    std::string owner;
    std::string repo;
    std::string ref;
    std::string path;
};

static std::string strip_url_query_fragment(const std::string &url)
{
    std::string::size_type pos = url.find_first_of("?#");
    if(pos == std::string::npos)
        return url;
    return url.substr(0, pos);
}

static std::string join_path_segments(const string_array &segments, size_t start,
                                      size_t end)
{
    std::string result;
    for(size_t i = start; i < end; i++)
    {
        if(!result.empty())
            result += "/";
        result += segments[i];
    }
    return result;
}

static bool split_github_ref_path(const string_array &segments, size_t ref_start,
                                  std::string &ref, std::string &path)
{
    if(segments.size() <= ref_start + 1)
        return false;

    size_t path_start = ref_start + 1;
    if(segments[ref_start] == "refs" &&
       (segments[ref_start + 1] == "heads" ||
        segments[ref_start + 1] == "tags"))
    {
        if(segments.size() <= ref_start + 3)
            return false;
        ref = join_path_segments(segments, ref_start, ref_start + 3);
        path_start = ref_start + 3;
    }
    else
        ref = segments[ref_start];

    if(path_start >= segments.size())
        return false;

    path = join_path_segments(segments, path_start, segments.size());
    return !ref.empty() && !path.empty();
}

static bool parse_raw_githubusercontent_url(const std::string &url,
                                            GitHubFileRef &file_ref)
{
    const std::string https_prefix = "https://raw.githubusercontent.com/";
    const std::string http_prefix = "http://raw.githubusercontent.com/";
    std::string content_path;

    if(startsWith(url, https_prefix))
        content_path = url.substr(https_prefix.size());
    else if(startsWith(url, http_prefix))
        content_path = url.substr(http_prefix.size());
    else
        return false;

    string_array segments = split(content_path, "/");
    if(segments.size() < 4)
        return false;

    file_ref.owner = segments[0];
    file_ref.repo = segments[1];
    return split_github_ref_path(segments, 2, file_ref.ref, file_ref.path);
}

static bool parse_github_file_url(const std::string &url, GitHubFileRef &file_ref)
{
    const std::string https_prefix = "https://github.com/";
    const std::string http_prefix = "http://github.com/";
    std::string content_path;

    if(startsWith(url, https_prefix))
        content_path = url.substr(https_prefix.size());
    else if(startsWith(url, http_prefix))
        content_path = url.substr(http_prefix.size());
    else
        return false;

    string_array segments = split(content_path, "/");
    if(segments.size() < 5)
        return false;
    if(segments[2] != "raw" && segments[2] != "blob")
        return false;

    file_ref.owner = segments[0];
    file_ref.repo = segments[1];
    return split_github_ref_path(segments, 3, file_ref.ref, file_ref.path);
}

bool buildJsDelivrGithubUrl(const std::string &url,
                                      std::string &fallback_url)
{
    GitHubFileRef file_ref;
    std::string clean_url = strip_url_query_fragment(url);
    if(!parse_raw_githubusercontent_url(clean_url, file_ref) &&
       !parse_github_file_url(clean_url, file_ref))
        return false;

    const std::string scheme = startsWith(clean_url, "http://") ? "http" : "https";
    fallback_url = scheme + "://cdn.jsdelivr.net/gh/" + file_ref.owner + "/" +
                   file_ref.repo + "@" + file_ref.ref + "/" + file_ref.path;
    return true;
}
