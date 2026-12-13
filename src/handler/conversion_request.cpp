#include "conversion_request.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <unordered_set>
#include "config/proxy_provider_user_agent.h"
#include "handler/settings_view.h"
#include "parser/mihomo_scheme_utils.h"
#include "parser/subparser.h"
#include "utils/logger.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/string.h"
#include "utils/urlencode.h"

namespace subscription {

static constexpr std::array<TargetDescriptor, 22> kTargetDescriptors = {{
    {"clash", NodeParserMode::MihomoOnly,
     RemoteSubscriptionMode::ClashProxyProvider, false, 0},
    {"clashr", NodeParserMode::MihomoOnly,
     RemoteSubscriptionMode::ClashProxyProvider, false, 0},
    {"surge", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::SurgePolicyPath, false, 0},
    {"quan", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, false, 0},
    {"quanx", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::QuanXServerRemote, false, 0},
    {"loon", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::LoonRemoteProxy, false, 0},
    {"surfboard", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::SurfboardPolicyPath, false, 0},
    {"stash", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::StashProxyProvider, false, 0},
    {"mellow", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, false, 0},
    {"singbox", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, false, 0},
    {"ss", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, true,
     SingleLinkType::Shadowsocks},
    {"ssd", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, true, 0},
    {"ssr", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, true,
     SingleLinkType::ShadowsocksR},
    {"sssub", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, true, 0},
    {"v2ray", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, true, SingleLinkType::VMess},
    {"v2rayn", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, true, 0},
    {"v2rayng", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, true, 0},
    {"shadowrocket", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, true, 0},
    {"trojan", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, true, SingleLinkType::Trojan},
    {"vless", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, true, SingleLinkType::VLESS},
    {"hysteria2", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, true,
     SingleLinkType::Hysteria2},
    {"mixed", NodeParserMode::LegacyOnly,
     RemoteSubscriptionMode::ServerSideParse, true, SingleLinkType::Mixed},
}};

const TargetDescriptor *findTargetDescriptor(const std::string &name) {
  const auto found =
      std::find_if(kTargetDescriptors.begin(), kTargetDescriptors.end(),
                   [&](const TargetDescriptor &target) {
                     return name == target.name;
                   });
  return found == kTargetDescriptors.end() ? nullptr : &*found;
}

const char *nodeParserModeName(NodeParserMode mode) {
  return mode == NodeParserMode::MihomoOnly ? "mihomo" : "legacy";
}

const char *remoteSubscriptionModeName(RemoteSubscriptionMode mode) {
  switch (mode) {
  case RemoteSubscriptionMode::ClashProxyProvider:
    return "clash-proxy-provider";
  case RemoteSubscriptionMode::QuanXServerRemote:
    return "quanx-server-remote";
  case RemoteSubscriptionMode::SurgePolicyPath:
    return "surge-policy-path";
  case RemoteSubscriptionMode::SurfboardPolicyPath:
    return "surfboard-policy-path";
  case RemoteSubscriptionMode::LoonRemoteProxy:
    return "loon-remote-proxy";
  case RemoteSubscriptionMode::StashProxyProvider:
    return "stash-proxy-provider";
  case RemoteSubscriptionMode::ServerSideParse:
  default:
    return "server-side-parse";
  }
}

static std::string supportedTargets(const std::string &separator) {
  std::string result;
  for (const TargetDescriptor &target : kTargetDescriptors) {
    if (!result.empty())
      result += separator;
    result += target.name;
  }
  return result;
}

static std::string trimProviderUserAgentCandidate(const std::string &ua) {
  size_t begin = ua.find_first_not_of(" \t");
  if (begin == std::string::npos)
    return "";
  size_t end = ua.find_last_not_of(" \t");
  return ua.substr(begin, end - begin + 1);
}

static bool hasInvalidProviderUserAgentChar(const std::string &ua) {
  for (unsigned char ch : ua) {
    if (ch < 0x20 || ch == 0x7f)
      return true;
  }
  return false;
}

static bool containsAnyUserAgentToken(const std::string &lower_ua,
                                      const string_array &tokens) {
  for (const std::string &token : tokens) {
    if (lower_ua.find(token) != std::string::npos)
      return true;
  }
  return false;
}

static bool isExcludedProviderUserAgent(const std::string &ua) {
  std::string lower = toLower(ua);
  static const string_array browser_tokens = {
      "mozilla/",        "applewebkit/",     "chrome/",
      "chromium/",       "crios/",           "safari/",
      "firefox/",        "fxios/",           "edg/",
      "edga/",           "edgios/",          "edge/",
      "opr/",            "opera/",           "brave/",
      "vivaldi/",        "yabrowser/",       "samsungbrowser/",
      "ucbrowser/",      "maxthon/",         "qqbrowser/",
      "mqqbrowser/",     "sogou/",           "360se",
      "360ee",           "whale/",           "micromessenger/",
      "msie ",           "trident/"};
  static const string_array inspection_tool_tokens = {
      "curl/",             "wget/",         "python-requests/",
      "python-urllib/",    "postmanruntime/", "insomnia/",
      "go-http-client/",   "java/",         "apache-httpclient/",
      "httpie/",           "powershell/",   "libwww-perl/",
      "axios/",            "node-fetch/",   "undici"};

  return containsAnyUserAgentToken(lower, browser_tokens) ||
         containsAnyUserAgentToken(lower, inspection_tool_tokens);
}

std::string providerUserAgentFromRequest(const Request &request) {
  auto ua = request.headers.find("User-Agent");
  if (ua == request.headers.end())
    return "";

  std::string value = trimProviderUserAgentCandidate(ua->second);
  if (value.empty() || value.size() > kProviderUserAgentMaxLen ||
      hasInvalidProviderUserAgentChar(value) ||
      isExcludedProviderUserAgent(value))
    return "";

  return value;
}

static bool isValidProviderHeaderName(const std::string &name) {
  if (name.empty() || name.size() > 128)
    return false;
  static const std::string punctuation = "!#$%&'*+-.^_`|~";
  for (unsigned char ch : name) {
    if (!std::isalnum(ch) && punctuation.find(ch) == std::string::npos)
      return false;
  }
  return true;
}

static bool isReservedProviderHeader(const std::string &name) {
  std::string lower = toLower(name);
  static const std::unordered_set<std::string> reserved = {
      "host",              "connection",        "keep-alive",
      "proxy-authenticate", "proxy-authorization", "te",
      "trailer",           "transfer-encoding", "upgrade",
      "content-length",    "cookie",            "forwarded",
      "origin",            "referer",           "user-agent",
      "x-age-public-key",  "if-match",          "if-none-match",
      "if-modified-since", "if-unmodified-since", "if-range",
      "range"};
  if (reserved.find(lower) != reserved.end())
    return true;

  static const string_array reserved_prefixes = {
      "cf-",          "sec-",        "x-forwarded-", "x-real-ip",
      "x-client-ip",  "x-original-", "x-envoy-",     "true-client-ip",
      "fastly-",      "fly-"};
  for (const std::string &prefix : reserved_prefixes) {
    if (startsWith(lower, prefix))
      return true;
  }
  return false;
}

static bool hasInvalidProviderHeaderValue(const std::string &value) {
  if (value.empty() || value.size() > 8192)
    return true;
  for (unsigned char ch : value) {
    if (ch == '\r' || ch == '\n' || ch == 0 || ch == 0x7f)
      return true;
  }
  return false;
}

static bool providerHeadersFromRequest(
    const Request &request, const std::string &selected,
    std::map<std::string, std::string> &headers, std::string &error) {
  headers.clear();
  if (selected.empty())
    return true;
  if (selected.size() > 1024) {
    error = "provider_headers is too long";
    return false;
  }

  std::unordered_set<std::string> seen;
  string_array names = split(selected, ",");
  if (names.empty() || names.size() > 16) {
    error = "provider_headers must select between 1 and 16 headers";
    return false;
  }
  for (std::string name : names) {
    name = trim(name);
    std::string lower = toLower(name);
    if (!isValidProviderHeaderName(name)) {
      error = "provider_headers contains an invalid header name";
      return false;
    }
    if (isReservedProviderHeader(name)) {
      error = "provider_headers contains a reserved header name: " + name;
      return false;
    }
    if (!seen.insert(lower).second) {
      error = "provider_headers contains a duplicate header name: " + name;
      return false;
    }

    auto iter = request.headers.find(name);
    if (iter == request.headers.end()) {
      error = "provider_headers selected a header that is missing: " + name;
      return false;
    }
    if (hasInvalidProviderHeaderValue(iter->second)) {
      error = "provider_headers selected an invalid header value: " + name;
      return false;
    }
    headers.emplace(iter->first, iter->second);
  }
  return true;
}

void appendVaryHeader(Response &response, const std::string &field) {
  auto iter = response.headers.find("Vary");
  if (iter == response.headers.end() || iter->second.empty()) {
    response.headers["Vary"] = field;
    return;
  }

  std::string lower_field = toLower(field);
  for (std::string token : split(iter->second, ",")) {
    token = trim(token);
    if (toLower(token) == lower_field)
      return;
  }
  iter->second += ", " + field;
}

static bool extractLinkPrefix(const std::string &input,
                              const std::string &prefix,
                              std::string &value,
                              std::string &remainder,
                              bool &saw_bracketed) {
  std::string trimmed = trimWhitespace(input, true, true);
  size_t start = std::string::npos;
  bool bracketed = false;
  std::string bracket_prefix = "<" + prefix;
  if (startsWith(trimmed, bracket_prefix)) {
    start = bracket_prefix.size();
    bracketed = true;
  } else if (startsWith(trimmed, prefix)) {
    start = prefix.size();
  } else {
    return false;
  }

  size_t comma_pos = trimmed.find(',', start);
  if (comma_pos == std::string::npos)
    return false;

  value = trimmed.substr(start, comma_pos - start);
  size_t link_pos = comma_pos + 1;
  if (bracketed && link_pos < trimmed.size() && trimmed[link_pos] == '>')
    link_pos++;
  if (link_pos >= trimmed.size())
    return false;

  remainder = trimmed.substr(link_pos);
  if (bracketed)
    saw_bracketed = true;
  return true;
}

static bool parseLinkPrefixes(const std::string &input, TaggedLink &result) {
  std::string remainder = input;
  bool saw_bracketed = false;
  bool parsed = false;

  while (true) {
    std::string value;
    std::string next;
    if (extractLinkPrefix(remainder, "tag:", value, next, saw_bracketed)) {
      parsed = true;
      if (!value.empty() && !result.has_tag) {
        result.tag = value;
        result.has_tag = true;
      }
      remainder = next;
      continue;
    }
    if (extractLinkPrefix(remainder, "provider:", value, next, saw_bracketed)) {
      parsed = true;
      if (!value.empty() && !result.has_provider) {
        result.provider = value;
        result.has_provider = true;
      }
      remainder = next;
      continue;
    }
    if (extractLinkPrefix(remainder, "interval:", value, next,
                          saw_bracketed)) {
      parsed = true;
      if (result.has_interval) {
        result.error = TaggedLink::Error::DuplicateInterval;
        return true;
      }
      if (!parseProxyProviderInterval(value, result.interval)) {
        result.error = TaggedLink::Error::InvalidInterval;
        return true;
      }
      result.has_interval = true;
      remainder = next;
      continue;
    }
    if (extractLinkPrefix(remainder, "proxy_direct:", value, next,
                          saw_bracketed)) {
      parsed = true;
      if (result.has_proxy_direct) {
        result.error = TaggedLink::Error::DuplicateProxyDirect;
        return true;
      }
      if (!parseProxyProviderDirect(value, result.proxy_direct)) {
        result.error = TaggedLink::Error::InvalidProxyDirect;
        return true;
      }
      result.has_proxy_direct = true;
      remainder = next;
      continue;
    }
    if (startsWith(remainder, "node:")) {
      parsed = true;
      result.has_node = true;
      remainder.erase(0, 5);
      break;
    }
    if (extractLinkPrefix(remainder, "ua:", value, next, saw_bracketed)) {
      parsed = true;
      if (result.has_user_agent) {
        result.error = TaggedLink::Error::DuplicateUserAgent;
        return true;
      }
      result.has_user_agent = true;
      if (!parseProxyProviderUserAgent(value, result.user_agent)) {
        result.error = TaggedLink::Error::InvalidUserAgent;
        return true;
      }
      remainder = std::move(next);
      continue;
    }
    if (remainder.find("dialer-proxy:") != std::string::npos &&
        extractLinkPrefix(remainder, "dialer-proxy:", value, next,
                          saw_bracketed)) {
      parsed = true;
      if (!result.dialer_proxy.empty()) {
        result.error = TaggedLink::Error::DuplicateDialerProxy;
        return true;
      }
      if (trimWhitespace(value, true, true).empty()) {
        result.error = TaggedLink::Error::InvalidDialerProxy;
        return true;
      }
      result.dialer_proxy = std::move(value);
      remainder = std::move(next);
      continue;
    }
    break;
  }

  std::string lower_remainder =
      toLower(trimWhitespace(remainder, true, true));
  const bool starts_interval = startsWith(lower_remainder, "interval:") ||
                               startsWith(lower_remainder, "<interval:");
  const bool starts_proxy_direct =
      startsWith(lower_remainder, "proxy_direct:") ||
      startsWith(lower_remainder, "<proxy_direct:");
  if (starts_interval && lower_remainder.find("%2c") == std::string::npos) {
    result.error = TaggedLink::Error::InvalidInterval;
    return true;
  }
  if (starts_proxy_direct &&
      lower_remainder.find("%2c") == std::string::npos) {
    result.error = TaggedLink::Error::InvalidProxyDirect;
    return true;
  }
  if ((startsWith(lower_remainder, "ua:") ||
       startsWith(lower_remainder, "<ua:")) &&
      lower_remainder.find("%2c") == std::string::npos) {
    result.error = TaggedLink::Error::InvalidUserAgent;
    return true;
  }
  if ((startsWith(lower_remainder, "dialer-proxy:") ||
       startsWith(lower_remainder, "<dialer-proxy:")) &&
      lower_remainder.find("%2c") == std::string::npos) {
    result.error = TaggedLink::Error::InvalidDialerProxy;
    return true;
  }

  if (!parsed)
    return false;

  remainder = trimWhitespace(remainder, true, true);
  if (saw_bracketed && !remainder.empty() && remainder.back() == '>')
    remainder.pop_back();
  result.link = remainder;
  if (result.has_node &&
      (result.has_provider || result.has_interval ||
       result.has_proxy_direct ||
       !mihomo::isExplicitHttpNodeUri(result.link)))
    result.error = TaggedLink::Error::InvalidNode;
  return true;
}

static bool looksLikeEncodedLinkPrefix(const std::string &input) {
  std::string lower = toLower(input);
  return startsWith(lower, "tag%3a") || startsWith(lower, "provider%3a") ||
         startsWith(lower, "ua%3a") || startsWith(lower, "%3cua%3a") ||
         startsWith(lower, "%3cua:") ||
         startsWith(lower, "dialer-proxy%3a") ||
         startsWith(lower, "%3cdialer-proxy%3a") ||
         startsWith(lower, "%3cdialer-proxy:") ||
         startsWith(lower, "interval%3a") ||
         startsWith(lower, "proxy_direct%3a") ||
         startsWith(lower, "node%3a") ||
         startsWith(lower, "%3ctag%3a") ||
         startsWith(lower, "%3cprovider%3a") || startsWith(lower, "%3ctag:") ||
         startsWith(lower, "%3cinterval%3a") ||
         startsWith(lower, "%3cproxy_direct%3a") ||
         startsWith(lower, "%3cprovider:") ||
         startsWith(lower, "%3cinterval:") ||
         startsWith(lower, "%3cproxy_direct:") ||
         (startsWith(lower, "tag:") &&
          lower.find("%2c") != std::string::npos) ||
         (startsWith(lower, "provider:") &&
          lower.find("%2c") != std::string::npos) ||
         (startsWith(lower, "interval:") &&
          lower.find("%2c") != std::string::npos) ||
         (startsWith(lower, "proxy_direct:") &&
          lower.find("%2c") != std::string::npos) ||
         (startsWith(lower, "ua:") &&
          lower.find("%2c") != std::string::npos) ||
         (startsWith(lower, "dialer-proxy:") &&
          lower.find("%2c") != std::string::npos);
}

TaggedLink parseTaggedLink(const std::string &input) {
  TaggedLink result;
  std::string value = trimWhitespace(input, true, true);
  if (parseLinkPrefixes(value, result))
    return result;
  if (looksLikeEncodedLinkPrefix(value)) {
    TaggedLink decoded_result;
    std::string decoded = urlDecode(value);
    if (parseLinkPrefixes(decoded, decoded_result)) {
      if (decoded_result.has_user_agent &&
          !validEncodedProviderUserAgentPrefix(value))
        decoded_result.error = TaggedLink::Error::InvalidUserAgent;
      decoded_result.link_decoded = true;
      return decoded_result;
    }
  }
  result.link = value;
  return result;
}

std::string providerLinkPrefixError(
    size_t item_index, TaggedLink::Error error) {
  const std::string item = std::to_string(item_index + 1);
  if (error == TaggedLink::Error::DuplicateDialerProxy) {
    return "Invalid request: dialer-proxy: is repeated for URL item #" +
           item + ".\n"
           "无效请求：第 " + item + " 个 url 项重复设置了 dialer-proxy: 前缀。";
  }
  if (error == TaggedLink::Error::InvalidDialerProxy) {
    return "Invalid request: URL item #" + item +
           " requires dialer-proxy:<name>, followed by a subscription URL.\n"
           "无效请求：第 " + item +
           " 个 url 项应使用 dialer-proxy:<名称>, 并在逗号后提供订阅链接。";
  }
  if (error == TaggedLink::Error::DuplicateUserAgent) {
    return "Invalid request: ua: is repeated for URL item #" + item + ".\n"
           "无效请求：第 " + item + " 个 url 项重复设置了 ua: 前缀。";
  }
  if (error == TaggedLink::Error::InvalidUserAgent) {
    return "Invalid request: ua: for URL item #" + item +
           " must be a nonempty, percent-encoded printable ASCII component "
           "of at most 512 decoded bytes.\n"
           "无效请求：第 " + item +
           " 个 url 项的 ua: 必须是合法百分号编码的可打印 ASCII，"
           "解码后不得为空或超过 512 字节。";
  }
  if (error == TaggedLink::Error::InvalidNode) {
    return "Invalid request: node: for URL item #" + item +
           " requires an HTTP(S) proxy with a host and port, no credentials, "
           "path, or query, and no provider-only prefixes.\n"
           "无效请求：第 " + item +
           " 个 url 项的 node: 必须是带主机和端口的 HTTP(S) 代理链接，"
           "不得带认证信息、路径、查询参数或 Provider 专用前缀。";
  }
  if (error == TaggedLink::Error::DuplicateInterval) {
    return "Invalid request: interval: is repeated for URL item #" + item +
           ".\n"
           "无效请求：第 " + item +
           " 个 url 项重复设置了 interval: 前缀。";
  }
  if (error == TaggedLink::Error::InvalidInterval) {
    return "Invalid request: interval: for URL item #" + item +
           " must be a decimal integer from 0 to 2147483647.\n"
           "无效请求：第 " + item +
           " 个 url 项的 interval: 必须是 0 到 2147483647 之间的十进制整数。";
  }
  if (error == TaggedLink::Error::DuplicateProxyDirect) {
    return "Invalid request: proxy_direct: is repeated for URL item #" + item +
           ".\n"
           "无效请求：第 " + item +
           " 个 url 项重复设置了 proxy_direct: 前缀。";
  }
  return "Invalid request: proxy_direct: for URL item #" + item +
         " must be true, false, 1, or 0.\n"
         "无效请求：第 " + item +
         " 个 url 项的 proxy_direct: 必须是 true、false、1 或 0。";
}

static std::string providerUserAgentScopeError(size_t item_index) {
  const std::string item = std::to_string(item_index + 1);
  return "Invalid request: ua: for URL item #" + item +
         " requires an HTTP(S) proxy-provider source with target=clash "
         "and list=false.\n"
         "无效请求：第 " + item +
         " 个 url 项的 ua: 仅支持 target=clash 且 list=false 的 "
         "HTTP(S) proxy-provider 来源。";
}

static std::string providerDialerProxyScopeError(size_t item_index) {
  const std::string item = std::to_string(item_index + 1);
  return "Invalid request: dialer-proxy: for URL item #" + item +
         " requires an HTTP(S) source that generates a Clash/ClashR "
         "proxy-provider.\n"
         "无效请求：第 " + item +
         " 个 url 项的 dialer-proxy: 仅适用于生成 Clash/ClashR "
         "proxy-provider 的 HTTP(S) 订阅链接。";
}

bool isTruthyRequestValue(const std::string &value) {
  std::string normalized = toLower(trimWhitespace(value, true, true));
  return normalized == "1" || normalized == "true" ||
         normalized == "yes" || normalized == "on";
}

static std::string parseSubRequestArguments(Request &request,
                                            Response &response,
                                            const Settings &settings,
                                            ParsedSubRequest &parsed) {
  auto &argument = request.argument;
  parsed.target = getUrlArg(argument, "target");
  parsed.surge_version_text = getUrlArg(argument, "ver");
  parsed.explain_mode = isTruthyRequestValue(getUrlArg(argument, "explain"));
  parsed.explain.enabled = parsed.explain_mode;
  parsed.explain.requested_target = parsed.target;
  if (parsed.explain_mode) {
    parsed.explain.proxy_config =
        parseProxy(settings.proxyConfig, settings.proxyBypass).describe();
    parsed.explain.proxy_ruleset =
        parseProxy(settings.proxyRuleset, settings.proxyBypass).describe();
    parsed.explain.proxy_subscription =
        parseProxy(settings.proxySubscription, settings.proxyBypass).describe();
    parsed.explain.proxy_bypass =
        ProxyBypassPolicy::parse(settings.proxyBypass).describe();
    std::string rawUrlForLog = getUrlArg(argument, "url");
    const bool target_is_known = parsed.target == "auto" ||
                                 findTargetDescriptor(parsed.target) != nullptr;
    writeLog(LOG_LEVEL_INFO,
             "EXPLAIN_REQUEST_RECEIVED requested_target=" +
                  (parsed.target.empty() ? std::string("<empty>")
                   : (target_is_known ? parsed.target
                                      : std::string("<unsupported>"))) +
                  " parameter_count=" + std::to_string(argument.size()) +
                  " url_length=" + std::to_string(rawUrlForLog.size()));
  }

  parsed.clash_new_field = getUrlArg(argument, "new_name");
  parsed.surge_version = !parsed.surge_version_text.empty()
                             ? to_int(parsed.surge_version_text, 3)
                             : 3;
  parsed.target_was_auto = parsed.target == "auto";
  if (parsed.target_was_auto)
    parsed.user_agent_match =
        matchUserAgent(request.headers["User-Agent"], parsed.target,
                       parsed.clash_new_field, parsed.surge_version);
  parsed.explain.target = parsed.target;

  parsed.target_descriptor = findTargetDescriptor(parsed.target);
  if (!parsed.target_descriptor) {
    if (parsed.target_was_auto)
      writeLog(LOG_LEVEL_WARNING,
               "AUTO_TARGET_UNRESOLVED ua_family=unknown");
    response.status_code = 400;
    return "Invalid request: unsupported target value.\n"
           "无效请求：不支持的 target 参数值。\n"
           "Supported targets: " +
           supportedTargets(", ") + ".\n" + "支持的 target：" +
           supportedTargets("、") + "。";
  }
  parsed.simple_subscription = parsed.target_descriptor->simple_subscription;
  parsed.explain.remote_subscription_backend = remoteSubscriptionModeName(
      parsed.target_descriptor->remote_subscription_mode);
  if (parsed.target_was_auto) {
    writeLog(LOG_LEVEL_INFO,
             "AUTO_TARGET_RESOLVED target=" + parsed.target +
                 " parser=" +
                 nodeParserModeName(parsed.target_descriptor->parser_mode) +
                 " ua_family=" + parsed.user_agent_match.family);
  }

  parsed.url = getUrlArg(argument, "url");
  parsed.generate_node_list = getUrlArg(argument, "list");
  if (parsed.url.find("node:") != std::string::npos ||
      parsed.url.find("node%3A") != std::string::npos ||
      parsed.url.find("node%3a") != std::string::npos ||
      parsed.url.find("ua:") != std::string::npos ||
      parsed.url.find("ua%3A") != std::string::npos ||
      parsed.url.find("ua%3a") != std::string::npos ||
      parsed.url.find("dialer-proxy") != std::string::npos) {
    const string_array request_sources = split(parsed.url, "|");
    for (size_t index = 0; index < request_sources.size(); ++index) {
      const TaggedLink tagged = parseTaggedLink(regTrim(request_sources[index]));
      if (!tagged.dialer_proxy.empty() ||
          tagged.error == TaggedLink::Error::InvalidDialerProxy ||
          tagged.error == TaggedLink::Error::DuplicateDialerProxy) {
        if (tagged.error != TaggedLink::Error::None) {
          response.status_code = 400;
          return providerLinkPrefixError(index, tagged.error);
        }
        if (parsed.target_descriptor->remote_subscription_mode !=
                RemoteSubscriptionMode::ClashProxyProvider ||
            parsed.generate_node_list.get(false) || tagged.has_node ||
            !mihomo::isHttpSchemeLink(tagged.link)) {
          response.status_code = 400;
          return providerDialerProxyScopeError(index);
        }
      }
      if (tagged.has_user_agent ||
          tagged.error == TaggedLink::Error::InvalidUserAgent ||
          tagged.error == TaggedLink::Error::DuplicateUserAgent) {
        if (tagged.error != TaggedLink::Error::None) {
          response.status_code = 400;
          return providerLinkPrefixError(index, tagged.error);
        }
        if (parsed.target != "clash" ||
            isTruthyRequestValue(getUrlArg(argument, "list")) ||
            tagged.has_node || !mihomo::isHttpSchemeLink(tagged.link)) {
          response.status_code = 400;
          return providerUserAgentScopeError(index);
        }
      }
      if (!tagged.has_node && tagged.error != TaggedLink::Error::InvalidNode)
        continue;
      if (tagged.error != TaggedLink::Error::None) {
        response.status_code = 400;
        return providerLinkPrefixError(index, tagged.error);
      }
      if (parsed.target != "clash" && parsed.target != "clashr") {
        response.status_code = 400;
        return "Invalid request: node: is supported only for Clash/ClashR.\n"
               "无效请求：node: 仅支持 Clash/ClashR。";
      }
    }
  }
  parsed.group_name = getUrlArg(argument, "group");
  parsed.upload_path = getUrlArg(argument, "upload_path");
  parsed.include_remark = getUrlArg(argument, "include");
  parsed.exclude_remark = getUrlArg(argument, "exclude");
  parsed.external_config = getUrlArg(argument, "config");
  parsed.device_id = getUrlArg(argument, "dev_id");
  parsed.filename = getUrlArg(argument, "filename");
  parsed.update_interval = getUrlArg(argument, "interval");
  parsed.update_strict = getUrlArg(argument, "strict");
  parsed.renames = getUrlArg(argument, "rename");
  parsed.provider_headers = getUrlArg(argument, "provider_headers");

  parsed.upload = getUrlArg(argument, "upload");
  parsed.emoji = getUrlArg(argument, "emoji");
  parsed.add_emoji = getUrlArg(argument, "add_emoji");
  parsed.remove_emoji = getUrlArg(argument, "remove_emoji");
  parsed.append_type = getUrlArg(argument, "append_type");
  parsed.tfo = getUrlArg(argument, "tfo");
  parsed.udp = getUrlArg(argument, "udp");
  parsed.sort = getUrlArg(argument, "sort");
  parsed.use_sort_script = getUrlArg(argument, "sort_script");
  parsed.generate_clash_script = getUrlArg(argument, "script");
  parsed.enable_insert = getUrlArg(argument, "insert");
  parsed.skip_cert_verify = getUrlArg(argument, "scv");
  parsed.filter_deprecated = getUrlArg(argument, "fdn");
  parsed.expand_rulesets = getUrlArg(argument, "expand");
  parsed.append_userinfo = getUrlArg(argument, "append_info");
  parsed.prepend_insert = getUrlArg(argument, "prepend");
  parsed.generate_classical_rule_provider = getUrlArg(argument, "classic");
  parsed.tls13 = getUrlArg(argument, "tls13");
  parsed.provider_proxy_direct =
      getUrlArg(argument, "provider_proxy_direct");
  parsed.explain.upload_requested = parsed.upload.get(false);
  if (parsed.explain_mode && parsed.upload) {
    parsed.upload = false;
    parsed.explain.upload_suppressed = true;
  }

  return "";
}

static std::string buildEffectiveSubPolicy(Request &request,
                                           Response &response,
                                           const Settings &settings,
                                           RuleConversionStats *rule_stats,
                                           ParsedSubRequest &parsed,
                                           EffectiveSubPolicy &policy) {
  policy.custom_proxy_groups = settings.customProxyGroups;
  policy.custom_rulesets = settings.customRulesets;
  policy.include_remarks = settings.includeRemarks;
  policy.exclude_remarks = settings.excludeRemarks;
  policy.generator.rule_stats = rule_stats;
  policy.update_interval =
      !parsed.update_interval.empty()
          ? to_int(parsed.update_interval, settings.updateInterval)
          : settings.updateInterval;
  policy.update_strict = !parsed.update_strict.empty()
                             ? parsed.update_strict == "true"
                             : settings.updateStrict;
  parsed.explain.simple_subscription = parsed.simple_subscription;

  if (parsed.include_remark == "(.*)*" || parsed.exclude_remark == "(.*)*") {
    response.status_code = 400;
    return "Invalid request: include or exclude filter is not allowed.\n"
           "无效请求：include 或 exclude 过滤条件不被允许。\n"
           "Please remove blocked filter patterns and try again.\n"
           "请移除被拦截的过滤表达式后重试。";
  }

  policy.clash_base = settings.clashBase;
  policy.surge_base = settings.surgeBase;
  policy.mellow_base = settings.mellowBase;
  policy.surfboard_base = settings.surfboardBase;
  policy.stash_base = settings.stashBase;
  policy.quan_base = settings.quanBase;
  policy.quanx_base = settings.quanXBase;
  policy.loon_base = settings.loonBase;
  policy.sssub_base = settings.SSSubBase;
  policy.singbox_base = settings.singBoxBase;

  parsed.enable_insert.define(settings.enableInsert);
  if ((parsed.url.empty() &&
       !(!settings.insertUrls.empty() && parsed.enable_insert)) ||
      parsed.target.empty()) {
    response.status_code = 400;
    return "Invalid request: missing required target or url parameter.\n"
           "无效请求：缺少必需的 target 或 url 参数。\n"
           "Please provide target and url; url may be omitted only when "
           "configured insert nodes are enabled.\n"
           "请提供 target 和 url；只有启用已配置的插入节点时才能省略 url。";
  }

  std::string provider_headers_error;
  if (!parsed.provider_headers.empty() && parsed.target != "clash" &&
      parsed.target != "stash") {
    response.status_code = 400;
    return "Invalid request: provider_headers is supported only for "
           "target=clash or target=stash.\n"
           "无效请求：provider_headers 仅支持 target=clash 或 "
           "target=stash。";
  }
  if (parsed.target == "stash" && !parsed.provider_proxy_direct.is_undef()) {
    response.status_code = 400;
    return "Invalid request: provider_proxy_direct is a Mihomo-only option "
           "and cannot be applied to Stash proxy-providers.\n"
           "无效请求：provider_proxy_direct 是 Mihomo 专用选项，不能应用于 "
           "Stash proxy-provider。";
  }
  if (!providerHeadersFromRequest(request, parsed.provider_headers,
                                  policy.provider_headers,
                                  provider_headers_error)) {
    response.status_code = 400;
    return "Invalid request: " + provider_headers_error + ".\n"
           "无效请求：proxy-provider 请求头选择失败。";
  }

  string_map req_arg_map;
  for (auto &argument : request.argument) {
    if (argument.first == "token")
      continue;
    req_arg_map[argument.first] = argument.second;
  }
  req_arg_map["target"] = parsed.target;
  req_arg_map["ver"] = std::to_string(parsed.surge_version);
  policy.template_arguments.global_vars = settings.templateVars;
  policy.template_arguments.request_params = std::move(req_arg_map);

  policy.subscription_proxy =
      parseProxy(settings.proxySubscription, settings.proxyBypass);
  policy.requested_remote_node_filter =
      !parsed.include_remark.empty() || !parsed.exclude_remark.empty();
  policy.requested_remote_node_rename = !parsed.renames.empty();
  policy.requested_remote_node_transform =
      (settings.emojiEnabled &&
       (!parsed.emoji.is_undef() || parsed.add_emoji.get(false) ||
        parsed.remove_emoji.get(false))) ||
      parsed.append_type.get(false) || parsed.sort.get(false) ||
      parsed.filter_deprecated.get(false);
  policy.requested_remote_node_option_override =
      !parsed.tfo.is_undef() || !parsed.udp.is_undef() ||
      !parsed.skip_cert_verify.is_undef() || !parsed.tls13.is_undef();
  policy.generator.append_proxy_type =
      parsed.append_type.get(settings.appendType);
  // 上游项目默认在 clash 目标下自动把 expand 设为 true
  // 本项目默认 expand=false（使用 rule-provider 模式不展开规则集）
  // 若用户主动传入 expand=true，则按照用户意愿内联展开规则集
  parsed.expand_rulesets.define(false);

  policy.generator.clash_proxies_style = settings.clashProxiesStyle;
  policy.generator.clash_proxy_groups_style = settings.clashProxyGroupsStyle;
  policy.generator.stash_request_tfo = parsed.tfo;
  policy.generator.stash_request_udp = parsed.udp;
  policy.generator.stash_request_tls13 = parsed.tls13;
  policy.generator.tfo.define(parsed.tfo).define(settings.TFOFlag);
  policy.generator.udp.define(parsed.udp).define(settings.UDPFlag);
  policy.generator.skip_cert_verify
      .define(parsed.skip_cert_verify)
      .define(settings.skipCertVerify);
  policy.generator.tls13.define(parsed.tls13).define(settings.TLS13Flag);

  policy.generator.sort_flag = parsed.sort.get(settings.enableSort);
  parsed.use_sort_script.define(!settings.sortScript.empty());
  if (policy.generator.sort_flag && parsed.use_sort_script)
    policy.generator.sort_script = settings.sortScript;
  policy.generator.filter_deprecated =
      parsed.filter_deprecated.get(settings.filterDeprecated);
  policy.generator.clash_new_field_name =
      parsed.clash_new_field.get(settings.clashUseNewField);
  policy.generator.clash_script = parsed.generate_clash_script.get();
  policy.generator.clash_classical_ruleset =
      parsed.generate_classical_rule_provider.get();
  policy.generator.provider_proxy_direct =
      parsed.provider_proxy_direct.get(settings.proxyProviderDirect);
  policy.generator.provider_health_check_url =
      settings.proxyProviderHealthCheckUrl;
  // 无论 expand 取何值，均强制使用 Mihomo 新字段名（proxy-groups / rules）
  // 避免因全局配置为旧字段名而导致 Mihomo 无法识别
  policy.generator.clash_new_field_name = true;
  if (parsed.expand_rulesets)
    policy.generator.clash_script = false;
  parsed.explain.expand_rulesets = parsed.expand_rulesets.get(false);

  // Clash defaults to proxy-provider mode, while an explicit list=true keeps
  // the traditional expanded-node behavior.
  policy.generator.nodelist = parsed.generate_node_list.get(false);
  parsed.explain.nodelist = policy.generator.nodelist;
  policy.generator.surge_ssr_path = settings.surgeSSRPath;
  policy.generator.quanx_dev_id = !parsed.device_id.empty()
                                        ? parsed.device_id
                                        : settings.quanXDevID;
  policy.generator.enable_rule_generator = settings.enableRuleGen;
  policy.generator.overwrite_original_rules = settings.overwriteOriginalRules;
  if (!parsed.expand_rulesets)
    policy.generator.managed_config_prefix = settings.managedConfigPrefix;
  parsed.explain.rule_generator_enabled =
      policy.generator.enable_rule_generator;
  parsed.explain.managed_config =
      !policy.generator.managed_config_prefix.empty();

  return "";
}


std::string prepareConversionRequest(Request &request, Response &response,
                                     const Settings &settings,
                                     RuleConversionStats *rule_stats,
                                     ParsedSubRequest &parsed,
                                     EffectiveSubPolicy &policy) {
  std::string error = parseSubRequestArguments(request, response, settings, parsed);
  if (!error.empty())
    return error;
  return buildEffectiveSubPolicy(request, response, settings, rule_stats, parsed,
                                 policy);
}

} // namespace subscription
