#include "source.h"

#include <string_view>
#include <utility>

#include "config/proxy_provider_interval.h"
#include "config/proxy_provider_user_agent.h"
#include "parser/mihomo_scheme_utils.h"
#include "parser/subparser.h"
#include "utils/regexp.h"
#include "utils/string.h"
#include "utils/urlencode.h"

namespace subscription {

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
      // For names the first nonempty value wins. Repeated transport
      // options below are errors even when both values agree.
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
  // An encoded comma can hide the delimiter until parseTaggedLink
  // retries with a decoded prefix. Leave that input eligible for retry.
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
  const std::string lower = toLower(input);
  if (lower.starts_with("node%3a"))
    return true;

  // Only decode a whole link when its prefix needs decoding. Escapes in
  // the URL itself must otherwise survive for the destination parser.
  std::string_view prefix = lower;
  const bool bracketed = prefix.starts_with("%3c");
  if (bracketed)
    prefix.remove_prefix(3);
  for (std::string_view name : {"tag", "provider", "interval", "proxy_direct",
                                "ua", "dialer-proxy"}) {
    if (!prefix.starts_with(name))
      continue;
    const auto delimiter = prefix.substr(name.size());
    if (delimiter.starts_with("%3a"))
      return true;
    return delimiter.starts_with(':') &&
           (bracketed || delimiter.find("%2c") != std::string_view::npos);
  }
  return false;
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

const TaggedLink &SourceSpec::options() const {
  static const TaggedLink plain;
  return prefixed ? *prefixed : plain;
}

const std::string &SourceSpec::link() const {
  return prefixed ? prefixed->link : original;
}

TaggedLink SourceSpec::takeLink() {
  if (prefixed) {
    if (prefixed->link.empty())
      prefixed->link = regTrim(original);
    return std::move(*prefixed);
  }
  TaggedLink item;
  item.link = std::move(original);
  return item;
}

// Classify for the requested backend before deciding whether it can be used.
// A fallback to server parsing must not reinterpret native-only prefixes.
static SourceKind classifyLink(const TaggedLink &tagged,
                               RemoteSubscriptionMode mode) {
  const std::string &link = tagged.link;
  if (mode == RemoteSubscriptionMode::ClashProxyProvider) {
    if (tagged.has_node)
      return SourceKind::Node;
    if (mihomo::isHttpSchemeLink(link))
      return SourceKind::RemoteSubscription;
    if (link.starts_with("data:"))
      return SourceKind::InlineSubscription;
    return mihomo::isSupportedNonHttpSchemeLink(link) ? SourceKind::Node
                                                     : SourceKind::Unknown;
  }
  if (mode == RemoteSubscriptionMode::ServerSideParse)
    return SourceKind::Node;
  if (regTrim(link).starts_with("!!import:"))
    return SourceKind::Import;
  if (!mihomo::isHttpSchemeLink(link))
    return SourceKind::Node;
  if (isLegacyHttpProxyUri(link))
    return SourceKind::LegacyHttpNode;
  const std::string lower = toLower(link);
  if (lower.starts_with("https://t.me/socks") ||
      lower.starts_with("https://t.me/http"))
    return SourceKind::Node;
  const bool interval_marks_subscription =
      mode != RemoteSubscriptionMode::LoonRemoteProxy &&
      mode != RemoteSubscriptionMode::SurfboardPolicyPath && tagged.has_interval;
  return tagged.has_provider || interval_marks_subscription ||
                 mihomo::httpHasSubscriptionPath(link)
             ? SourceKind::RemoteSubscription
             : SourceKind::Node;
}

SourceCatalog classifySources(const std::string &url, RemoteSubscriptionMode mode) {
  const auto items = split(url, '|');
  SourceCatalog catalog;
  catalog.reserve(items.size());
  for (const auto item : items) {
    SourceSpec &source = catalog.emplace_back();
    source.original = item;
    TaggedLink tagged = parseTaggedLink(regTrim(source.original));
    source.kind = classifyLink(tagged, mode);
    // Successful prefix extraction always consumes part of the original.
    // Retain normalized spellings too, including empty and malformed links.
    if (tagged.error != TaggedLink::Error::None || tagged.link != item)
      source.prefixed = std::make_unique<TaggedLink>(std::move(tagged));
  }
  return catalog;
}

} // namespace subscription
