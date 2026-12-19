#ifndef SUBCONVERTER_POLICY_SOURCE_H
#define SUBCONVERTER_POLICY_SOURCE_H

#include <memory>
#include <string>
#include <vector>

#include "config/proxy_provider_direct.h"

namespace subscription {

enum class RemoteSubscriptionMode {
  ServerSideParse,
  ClashProxyProvider,
  QuanXServerRemote,
  SurgePolicyPath,
  SurfboardPolicyPath,
  LoonRemoteProxy,
  StashProxyProvider,
};

struct TaggedLink {
  enum class Error {
    None,
    InvalidInterval,
    DuplicateInterval,
    InvalidProxyDirect,
    DuplicateProxyDirect,
    InvalidUserAgent,
    DuplicateUserAgent,
    InvalidDialerProxy,
    DuplicateDialerProxy,
    InvalidNode,
  };

  std::string tag;
  std::string provider;
  std::string link;
  std::string user_agent;
  std::string dialer_proxy;
  int interval = 0;
  bool proxy_direct = kDefaultProxyProviderDirect;
  bool has_tag = false;
  bool has_provider = false;
  bool has_interval = false;
  bool has_proxy_direct = false;
  bool has_node = false;
  bool has_user_agent = false;
  bool link_decoded = false;
  Error error = Error::None;
};

TaggedLink parseTaggedLink(const std::string &input);

enum class SourceKind {
  Node,
  LegacyHttpNode,
  InlineSubscription,
  RemoteSubscription,
  Import,
  Unknown,
};

// A request item keeps its original spelling until the delivery mode is known.
// Plain entries need no copy of the URL or separate prefix storage.
struct SourceSpec {
  std::string original;
  std::unique_ptr<TaggedLink> prefixed;
  SourceKind kind = SourceKind::Node;

  const TaggedLink &options() const;
  const std::string &link() const;
  TaggedLink takeLink();
};

// Position in the catalog is the unexpanded request group ID. Never sort or
// deduplicate it, even when several entries share a fetch.
using SourceCatalog = std::vector<SourceSpec>;
SourceCatalog classifySources(const std::string &url, RemoteSubscriptionMode mode);

} // namespace subscription

#endif
