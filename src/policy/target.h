#ifndef SUBCONVERTER_POLICY_TARGET_H
#define SUBCONVERTER_POLICY_TARGET_H

#include <string>
#include <span>

#include "policy/node.h"
#include "policy/source.h"
#include "policy/surge.h"
#include "policy/target_kind.h"

namespace subscription {

// Resolve the target (including auto) once. Keep its parser and remote
// resource format independent of a particular request's fallback decision.
struct TargetDescriptor {
  const char *name;
  const char *label;
  TargetKind kind;
  RemoteSubscriptionMode remote_subscription_mode =
      RemoteSubscriptionMode::ServerSideParse;
  SingleLinkTypes single_link_types = 0;

  constexpr bool simpleSubscription() const { return isSimpleTarget(kind); }
  constexpr bool ssSub() const { return kind == TargetKind::SSSub; }

  constexpr bool mihomo() const {
    return kind == TargetKind::Clash || kind == TargetKind::ClashR;
  }

  constexpr NodeParserMode parserMode() const {
    return mihomo() ? NodeParserMode::MihomoOnly : NodeParserMode::LegacyOnly;
  }

  constexpr bool nativeRemote() const {
    return !mihomo() &&
           remote_subscription_mode != RemoteSubscriptionMode::ServerSideParse;
  }

  constexpr bool providerUserAgent() const { return kind == TargetKind::Clash; }

  constexpr bool providerHeaders() const {
    return kind == TargetKind::Clash || kind == TargetKind::Stash;
  }

  constexpr bool parseSurgeVless(int version) const {
    return kind == TargetKind::Surge &&
           surgeVersionSupports(version, ProxyType::VLESS);
  }
};

const TargetDescriptor *findTargetDescriptor(const std::string &name);
std::span<const TargetDescriptor> targetDescriptors();
std::string supportedTargets(const std::string &separator);
const char *nodeParserModeName(NodeParserMode mode);
const char *remoteSubscriptionModeName(RemoteSubscriptionMode mode);

} // namespace subscription

#endif
