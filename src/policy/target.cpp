#include "target.h"

#include <algorithm>
#include <array>

namespace subscription {

// Order is observable in the unsupported-target response.
static constexpr std::array<TargetDescriptor, 22> kTargetDescriptors = {{
    {"clash", TargetKind::Clash, RemoteSubscriptionMode::ClashProxyProvider},
    {"clashr", TargetKind::ClashR, RemoteSubscriptionMode::ClashProxyProvider},
    {"surge", TargetKind::Surge, RemoteSubscriptionMode::SurgePolicyPath},
    {"quan", TargetKind::Quan},
    {"quanx", TargetKind::QuanX, RemoteSubscriptionMode::QuanXServerRemote},
    {"loon", TargetKind::Loon, RemoteSubscriptionMode::LoonRemoteProxy},
    {"surfboard", TargetKind::Surfboard, RemoteSubscriptionMode::SurfboardPolicyPath},
    {"stash", TargetKind::Stash, RemoteSubscriptionMode::StashProxyProvider},
    {"mellow", TargetKind::Mellow},
    {"singbox", TargetKind::SingBox},
    {"ss", TargetKind::Simple, RemoteSubscriptionMode::ServerSideParse,
     SingleLinkType::Shadowsocks},
    {"ssd", TargetKind::Simple},
    {"ssr", TargetKind::Simple, RemoteSubscriptionMode::ServerSideParse,
     SingleLinkType::ShadowsocksR},
    {"sssub", TargetKind::Simple},
    {"v2ray", TargetKind::Simple, RemoteSubscriptionMode::ServerSideParse,
     SingleLinkType::VMess},
    {"v2rayn", TargetKind::Simple},
    {"v2rayng", TargetKind::Simple},
    {"shadowrocket", TargetKind::Simple},
    {"trojan", TargetKind::Simple, RemoteSubscriptionMode::ServerSideParse,
     SingleLinkType::Trojan},
    {"vless", TargetKind::Simple, RemoteSubscriptionMode::ServerSideParse,
     SingleLinkType::VLESS},
    {"hysteria2", TargetKind::Simple, RemoteSubscriptionMode::ServerSideParse,
     SingleLinkType::Hysteria2},
    {"mixed", TargetKind::Simple, RemoteSubscriptionMode::ServerSideParse,
     SingleLinkType::Mixed},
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

std::string supportedTargets(const std::string &separator) {
  std::string result;
  for (const TargetDescriptor &target : kTargetDescriptors) {
    if (!result.empty())
      result += separator;
    result += target.name;
  }
  return result;
}

} // namespace subscription
