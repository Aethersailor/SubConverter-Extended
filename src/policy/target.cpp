#include "target.h"

#include <algorithm>
#include <array>

namespace subscription {

static constexpr TargetDescriptor singleLink(const char *name, const char *label,
                                             SingleLinkTypes types) {
  return {name, label, TargetKind::SingleLink,
          RemoteSubscriptionMode::ServerSideParse, types};
}

// Order is observable in the unsupported-target response.
static constexpr std::array<TargetDescriptor, 22> kTargetDescriptors = {{
    {"clash", "Clash", TargetKind::Clash,
     RemoteSubscriptionMode::ClashProxyProvider},
    {"clashr", "ClashR", TargetKind::ClashR,
     RemoteSubscriptionMode::ClashProxyProvider},
    {"surge", "Surge", TargetKind::Surge,
     RemoteSubscriptionMode::SurgePolicyPath},
    {"quan", "Quantumult", TargetKind::Quan},
    {"quanx", "Quantumult X", TargetKind::QuanX,
     RemoteSubscriptionMode::QuanXServerRemote},
    {"loon", "Loon", TargetKind::Loon,
     RemoteSubscriptionMode::LoonRemoteProxy},
    {"surfboard", "Surfboard", TargetKind::Surfboard,
     RemoteSubscriptionMode::SurfboardPolicyPath},
    {"stash", "Stash", TargetKind::Stash,
     RemoteSubscriptionMode::StashProxyProvider},
    {"mellow", "Mellow", TargetKind::Mellow},
    {"singbox", "sing-box", TargetKind::SingBox},
    singleLink("ss", "SS", SingleLinkType::Shadowsocks),
    {"ssd", "SSD", TargetKind::SSD},
    singleLink("ssr", "SSR", SingleLinkType::ShadowsocksR),
    {"sssub", "SS Subscription", TargetKind::SSSub},
    singleLink("v2ray", "Legacy VMess Subscription", SingleLinkType::VMess),
    {"v2rayn", "v2rayN", TargetKind::V2RayN},
    {"v2rayng", "v2rayNG", TargetKind::V2RayNG},
    {"shadowrocket", "Shadowrocket", TargetKind::Shadowrocket},
    singleLink("trojan", "Trojan", SingleLinkType::Trojan),
    singleLink("vless", "vless", SingleLinkType::VLESS),
    singleLink("hysteria2", "hysteria2", SingleLinkType::Hysteria2),
    singleLink("mixed", "Standard Subscription", SingleLinkType::Mixed),
}};

std::span<const TargetDescriptor> targetDescriptors() {
  return kTargetDescriptors;
}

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
