#ifndef SUBCONVERTER_POLICY_GROUP_PROJECTION_H
#define SUBCONVERTER_POLICY_GROUP_PROJECTION_H

#include <algorithm>
#include <array>
#include <string_view>

#include "config/proxygroup.h"
#include "policy/target_kind.h"

namespace subscription {

// Mihomo registers these before reading proxies and groups. GLOBAL can
// be supplied as a group, but replaces a node of that name at load time.
inline constexpr std::array<std::string_view, 6> mihomoBuiltinPolicies = {
    "DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "PASS-RULE"};

inline bool mihomoReservedName(std::string_view name) {
  return std::find(mihomoBuiltinPolicies.begin(), mihomoBuiltinPolicies.end(), name) !=
         mihomoBuiltinPolicies.end();
}

inline constexpr std::array<std::string_view, 4> stashBuiltinPolicies = {
    "DIRECT", "REJECT", "REJECT-DROP", "PASS"};

inline bool stashReservedName(std::string_view name) {
  return std::find(stashBuiltinPolicies.begin(), stashBuiltinPolicies.end(), name) !=
         stashBuiltinPolicies.end();
}

// Local output and native subscription support are independent. For example,
// Surge emits Smart groups but cannot attach a policy-path to one.
enum class GroupAction { Skip, Reject, Native, Mapped, SSID };
enum class RemoteGroupPolicy { Check, Skip, RejectDynamic, Reject };

struct GroupProjection {
  GroupAction action = GroupAction::Skip;
  const char *type = "";
  bool probe = false; // Write the configured probe settings, not client defaults.
  RemoteGroupPolicy remote = RemoteGroupPolicy::Check;
  bool adjusted_probe = false;
  bool name_overridden = false;
};

constexpr bool collapsesBuiltinProbe(TargetKind target, const GroupProjection &projection) {
  return projection.probe && (target == TargetKind::Surge || target == TargetKind::Surfboard);
}

// Decide before evaluating selectors. Member-count fallbacks, SSID syntax and
// target-specific option formatting still depend on the individual exporter.
constexpr GroupProjection projectGroup(TargetKind target, ProxyGroupType type,
                                       int surge_version = 3) {
  using Action = GroupAction;
  using Remote = RemoteGroupPolicy;
  using Group = ProxyGroupType;
  const char *name = proxyGroupTypeName(type);
  const bool probe = type == Group::URLTest || type == Group::Fallback ||
                     type == Group::LoadBalance;
  const bool common = type == Group::Select || probe;

  switch (target) {
  case TargetKind::Clash:
  case TargetKind::ClashR:
    if (type == Group::Smart)
      return {Action::Mapped, proxyGroupTypeName(Group::URLTest), true};
    if (common || type == Group::Relay)
      return {Action::Native, name, probe};
    break;

  case TargetKind::Surge:
  case TargetKind::Surfboard:
  case TargetKind::Loon:
    if (type == Group::SSID)
      return {Action::SSID, name, false, Remote::RejectDynamic};
    if (type == Group::Smart && target != TargetKind::Loon)
      return {Action::Native, name, false, Remote::RejectDynamic};
    if (type == Group::Relay || type == Group::Smart)
      return {.remote = Remote::RejectDynamic};
    if (type == Group::LoadBalance) {
      if (target == TargetKind::Surge && surge_version < 1)
        return {};
      return {Action::Native, name, target != TargetKind::Surfboard};
    }
    if (common)
      return {Action::Native, name, probe};
    break;

  case TargetKind::Stash:
    if (type == Group::Smart || type == Group::SSID)
      return {Action::Reject, "", false, Remote::Reject};
    if (type == Group::Relay)
      return {Action::Native, name, false, Remote::RejectDynamic};
    if (common)
      return {Action::Native, name};
    break;

  case TargetKind::Quan:
    if (type == Group::SSID)
      return {Action::SSID, "wifi"};
    if (type == Group::Fallback)
      return {Action::Mapped, "static"};
    if (type == Group::Select)
      return {Action::Native, "static"};
    if (type == Group::URLTest)
      return {Action::Native, "auto"};
    if (type == Group::LoadBalance)
      return {Action::Native, "balance, round-robin"};
    break;

  case TargetKind::QuanX:
    if (type == Group::SSID)
      return {Action::SSID, name, false, Remote::Skip};
    if (type == Group::Relay || type == Group::Smart)
      return {.remote = Remote::Skip};
    if (type == Group::Select)
      return {Action::Native, "static"};
    if (type == Group::URLTest)
      return {Action::Native, "url-latency-benchmark", true};
    if (type == Group::Fallback)
      return {Action::Native, "available", true};
    if (type == Group::LoadBalance)
      return {Action::Native, "round-robin", true};
    break;

  case TargetKind::Mellow:
    if (common)
      return {Action::Mapped, "latency"};
    break;

  case TargetKind::SingBox:
    if (type == Group::Select)
      return {Action::Native, "selector"};
    if (type == Group::URLTest)
      return {Action::Native, "urltest", true};
    if (type == Group::Fallback || type == Group::LoadBalance)
      return {Action::Mapped, "urltest"};
    break;

  case TargetKind::SingleLink:
  case TargetKind::SSD:
  case TargetKind::SSSub:
  case TargetKind::V2RayN:
  case TargetKind::V2RayNG:
  case TargetKind::Shadowrocket:
    break;
  }
  return {};
}

// The structured schema requires a URL and interval for every probe. Some
// native group types use the client's global probe instead. Keep this loss
// distinct from a type mapping and from runtime membership decisions.
inline bool losesProbeOptions(TargetKind target, const ProxyGroupConfig &group) {
  if (group.Url.empty())
    return false;
  using Type = ProxyGroupType;
  switch (target) {
  case TargetKind::Stash:
  case TargetKind::Quan:
  case TargetKind::QuanX:
  case TargetKind::Mellow:
    return true;
  case TargetKind::SingBox:
    return group.Type != Type::URLTest || group.Timeout > 0;
  case TargetKind::Surfboard:
    return group.Type == Type::Smart || group.Type == Type::LoadBalance ||
           !group.Url.starts_with("http://") ||
           (group.Type != Type::URLTest && group.Tolerance > 0);
  case TargetKind::Surge:
    return group.Type == Type::Smart || group.Type == Type::LoadBalance;
  case TargetKind::Loon:
    return group.Type == Type::URLTest ? group.Timeout > 0 : group.Tolerance > 0;
  default:
    return false;
  }
}

} // namespace subscription

#endif
