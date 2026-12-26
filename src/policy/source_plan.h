#ifndef SUBCONVERTER_POLICY_SOURCE_PLAN_H
#define SUBCONVERTER_POLICY_SOURCE_PLAN_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "policy/source.h"

namespace subscription {

class GroupPlan;
struct TargetContext;

struct SourcePlanOptions {
  bool surge_policy_path;
  bool surfboard_policy_path;
  bool loon_remote_proxy;
};

struct RemoteResourceName {
  std::string value;
  bool suffixed = false;
  bool generated = false;
};

struct PlannedRemote {
  size_t index;
  RemoteResourceName selection;
};

// Catalog positions are the original group IDs even on a server-side fallback.
// Only remotes are delivered to the client. All other entries are parsed locally.
struct SourceDeliveryPlan {
  SourceCatalog sources;
  std::vector<PlannedRemote> remotes;
  RemoteSubscriptionMode mode = RemoteSubscriptionMode::ServerSideParse;
  std::string reason = "target-default";
  bool native_target = false;

  uint64_t retainedBytes() const noexcept;
};

SourceDeliveryPlan planSources(const TargetContext &target, const GroupPlan &groups,
                               SourcePlanOptions options);
SourceDeliveryPlan planSources(const TargetContext &target, const GroupPlan &groups,
                               SourcePlanOptions options, SourceCatalog sources);

enum class SourceError {
  None,
  Prefix,
  IntervalScope,
  ProxyDirectScope,
  PolicyPathInterval,
  UnsafeRemoteUrl,
};

SourceError validateSource(const SourceSpec &source, RemoteSubscriptionMode mode);

// Loon and Stash need names for group preflight. Allocate the other aliases
// only after configured inserts and source validation have succeeded.
void assignRemoteNames(SourceDeliveryPlan &plan);

} // namespace subscription

#endif
