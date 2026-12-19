#include "group_plan.h"

#include <utility>

namespace subscription {

GroupPlan::GroupPlan(const ProxyGroupConfigs &groups, TargetKind kind, int version)
    : configs_(groups) {
  if (kind == TargetKind::Simple)
    return;
  legacy_selectors_.reserve(configs_.size());
  entries_.reserve(configs_.size());
  for (const auto &group : configs_) {
    auto projection = projectGroup(kind, group.Type, version);
    // SSID values are literal network mappings. Remote preflight still
    // examines their original spelling before deciding whether to fall back.
    const auto &members = legacy_selectors_.emplace_back(
        parseGroupSelectors(group.Proxies));
    entries_.push_back({group, projection, members});
  }
}

GroupPlan::GroupPlan(std::shared_ptr<const PolicyDocument> document,
                     std::vector<PlannedGroup> selected, GroupAdjustments changes)
    : document_(std::move(document)), entries_(std::move(selected)),
      changes_(changes) {
  // Document groups own their typed members. Only copy the small metadata
  // projection required by template defaults and resource-name reservation.
  configs_.reserve(entries_.size());
  for (const auto &entry : entries_)
    configs_.push_back(entry.config);
}

namespace {

uint64_t groupBytes(const ProxyGroupConfigs &groups) {
  uint64_t bytes = groups.size() * sizeof(ProxyGroupConfig);
  for (const auto &group : groups) {
    bytes += group.Name.capacity() + group.Url.capacity();
    for (const auto *values : {&group.Proxies, &group.UsingProvider}) {
      bytes += values->size() * sizeof(std::string);
      for (const auto &value : *values)
        bytes += value.capacity();
    }
  }
  return bytes;
}

} // namespace

uint64_t GroupPlan::minimumLegacyBytes(const ProxyGroupConfigs &groups,
                                       TargetKind kind) noexcept {
  uint64_t bytes = sizeof(GroupPlan) + groupBytes(groups);
  if (kind != TargetKind::Simple) {
    bytes += groups.size() * (sizeof(PlannedGroup) + sizeof(GroupSelectors));
    for (const auto &group : groups)
      bytes += static_cast<uint64_t>(group.Proxies.size()) * sizeof(ParsedSelector);
  }
  return bytes;
}

uint64_t GroupPlan::retainedBytes() const noexcept {
  uint64_t bytes = sizeof(GroupPlan) + groupBytes(configs_) +
                   entries_.capacity() * sizeof(PlannedGroup) +
                   legacy_selectors_.capacity() * sizeof(GroupSelectors);
  // Structured members are already owned and charged by the policy document.
  for (const auto &selectors : legacy_selectors_)
    bytes += selectorStorageBytes(selectors);
  return bytes;
}

} // namespace subscription
