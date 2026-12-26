#ifndef SUBCONVERTER_POLICY_GROUP_PLAN_H
#define SUBCONVERTER_POLICY_GROUP_PLAN_H

#include <cstdint>
#include <memory>
#include <ranges>
#include <optional>
#include <string_view>
#include <unordered_set>

#include "policy/group_projection.h"
#include "policy/selector.h"

namespace subscription {

struct PolicyDocument;
struct PolicyNameConflict {};

// One entry per selected group, in input order, including duplicates.
struct PlannedGroup {
  const ProxyGroupConfig &config;
  GroupProjection projection;
  const GroupSelectors *typed_members;
  size_t input_index;

  // The policy document already owns typed members. Legacy templates store
  // the exact spellings in config.Proxies. Decode one selector at a time so
  // a large group never retains a second, expanded array across source waits.
  auto selectors() const {
    const size_t count = typed_members ? typed_members->size() : config.Proxies.size();
    return std::views::iota(size_t{0}, count) |
           std::views::transform([this](size_t i) {
             return typed_members ? (*typed_members)[i] : ParsedSelector(config.Proxies[i]);
           });
  }
};

struct GroupAdjustments {
  size_t mapped = 0;
  size_t skipped = 0;
  size_t adjusted_probes = 0;
};

// A conversion can suspend and rebuild its mutable state. Keep the metadata
// and selector storage alive with the plan, independent of any one pass.
class GroupPlan {
public:
  GroupPlan() = default;
  GroupPlan(ProxyGroupConfigs groups, TargetKind kind, int version = 3);
  GroupPlan(std::shared_ptr<const PolicyDocument> document,
            std::vector<PlannedGroup> selected, GroupAdjustments changes);
  GroupPlan(const GroupPlan &) = delete;
  GroupPlan &operator=(const GroupPlan &) = delete;

  static uint64_t minimumLegacyBytes(const ProxyGroupConfigs &groups,
                                     TargetKind kind) noexcept;
  uint64_t retainedBytes() const noexcept;
  bool structured() const { return document_ != nullptr; }
  void validateNodeNames(const std::unordered_set<std::string_view> &names) const;

  const ProxyGroupConfigs &configs() const { return configs_; }
  const std::vector<PlannedGroup> &entries() const { return entries_; }
  const GroupAdjustments &adjustments() const { return changes_; }

private:
  std::shared_ptr<const PolicyDocument> document_;
  ProxyGroupConfigs configs_;
  std::vector<PlannedGroup> entries_;
  GroupAdjustments changes_;
};

enum class GroupPlanError {
  None,
  GlobalConflict,
  ReservedName,
  UnsupportedType,
  MappingDisallowed,
  ProbeLoss,
  EndpointReference,
  RejectMember,
  DanglingReference,
  RejectDestination,
};

struct GroupPlanResult {
  GroupPlanError error;
  std::shared_ptr<const GroupPlan> groups;
  std::optional<size_t> group_index = std::nullopt;
  std::optional<size_t> rule_index = std::nullopt;
};

GroupPlanResult planDocumentGroups(const std::shared_ptr<const PolicyDocument> &document,
                                   TargetKind kind, int version, bool singbox_clash_modes);

} // namespace subscription

#endif
