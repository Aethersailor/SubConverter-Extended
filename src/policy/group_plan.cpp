#include "group_plan.h"

#include <utility>

#include "policy/document.h"

namespace subscription {

void GroupPlan::validateNodeNames(const std::unordered_set<std::string_view> &names) const {
  if (!structured() || names.empty())
    return;
  // Only the exporter knows the names after protocol filtering, prefixes
  // and deduplication. Node names must remain distinct from both builtins
  // and group references, including groups inherited without a rename.
  if (names.contains("DIRECT") || names.contains("REJECT"))
    throw PolicyNameConflict{};
  for (const auto &entry : entries_)
    if (names.contains(entry.config.Name))
      throw PolicyNameConflict{};
}

GroupPlan::GroupPlan(const ProxyGroupConfigs &groups, TargetKind kind, int version)
    : configs_(groups) {
  if (isSimpleTarget(kind))
    return;
  legacy_selectors_.reserve(configs_.size());
  entries_.reserve(configs_.size());
  for (const auto &group : configs_) {
    auto projection = projectGroup(kind, group.Type, version);
    // SSID values are literal network mappings. Remote preflight still
    // examines their original spelling before deciding whether to fall back.
    const auto &members = legacy_selectors_.emplace_back(
        parseGroupSelectors(group.Proxies));
    entries_.push_back({group, projection, members, entries_.size()});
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

GroupPlanResult planDocumentGroups(const std::shared_ptr<const PolicyDocument> &document,
                                   TargetKind kind, int version, bool singbox_clash_modes) {
  using Error = GroupPlanError;
  const auto &groups = document->groups;
  const auto &limits = document->requirements;
  GroupAdjustments changes;
  std::vector<bool> skipped(groups.size());
  std::vector<PlannedGroup> selected;
  selected.reserve(groups.size());
  for (size_t index = 0; index < groups.size(); ++index) {
    const auto &group = groups[index].config;
    const auto &members = groups[index].members;
    if (kind == TargetKind::SingBox && singbox_clash_modes && group.Name == "GLOBAL")
      return {Error::GlobalConflict, nullptr, index};
    auto projection = projectGroup(kind, group.Type, version);
    projection.name_overridden = groups[index].name_overridden;
    if (projection.action == GroupAction::Skip || projection.action == GroupAction::Reject) {
      if (limits.reject_unsupported_groups)
        return {Error::UnsupportedType, nullptr, index};
      skipped[index] = true;
      ++changes.skipped;
      continue;
    }
    if (((kind == TargetKind::Clash || kind == TargetKind::ClashR) &&
         mihomoReservedName(group.Name)) ||
        (kind == TargetKind::Stash && stashReservedName(group.Name)))
      return {Error::ReservedName, nullptr, index};
    if (projection.action == GroupAction::Mapped) {
      if (limits.reject_approximate)
        return {Error::MappingDisallowed, nullptr, index};
      ++changes.mapped;
    }
    // A single explicit builtin cannot acquire any local or remote
    // members. Surge and Surfboard emit it as a proxy, without a probe.
    const bool builtin_only =
        collapsesBuiltinProbe(kind, projection) && members.size() == 1 &&
        members.front().kind == SelectorKind::Literal &&
        (members.front().literalValue() == "DIRECT" ||
         members.front().literalValue() == "REJECT");
    projection.adjusted_probe = builtin_only || losesProbeOptions(kind, group);
    if (projection.adjusted_probe) {
      if (limits.reject_approximate)
        return {Error::ProbeLoss, nullptr, index};
      ++changes.adjusted_probes;
    }
    for (const auto &member : members) {
      if (member.kind != SelectorKind::Literal)
        continue;
      if (kind == TargetKind::Mellow)
        return {Error::EndpointReference, nullptr, index};
      if (kind == TargetKind::SingBox && member.literalValue() == "REJECT")
        return {Error::RejectMember, nullptr, index};
    }
    selected.push_back({group, projection, members, index});
  }

  // Only surviving groups and rules need a valid destination. Check the
  // original IDs so a forward reference cannot move when a group is skipped.
  if (changes.skipped) {
    if (selected.empty())
      return {Error::DanglingReference, nullptr};
    for (const auto &entry : selected)
      for (const size_t destination : groups[entry.input_index].references)
        if (skipped[destination])
          return {Error::DanglingReference, nullptr, entry.input_index};
    for (size_t i = 0; i < document->rules.size(); ++i) {
      const auto &rule = document->rules[i];
      if (rule.group_index && skipped[*rule.group_index])
        return {Error::DanglingReference, nullptr, std::nullopt, i};
    }
  }
  if (kind == TargetKind::SingBox)
    for (size_t i = 0; i < document->rules.size(); ++i)
      if (document->rules[i].group == "REJECT")
        return {Error::RejectDestination, nullptr, std::nullopt, i};

  return {Error::None,
          std::make_shared<const GroupPlan>(document, std::move(selected), changes)};
}

namespace {

uint64_t groupBytes(const ProxyGroupConfigs &groups) {
  auto storage = [](const std::string &text) {
    return text.capacity() > std::string().capacity() ? text.capacity() + 1 : 0;
  };
  uint64_t bytes = groups.size() * sizeof(ProxyGroupConfig);
  for (const auto &group : groups) {
    bytes += storage(group.Name) + storage(group.Url);
    for (const auto *values : {&group.Proxies, &group.UsingProvider}) {
      bytes += values->size() * sizeof(std::string);
      for (const auto &value : *values)
        bytes += storage(value);
    }
  }
  return bytes;
}

} // namespace

uint64_t GroupPlan::minimumLegacyBytes(const ProxyGroupConfigs &groups,
                                       TargetKind kind) noexcept {
  uint64_t bytes = sizeof(GroupPlan) + groupBytes(groups);
  if (!isSimpleTarget(kind)) {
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
