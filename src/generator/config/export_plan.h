#ifndef SUBCONVERTER_EXPORT_PLAN_H
#define SUBCONVERTER_EXPORT_PLAN_H

#include "policy/group_plan.h"
#include "policy/outcome.h"

namespace subscription {

// A short-lived binding for one serialization. The shared group plan stays
// immutable and legacy proxyTo* callers need no diagnostic storage.
class ExportPlan {
public:
  ExportPlan(const GroupPlan &groups, PolicyOutcomes *outcomes = nullptr)
      : groups_(groups), outcomes_(outcomes) {}
  ExportPlan(GroupPlan &&, PolicyOutcomes * = nullptr) = delete;

  static ExportPlan unplanned() {
    static const GroupPlan empty;
    return ExportPlan(empty);
  }

  NodeTrace node(const std::vector<Proxy> &input, const Proxy &item) const {
    if (!outcomes_ || outcomes_->nodes.empty())
      return {};
    // Exporters visit the input vector in place. Filtering and expansion
    // (including multi-peer output) must not renumber later entries.
    const auto index = static_cast<size_t>(&item - input.data());
    if (index >= outcomes_->nodes.size())
      return {};
    auto &slot = outcomes_->nodes[index];
    slot = NodeOutcome{item.Type};
    return NodeTrace(slot);
  }

  const ProxyGroupConfigs &configs() const { return groups_.configs(); }
  const std::vector<PlannedGroup> &entries() const { return groups_.entries(); }
  bool structured() const { return groups_.structured(); }
  void validateNodeNames(const std::unordered_set<std::string_view> &names) const {
    groups_.validateNodeNames(names);
  }
  bool tracing() const { return outcomes_ != nullptr; }
  // Count all emitted nodes, including those outside the detail window.
  void recordTls13(NodeTrace trace, const tribool &requested, const tribool &source) const {
    if (outcomes_ && !requested.is_undef()) {
      ++outcomes_->tls13_written;
      trace.option(NodeField::Tls13, requested, source);
    }
  }
  MihomoOptionOutcomes *mihomoOptions() const {
    return outcomes_ ? &outcomes_->mihomo : nullptr;
  }
  RuleOutcomes *ruleOutcomes() const {
    return outcomes_ ? &outcomes_->rules : nullptr;
  }

  void recordGroup(const PlannedGroup &entry, size_t local, size_t remote,
                   GroupFallback fallback = GroupFallback::None,
                   GroupForm form = GroupForm::Planned) const {
    if (!outcomes_)
      return;
    outcomes_->groups.at(entry.input_index) = {local, remote, fallback, form, true};
  }

private:
  const GroupPlan &groups_;
  PolicyOutcomes *outcomes_;
};

} // namespace subscription

#endif
