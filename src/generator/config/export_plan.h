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

  const ProxyGroupConfigs &configs() const { return groups_.configs(); }
  const std::vector<PlannedGroup> &entries() const { return groups_.entries(); }
  bool structured() const { return groups_.structured(); }
  bool tracing() const { return outcomes_ != nullptr; }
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
    // Each exporter visits the original entries by reference in input order.
    const auto index = static_cast<size_t>(&entry - entries().data());
    outcomes_->groups.at(index) = {local, remote, fallback, form, true};
  }

private:
  const GroupPlan &groups_;
  PolicyOutcomes *outcomes_;
};

} // namespace subscription

#endif
