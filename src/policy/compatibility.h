#ifndef SUBCONVERTER_POLICY_COMPATIBILITY_H
#define SUBCONVERTER_POLICY_COMPATIBILITY_H

#include "policy/decision.h"
#include "policy/group_projection.h"
#include "policy/outcome.h"
#include "policy/rule_plan.h"

namespace subscription {

struct CapabilityDecision {
  Decision decision;
  const char *reason;
};

inline bool probeSettingsLost(const GroupProjection &projection, const GroupOutcome &result) {
  return projection.adjusted_probe ||
         (projection.probe && result.form != GroupForm::Planned);
}

inline CapabilityDecision groupDecision(const GroupProjection *projection,
                                        const GroupOutcome *result = nullptr) {
  if (!projection || (result && !result->emitted))
    return {Decision::Unsupported, "unsupported-group"};
  if (result && !result->remote_references && result->fallback != GroupFallback::None)
    return {Decision::Approximate, "empty-group-fallback"};
  if (result ? probeSettingsLost(*projection, *result) : projection->adjusted_probe)
    return {Decision::Approximate, "probe-loss"};
  if (projection->action == GroupAction::Mapped)
    return {Decision::Approximate, "mapped-group"};
  if (result && result->form != GroupForm::Planned)
    return {Decision::Equivalent, "single-member"};
  return {Decision::Native, ""};
}

inline const char *ruleKind(const PolicyRule &input) {
  if (input.kind == RuleSourceKind::Domain)
    return "domain";
  return input.kind == RuleSourceKind::Final ? "final" : "ruleset";
}

inline const char *ruleAcquisition(const PlannedRule &rule) {
  if (rule.isInline())
    return "inline";
  return rule.delivery == RulesetDelivery::ServerFetched ? "server" : "client";
}

// This describes the option on the ruleset itself, not flags already
// present on individual lines. Stash can also apply it during expansion.
inline bool omitsNoResolve(TargetKind kind, const PlannedRule &rule) {
  if (!rule.options.no_resolve || rule.isInline())
    return false;
  if (kind == TargetKind::Stash && rule.delivery == RulesetDelivery::ServerFetched)
    return false;
  return (kind != TargetKind::Clash && kind != TargetKind::ClashR &&
          kind != TargetKind::Stash) || rule.type() != RULESET_CLASH_IPCIDR;
}

// Planning knows who obtains the input. Only the exporter can confirm the
// final form, including split deliveries and partially filtered sources.
inline CapabilityDecision ruleDecision(const PlannedRule &rule,
                                       const RuleOutcome *result = nullptr) {
  if (!result)
    return {!rule.isInline() && rule.delivery == RulesetDelivery::ServerFetched
                ? Decision::ServerSide : Decision::Native, ""};
  const auto loss = result->emitted() ? Decision::Approximate : Decision::Unsupported;
  if (result->limited)
    return {loss, "rule-limit"};
  if (result->unsupported_format)
    return {loss, "unsupported-format"};
  if (result->empty_source)
    return {loss, "empty-source"};
  if (result->filtered_count)
    return {loss, "filtered-rules"};
  if (result->option_omitted)
    return {loss, "option-omitted"};
  if (result->expanded && (result->direct || result->managed))
    return {Decision::ServerSide, "mixed-delivery"};
  if (result->managed)
    return {Decision::ServerSide, "managed-conversion"};
  if (result->expanded)
    return {Decision::ServerSide, "server-expansion"};
  if (result->direct)
    return {Decision::Native, "client-reference"};
  if (result->inline_rule)
    return {Decision::Native, "inline-rule"};
  return {Decision::Unsupported, "not-emitted"};
}

} // namespace subscription

#endif
