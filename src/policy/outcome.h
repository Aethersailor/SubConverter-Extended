#ifndef SUBCONVERTER_POLICY_OUTCOME_H
#define SUBCONVERTER_POLICY_OUTCOME_H

#include <cstddef>
#include <vector>

#include "policy/source.h"

namespace subscription {

// Evidence from a single conversion. Only ordered positions, enums and
// counts belong here. Never retain subscription links or selector text.
enum class SourceAction { Parse, Client, Import };

struct SourceOutcome {
  SourceKind kind;
  SourceAction action;
};

enum class GroupFallback { None, Direct, AllNodes };
enum class GroupForm { Planned, Static, Builtin };

struct GroupOutcome {
  size_t local_members = 0;
  size_t remote_references = 0;
  GroupFallback fallback = GroupFallback::None;
  GroupForm form = GroupForm::Planned;
  bool emitted = false;
};

// A source can produce both expanded rules and provider references.
struct RuleOutcome {
  bool inline_rule = false;
  bool expanded = false;
  bool direct = false;
  bool managed = false;
};
using RuleOutcomes = std::vector<RuleOutcome>;

struct PolicyOutcomes {
  std::vector<SourceOutcome> sources;
  std::vector<GroupOutcome> groups;
  RuleOutcomes rules;
};

} // namespace subscription

#endif
