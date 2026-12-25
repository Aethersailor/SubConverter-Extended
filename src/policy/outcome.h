#ifndef SUBCONVERTER_POLICY_OUTCOME_H
#define SUBCONVERTER_POLICY_OUTCOME_H

#include <cstddef>
#include <cstdint>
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

enum class GroupFallback { None, Direct, AllNodes, Reject };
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

// Count canonical mappings only. Provider overrides describe resources,
// whose node values are not visible to the converter.
struct NodeOptionOutcome {
  size_t applied = 0;
  size_t fixed = 0;
  size_t unsupported = 0;
  size_t http_specific = 0;
  size_t true_count = 0;
  size_t false_count = 0;
  size_t no_boolean = 0;
  size_t provider_overrides = 0;
};

struct MihomoOptionOutcomes {
  NodeOptionOutcome udp;
  NodeOptionOutcome skip_cert_verify;
  NodeOptionOutcome tfo;
};

struct PolicyOutcomes {
  std::vector<SourceOutcome> sources;
  std::vector<GroupOutcome> groups;
  RuleOutcomes rules;
  MihomoOptionOutcomes mihomo;

  // Only the source array exists while the owner is waiting for inputs.
  uint64_t inputBytes() const noexcept {
    return sizeof(PolicyOutcomes) + sources.capacity() * sizeof(SourceOutcome);
  }
};

} // namespace subscription

#endif
