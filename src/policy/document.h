#ifndef SUBCONVERTER_POLICY_DOCUMENT_H
#define SUBCONVERTER_POLICY_DOCUMENT_H

#include <cstddef>
#include <map>
#include <optional>
#include <string>

#include "config/proxygroup.h"
#include "policy/rule_spec.h"
#include "policy/selector.h"
#include "policy/target_kind.h"

namespace subscription {

// Limit the structured document independently of any subscription payload.
inline constexpr size_t kMaxPolicyBytes = 1024 * 1024;

struct PolicyRequirements {
  bool reject_unsupported_groups = true;
  bool reject_unsupported_nodes = false;
  bool reject_approximate = false;
  bool deny_subscription_fetch = false;
};

struct PolicyTarget {
  std::string base;
  bool prefer_native = true;
  int minimum_version = 0;
  std::string health_url;
  int health_interval = 300;
};

struct PolicyGroup {
  ProxyGroupConfig config;
  GroupSelectors members;
  // Group references use input positions, independent of display names and
  // any target-specific omissions. Multiple edges retain their input order.
  std::vector<size_t> references;
};

struct PolicyDocument {
  std::vector<PolicyGroup> groups;
  PolicyRules rules;
  std::map<TargetKind, PolicyTarget> targets;
  PolicyRequirements requirements;

  const PolicyTarget *targetFor(TargetKind kind) const;
  const std::string &destination(const PolicyRule &rule) const noexcept {
    return rule.group_index ? groups[*rule.group_index].config.Name : rule.group;
  }
  uint64_t retainedBytes() const noexcept;
};

// Parse the explicit sce/v1 dialect without issuing requests or invoking
// the legacy template renderer. Parse failures must not expose input text.
std::optional<PolicyDocument> parsePolicyDocument(const std::string &content,
                                                  size_t max_rulesets);

} // namespace subscription

#endif
