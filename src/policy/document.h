#ifndef SUBCONVERTER_POLICY_DOCUMENT_H
#define SUBCONVERTER_POLICY_DOCUMENT_H

#include <cstddef>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "config/proxygroup.h"
#include "policy/rule_spec.h"
#include "policy/selector.h"
#include "policy/target_kind.h"

namespace subscription {

// Limit the structured document independently of any subscription payload.
inline constexpr size_t kMaxPolicyBytes = 1024 * 1024;
inline constexpr size_t kMaxPolicyLayers = 8;

struct PolicyRequirements {
  bool reject_unsupported_groups = true;
  bool reject_unsupported_nodes = false;
  bool reject_empty_groups = false;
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
  bool name_overridden = false;
};

struct PolicyDocument {
  std::vector<PolicyGroup> groups;
  PolicyRules rules;
  std::map<TargetKind, PolicyTarget> targets;
  PolicyRequirements requirements;
  size_t override_layers = 0;
  size_t prepended_rules = 0;

  const PolicyTarget *targetFor(TargetKind kind) const;
  const std::string &destination(const PolicyRule &rule) const noexcept {
    return rule.group_index ? groups[*rule.group_index].config.Name : rule.group;
  }
  uint64_t retainedBytes() const noexcept;
};

struct PolicyOverrides {
  std::string parent;
  std::map<std::string, std::string> names;
  PolicyRules prepend;

  uint64_t retainedBytes() const noexcept;
};

enum class PolicyReadStatus { Invalid, NeedsParent, Complete };

// One reader per explicit request. Keep typed changes, never a YAML graph
// or a fetch callback, while the transport resolves a parent.
class PolicyReader {
public:
  PolicyReadStatus read(const std::string &root_path, const std::string &content,
                        size_t max_rulesets, PolicyDocument &result);
  const PolicyOverrides &pending() const { return layers_.back(); }
  const char *error() const noexcept { return error_; }

private:
  std::vector<PolicyOverrides> layers_;
  size_t bytes_ = 0;
  size_t nodes_ = 0;
  size_t prepended_ = 0;
  const char *error_ = "invalid-policy";
};

// Parse the explicit sce/v1 dialect without issuing requests or invoking
// the legacy template renderer. Parse failures must not expose input text.
std::optional<PolicyDocument> parsePolicyDocument(const std::string &content,
                                                  size_t max_rulesets);

} // namespace subscription

#endif
