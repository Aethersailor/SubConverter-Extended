#ifndef SUBCONVERTER_POLICY_RULE_SPEC_H
#define SUBCONVERTER_POLICY_RULE_SPEC_H

#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "config/ruleset.h"

enum class RulesetDelivery
{
    ServerFetched,
    NativeStashProvider,
    ClashProvider,
    StructuredInline
};

enum class RulesetRefreshMode
{
    FetchAll,
    PreferNativeStashProviders,
    PreferClashProviders,
    PreferClashClassicalProviders
};

namespace subscription {

enum class RuleSourceKind { Ruleset, Final, LegacyInline, Domain };

// An omitted format and an explicit "surge" have the same syntax but
// different URLs when a client fetches a converted ruleset later.
struct PolicyRule {
  // A document resolves the destination by ID. The renderer needs the
  // display name only after the target has accepted that group.
  std::optional<size_t> group_index;
  std::string group;
  RuleSourceKind kind = RuleSourceKind::Ruleset;
  std::string source;
  std::optional<ruleset_type> format;
  Integer interval = 86400;
  RulesetOptions options;
};

using PolicyRules = std::vector<PolicyRule>;

std::optional<ruleset_type> ruleFormat(std::string_view name);

} // namespace subscription

#endif
