#ifndef SUBCONVERTER_POLICY_RULE_PROJECTION_H
#define SUBCONVERTER_POLICY_RULE_PROJECTION_H

#include "policy/rule_spec.h"
#include "policy/target_kind.h"

namespace subscription {

constexpr const char *clashRulesetBehavior(ruleset_type type) {
  switch (type) {
  case RULESET_CLASH_DOMAIN:
    return "domain";
  case RULESET_CLASH_IPCIDR:
    return "ipcidr";
  case RULESET_CLASH_CLASSICAL:
    return "classical";
  default:
    return nullptr;
  }
}

constexpr bool isClashRuleset(ruleset_type type) {
  return clashRulesetBehavior(type) != nullptr;
}

constexpr bool requiresLocalExpansion(ruleset_type type, RulesetRefreshMode mode) {
  return isClashRuleset(type) &&
         (mode == RulesetRefreshMode::PreferClashProviders ||
          mode == RulesetRefreshMode::PreferClashClassicalProviders);
}

// Literal [] rules bypass path resolution and ruleset conversion.
enum class IniRulePath { Missing, Local, Link };
enum class IniRuleAction { Skip, Expand, Direct, Managed };

struct IniRuleTarget {
  TargetKind kind;
  const char *section = "Rule";
  const char *remote_section = nullptr;
  bool surge_rule_sets = false;

  constexpr bool quantumult() const {
    return kind == TargetKind::Quan || kind == TargetKind::QuanX;
  }

  constexpr bool ipv6() const { return kind != TargetKind::Quan; }

  constexpr bool nativeQuanX(ruleset_type type) const {
    return kind == TargetKind::QuanX && type == RULESET_QUANX;
  }

  constexpr IniRuleAction project(ruleset_type type, IniRulePath path,
                                  bool managed) const {
    if (path == IniRulePath::Missing)
      return IniRuleAction::Skip;
    // Loon passes remote links through regardless of the declared syntax.
    if (path == IniRulePath::Link &&
        (kind == TargetKind::Loon || nativeQuanX(type) ||
         (surge_rule_sets && type == RULESET_SURGE)))
      return IniRuleAction::Direct;
    if (managed && (surge_rule_sets || remote_section))
      return IniRuleAction::Managed;
    return IniRuleAction::Expand;
  }
};

// Decode the shared INI exporter's legacy version argument in one place.
constexpr IniRuleTarget iniRuleTarget(int surge_version) {
  switch (surge_version) {
  case 0:
    return {TargetKind::Mellow, "RoutingRule"};
  case -1:
    return {TargetKind::QuanX, "filter_local", "filter_remote"};
  case -2:
    return {TargetKind::Quan, "TCP"};
  case -3:
    return {TargetKind::Surfboard};
  case -4:
    return {TargetKind::Loon, "Rule", "Remote Rule"};
  default:
    return {.kind = TargetKind::Surge, .surge_rule_sets = surge_version > 2};
  }
}

} // namespace subscription

#endif
