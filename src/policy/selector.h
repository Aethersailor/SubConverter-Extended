#ifndef SUBCONVERTER_POLICY_SELECTOR_H
#define SUBCONVERTER_POLICY_SELECTOR_H

#include <string>
#include <vector>

enum class SelectorKind {
  Remark,
  Literal,
  Script,
  Group,
  GroupId,
  Insert,
  Type,
  Port,
  Server,
  Unknown,
};

// Preserve the spelling and the recognized prefix even when extraction fails.
// Local matching, native subscriptions and Clash handle malformed rules differently.
struct ParsedSelector {
  explicit ParsedSelector(const std::string &rule);
  ParsedSelector(std::string &&) = delete;

  const std::string &original;
  SelectorKind kind = SelectorKind::Remark;
  std::string target;
  std::string pattern;

  bool isSource() const {
    return (kind == SelectorKind::GroupId || kind == SelectorKind::Group) &&
           !target.empty();
  }

  bool isRemoteLiteral() const {
    return kind == SelectorKind::Literal || original == "DIRECT" ||
           original == "REJECT";
  }

  const std::string &remarkPattern() const;
  std::string localRange(std::string &remark) const;
};

// Borrow the group's strings only for the current pass. SSID mappings keep
// their raw spelling, and duplicate selectors retain their original positions.
using GroupSelectors = std::vector<ParsedSelector>;
GroupSelectors parseGroupSelectors(const std::vector<std::string> &rules);
GroupSelectors parseGroupSelectors(std::vector<std::string> &&) = delete;

#endif
