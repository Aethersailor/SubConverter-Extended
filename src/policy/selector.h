#ifndef SUBCONVERTER_POLICY_SELECTOR_H
#define SUBCONVERTER_POLICY_SELECTOR_H

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

class NodeRange {
public:
  explicit NodeRange(const std::string &range);
  bool matches(int target) const;

private:
  enum class TermKind {
    Equal,
    Range,
    NotEqual,
    NotRange,
    LessOrEqual,
    GreaterOrEqual,
  };

  struct Term {
    TermKind kind;
    int first;
    int second;
  };

  std::vector<Term> terms_;
};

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
  // Structured input has already separated the predicate from its subject.
  // Keep it typed instead of round-tripping it through legacy delimiters.
  ParsedSelector(SelectorKind type, std::string value, std::string subject = {})
      : original(std::move(value)), kind(type), target(std::move(subject)) {
    if (isSource())
      pattern = original;
  }

  std::string original;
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

  std::string_view literalValue() const {
    const std::string_view text = original;
    return text.starts_with("[]") ? text.substr(2) : text;
  }

  const std::string &remarkPattern() const;
  std::string localRange(std::string &remark) const;
};

// The plan owns its expressions, so reordering the source storage cannot
// invalidate them. A group retains every occurrence in document order.
using GroupSelectors = std::vector<ParsedSelector>;

bool matchRange(const std::string &range, int target);
bool matchesRemoteSource(const ParsedSelector &selector, int group_id,
                         const std::string &tag);
GroupSelectors parseGroupSelectors(const std::vector<std::string> &rules);
uint64_t selectorStorageBytes(const GroupSelectors &selectors) noexcept;

#endif
