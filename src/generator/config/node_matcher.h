#ifndef SUBCONVERTER_NODE_MATCHER_H
#define SUBCONVERTER_NODE_MATCHER_H

#include <optional>
#include <string>
#include <vector>

#include "policy/selector.h"
#include "utils/regexp.h"

struct Proxy;

bool matchesRemoteSource(const ParsedSelector &selector, int group_id,
                         const std::string &tag);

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

class NodeMatcher {
public:
  explicit NodeMatcher(const std::string &rule,
                       CompiledRegexMode mode = CompiledRegexMode::Search);
  explicit NodeMatcher(const ParsedSelector &selector,
                       CompiledRegexMode mode = CompiledRegexMode::Search);
  bool matchesSelector(const Proxy &node);
  const std::string &remarkPattern() const { return real_rule_; }
  bool matches(const Proxy &node);
  void rename(Proxy &node, const std::string &replacement);

private:
  SelectorKind kind_;
  std::string real_rule_;
  std::optional<CompiledRegex> selector_regex_;
  std::optional<NodeRange> range_matcher_;
  std::optional<CompiledRegex> remark_regex_;
};

#endif // SUBCONVERTER_NODE_MATCHER_H
