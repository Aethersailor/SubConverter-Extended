#ifndef SUBCONVERTER_NODE_MATCHER_H
#define SUBCONVERTER_NODE_MATCHER_H

#include <optional>
#include <string>
#include <vector>

#include "policy/selector.h"
#include "utils/regexp.h"

struct Proxy;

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

namespace subexport {

// Compatibility entry points for callers that still pass selector text.
bool parseProviderGroupIdMatcher(const std::string &rule, std::string &target,
                                 std::string &real_rule);
bool parseSourceGroupRule(const std::string &rule, std::string &source_pattern,
                          std::string &server_pattern);

} // namespace subexport

#endif // SUBCONVERTER_NODE_MATCHER_H
