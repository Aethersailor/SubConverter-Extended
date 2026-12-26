#ifndef SUBCONVERTER_POLICY_PROVIDER_FILTER_H
#define SUBCONVERTER_POLICY_PROVIDER_FILTER_H

#include <optional>
#include <unordered_set>

#include "policy/selector.h"

namespace subscription {

// One filter is shared by every provider in a Mihomo group. Keep references
// to the group's selectors only for the duration of this planning pass.
class ProviderFilter {
public:
  enum class Match { None, Selected, Incompatible };
  explicit ProviderFilter(const GroupSelectors &selectors) : selectors_(selectors) {}
  Match add(int group_id, const std::string &tag);
  // Valid immediately after add() returns Selected.
  size_t firstSelector() const { return first_selector_; }
  bool empty() const { return filters_.empty(); }
  std::optional<std::string> pattern() const;

private:
  const GroupSelectors &selectors_;
  size_t first_selector_ = 0;
  std::vector<std::string_view> filters_;
  std::vector<std::string_view> selected_;
  std::unordered_set<std::string_view> seen_;
};

} // namespace subscription
#endif
