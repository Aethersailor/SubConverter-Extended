#include "provider_filter.h"

#include <algorithm>
#include "utils/regexp.h"

namespace subscription {

ProviderFilter::Match ProviderFilter::add(int group_id, const std::string &tag) {
  selected_.clear();
  seen_.clear();
  for (size_t i = 0; i < selectors_.size(); ++i) {
    const auto &selector = selectors_[i];
    if (matchesRemoteSource(selector, group_id, tag) &&
        seen_.insert(selector.remarkPattern()).second) {
      if (selected_.empty())
        first_selector_ = i;
      selected_.emplace_back(selector.remarkPattern());
    }
  }
  if (selected_.empty())
    return Match::None;
  if (filters_.empty())
    filters_ = selected_;
  else if (filters_.size() != seen_.size() ||
           !std::all_of(filters_.begin(), filters_.end(),
                        [&](auto pattern) { return seen_.contains(pattern); }))
    return Match::Incompatible;
  return Match::Selected;
}

std::optional<std::string> ProviderFilter::pattern() const {
  if (filters_.size() == 1)
    return std::string(filters_.front());
  std::string combined;
  for (const auto &filter : filters_) {
    // Combining captures can change the numbering of a backreference.
    if (regFind(std::string(filter), R"((?:^|[^\\])(?:\\\\)*\\(?:[1-9]|g|k))"))
      return std::nullopt;
    if (!combined.empty())
      combined += '|';
    combined += "(?:";
    combined += filter;
    combined += ')';
  }
  if (!regValid(combined))
    return std::nullopt;
  return combined;
}

} // namespace subscription
