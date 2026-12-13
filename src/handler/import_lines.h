#ifndef IMPORT_LINES_H_INCLUDED
#define IMPORT_LINES_H_INCLUDED

#include <optional>
#include <string_view>

#include "utils/string.h"

namespace import_lines {

inline constexpr unsigned int maxNestedDepth = 8;

inline bool hasMarker(std::string_view item) {
  return item.find("!!import:") != item.npos;
}

inline std::optional<std::string_view> path(std::string_view item) {
  if (!hasMarker(item))
    return std::nullopt;
  // Tagged entries historically use the first colon, even before the marker.
  return item.substr(item.find(':') + 1);
}

class Lines {
public:
  Lines(const std::string &content, bool subscription)
      : remaining(content),
        delimiter(subscription ? '\0' : getLineBreak(content)) {}

  std::optional<std::string_view> next() {
    while (!remaining.empty()) {
      const auto end = delimiter ? remaining.find(delimiter)
                                 : remaining.find_first_of("\r\n");
      auto line = remaining.substr(0, end);
      remaining.remove_prefix(end == remaining.npos ? remaining.size() : end + 1);
      if (line.ends_with('\r'))
        line.remove_suffix(1);
      // Config imports only recognize comments in column one. Subscription
      // discovery and expansion both ignore indentation before a comment.
      auto text = line;
      if (!delimiter) {
        const auto first = line.find_first_not_of(" \t\f\v");
        if (first == line.npos)
          continue;
        text.remove_prefix(first);
      }
      if (!text.empty() && !text.starts_with(';') && !text.starts_with('#') &&
          !text.starts_with("//"))
        return line;
    }
    return std::nullopt;
  }

private:
  std::string_view remaining;
  char delimiter;
};

} // namespace import_lines

#endif // IMPORT_LINES_H_INCLUDED
