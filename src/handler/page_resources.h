#ifndef SCE_PAGE_RESOURCES_H
#define SCE_PAGE_RESOURCES_H

#include <cstddef>
#include <string>
#include <utility>

#include "generated/dashboard_link.inc"
#include "utils/string.h"
#include "version.h"

namespace page_resources {

template <std::size_t N>
std::string content(const unsigned char (&bytes)[N]) {
  return {reinterpret_cast<const char *>(bytes), N};
}

// These values are constant for a process. Changing dashboard availability
// requires a restart, so handlers can render once on first access.
template <std::size_t N>
std::string render(const unsigned char (&bytes)[N], bool show_dashboard) {
  auto html = replaceAllDistinct(content(bytes), "@SCE_VERSION@", VERSION);
  return replaceAllDistinct(std::move(html), "@DASHBOARD_LINK@",
                            show_dashboard ? content(dashboard_link) : "");
}

} // namespace page_resources

#endif // SCE_PAGE_RESOURCES_H
