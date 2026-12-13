#include "handler/dashboard_page.h"
#include "generated/dashboard_page.html.inc"

namespace dashboard_page {

std::string page(Request &, Response &) {
  return std::string(
      reinterpret_cast<const char *>(dashboard_resource::kDashboardHtml),
      sizeof(dashboard_resource::kDashboardHtml));
}

} // namespace dashboard_page
