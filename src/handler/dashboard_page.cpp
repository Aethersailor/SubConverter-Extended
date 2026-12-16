#include "handler/dashboard_page.h"
#include "handler/page_resources.h"
#include "generated/dashboard_html.inc"

namespace dashboard_page {

std::string page(Request &, Response &) {
  return page_resources::content(page_resources::dashboard_html);
}

} // namespace dashboard_page
