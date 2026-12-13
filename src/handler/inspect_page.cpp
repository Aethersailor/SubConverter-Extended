#include "handler/inspect_page.h"

#include <string>

#include "generated/inspect_html.inc"
#include "handler/page_resources.h"
#include "handler/settings.h"
#include "utils/logger.h"

namespace inspect_page {

std::string page(Request &request, Response &response) {
  writeLog(LOG_LEVEL_INFO,
           "收到 /inspect 诊断台访问请求：method=" + request.method +
               ", path=" + request.url + "。");
  response.headers["X-Robots-Tag"] =
      "noindex, nofollow, noarchive, nosnippet, noimageindex";
  static const std::string html = page_resources::render(
      page_resources::inspect_html, global.statisticsEnabled);
  return html;
}

} // namespace inspect_page
