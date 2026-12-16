#include "handler/version_page.h"

#include <string>
#include <utility>

#include "generated/favicon_dark.inc"
#include "generated/favicon_light.inc"
#include "generated/version_html.inc"
#include "handler/page_resources.h"
#include "handler/settings.h"
#include "utils/string.h"
#include "version.h"

namespace {

std::string formatBuildDate(const std::string &value) {
  if (value.empty())
    return "unknown";
  size_t split_pos = value.find('T');
  if (split_pos == std::string::npos)
    split_pos = value.find(' ');
  std::string candidate =
      split_pos == std::string::npos ? value : value.substr(0, split_pos);
  if (candidate.size() >= 10 && candidate[4] == '-' && candidate[7] == '-' &&
      candidate[0] >= '0' && candidate[0] <= '9' && candidate[1] >= '0' &&
      candidate[1] <= '9' && candidate[2] >= '0' && candidate[2] <= '9' &&
      candidate[3] >= '0' && candidate[3] <= '9' && candidate[5] >= '0' &&
      candidate[5] <= '9' && candidate[6] >= '0' && candidate[6] <= '9' &&
      candidate[8] >= '0' && candidate[8] <= '9' && candidate[9] >= '0' &&
      candidate[9] <= '9') {
    return candidate.substr(0, 10);
  }
  return candidate;
}

std::string buildCommitLink(const std::string &build_id) {
  if (build_id.empty())
    return "";
  return "<a "
         "href=\"https://github.com/Aethersailor/"
         "SubConverter-Extended/commit/" +
         build_id + "\" target=\"_blank\" rel=\"noopener noreferrer\">" +
         build_id + "</a>";
}

std::string headerValue(const Request &request, const std::string &name) {
  auto iter = request.headers.find(name);
  if (iter == request.headers.end())
    return "";
  return trimWhitespace(iter->second, true, true);
}

bool isScriptVersionProbe(const Request &request) {
  std::string fetch_mode = toLower(headerValue(request, "Sec-Fetch-Mode"));
  std::string fetch_dest = toLower(headerValue(request, "Sec-Fetch-Dest"));

  if (fetch_mode == "cors" && fetch_dest == "empty")
    return true;

  return fetch_mode.empty() && fetch_dest.empty() &&
         !headerValue(request, "Origin").empty();
}

std::string buildPlainVersion() {
  std::string version = VERSION;
  std::string build_id = BUILD_ID;
  if (!build_id.empty())
    version += "-" + build_id;
  return "SubConverter-Extended " + version + " backend\n";
}

} // namespace

namespace version_page {

std::string faviconDark(Request &, Response &response) {
  response.headers["Cache-Control"] = "public, max-age=86400";
  return page_resources::content(page_resources::favicon_dark);
}

std::string faviconLight(Request &, Response &response) {
  response.headers["Cache-Control"] = "public, max-age=86400";
  return page_resources::content(page_resources::favicon_light);
}

std::string page(Request &request, Response &response) {
  response.headers["X-Robots-Tag"] =
      "noindex, nofollow, noarchive, nosnippet, noimageindex";
  response.headers["Vary"] = "Sec-Fetch-Mode, Sec-Fetch-Dest, Origin";
  if (isScriptVersionProbe(request)) {
    response.content_type = "text/plain; charset=utf-8";
    response.headers["Cache-Control"] = "no-store";
    return buildPlainVersion();
  }

  static const std::string html = [] {
    const std::string date = BUILD_DATE;
    const std::string display_date =
        date.empty()
            ? R"html(<span data-lang="en">unknown</span><span data-lang="zh">未知</span>)html"
            : formatBuildDate(date);
    auto page = page_resources::render(page_resources::version_html,
                                       global.statisticsEnabled);
    page = replaceAllDistinct(std::move(page), "@COMMIT_LINK@",
                              buildCommitLink(BUILD_ID));
    return replaceAllDistinct(std::move(page), "@BUILD_DATE@", display_date);
  }();
  return html;
}

} // namespace version_page
