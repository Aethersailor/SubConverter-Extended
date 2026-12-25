#include "handler/policy_analysis.h"

#include "generated/policy_editor_html.inc"
#include "generated/policy_yaml_js.inc"
#include "generated/policy_yaml_license.inc"
#include "handler/page_resources.h"
#include "server/webserver.h"

namespace subscription {

std::string policyEditor(Request &, Response &response) {
  response.headers["X-Robots-Tag"] = "noindex, nofollow, noarchive";
  response.headers["Referrer-Policy"] = "no-referrer";
  response.headers["X-Content-Type-Options"] = "nosniff";
  response.headers["Content-Security-Policy"] =
      "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
      "img-src data:; connect-src 'self'; base-uri 'none'; form-action 'none'; "
      "frame-ancestors 'none'";
  static const std::string html = [] {
    // Inline the parser so a saved page can edit YAML without any network.
    const std::string yaml = "/*! js-yaml 4.3.3\n" +
        page_resources::content(page_resources::policy_yaml_license) + "\n*/\n" +
        page_resources::content(page_resources::policy_yaml_js) + "\n";
    return replaceAllDistinct(page_resources::content(page_resources::policy_editor_html),
                              "@SCE_YAML_JS@", yaml);
  }();
  return html;
}

} // namespace subscription
