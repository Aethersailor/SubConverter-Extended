#ifndef SUBCONVERTER_SUBSCRIPTION_ROUTE_H
#define SUBCONVERTER_SUBSCRIPTION_ROUTE_H

#include <string_view>

namespace subscription {

inline constexpr char kLegacyRoute[] = "/sub";
inline constexpr char kPolicyRoute[] = "/v2/sub";

enum class ConfigDialect { Legacy, Policy };

inline ConfigDialect configDialect(std::string_view path) {
  return path == kPolicyRoute ? ConfigDialect::Policy : ConfigDialect::Legacy;
}

// CLI generation has no HTTP path. Never reflect an arbitrary request URL
// into a managed configuration.
inline const char *subscriptionRoute(ConfigDialect dialect) {
  return dialect == ConfigDialect::Policy ? kPolicyRoute : kLegacyRoute;
}

} // namespace subscription

#endif
