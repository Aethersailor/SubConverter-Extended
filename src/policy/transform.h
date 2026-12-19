#ifndef SUBCONVERTER_POLICY_TRANSFORM_H
#define SUBCONVERTER_POLICY_TRANSFORM_H

#include <cstddef>
#include <string>

#include "config/regmatch.h"

namespace subscription {

// Legacy preferences, external configuration and request overrides bind
// these fields in order. The plan only reads their final values.
struct NodeOptions {
  const RegexMatchConfigs &rename_array;
  const RegexMatchConfigs &emoji_array;
  const bool &add_emoji;
  const bool &remove_emoji;
  const bool &append_proxy_type;
  const bool &sort_flag;
  const bool &filter_deprecated;
  const tribool &udp;
  const tribool &tfo;
  const tribool &skip_cert_verify;
  const tribool &tls13;
  const std::string &sort_script;
  const bool &authorized;
};

// A configured default can apply only to local nodes. Preserve explicit
// request intent separately even when the final value equals the default.
struct NodeOverrides {
  bool filter = false;
  bool rename = false;
  bool transform = false;
  bool options = false;
};

enum class RemoteTransformScope { Explicit, Effective };

struct NodeTransformPlan {
  const NodeOptions &nodes;
  const NodeOverrides &requested;
  const string_array &include;
  const string_array &exclude;
  const std::string &group;
  const std::string &filter_script;

  size_t filterCount() const { return include.size() + exclude.size(); }
  size_t transformCount() const;
  size_t optionCount() const;
  bool requiresScriptLane() const;
  const char *remoteFallbackReason(RemoteTransformScope scope) const;
};

} // namespace subscription

#endif
