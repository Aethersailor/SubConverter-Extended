#ifndef SUBCONVERTER_NODE_TRANSFORM_H
#define SUBCONVERTER_NODE_TRANSFORM_H

#include "generator/config/subexport.h"
#include "policy/transform.h"

namespace subscription {

template <class Options>
inline NodeOptions bindNodeOptions(const Options &settings) {
  return {
      .rename_array = settings.rename_array,
      .emoji_array = settings.emoji_array,
      .add_emoji = settings.add_emoji,
      .remove_emoji = settings.remove_emoji,
      .append_proxy_type = settings.append_proxy_type,
      .sort_flag = settings.sort_flag,
      .filter_deprecated = settings.filter_deprecated,
      .udp = settings.udp,
      .tfo = settings.tfo,
      .skip_cert_verify = settings.skip_cert_verify,
      .tls13 = settings.tls13,
      .sort_script = settings.sort_script,
      .authorized = settings.authorized,
  };
}
template <class Options>
NodeOptions bindNodeOptions(const Options &&) = delete;

#ifndef NO_JS_RUNTIME
// Borrow the active lane only during execution. No script state is retained
// in the policy or shared between conversions.
struct TransformRuntime {
  qjs::Runtime *js_runtime;
  qjs::Context *js_context;
  bool clean_context;
  bool force_max;
};

void applyNodeTransforms(std::vector<Proxy> &nodes,
                         const NodeTransformPlan &plan,
                         TransformRuntime runtime);
#endif

} // namespace subscription

#endif
