#ifndef CLASH_PROXY_H_INCLUDED
#define CLASH_PROXY_H_INCLUDED

#include <cstddef>
#include <functional>
#include <limits>
#include <string>

#include <yaml-cpp/yaml.h>

#include "parser/config/proxy.h"
#include "policy/node_outcome.h"

namespace subscription {
struct MihomoOptionOutcomes;
}

struct ClashProxyOverlay {
  tribool udp;
  tribool skip_cert_verify;
  tribool tfo;
  tribool xudp;
};

// Build one Clash proxy mapping from Mihomo's complete type-preserving JSON
// result. Only compatibility-visible identity fields and explicitly requested
// global overlays are changed.
YAML::Node buildCanonicalClashProxy(const Proxy &proxy,
                                    const ClashProxyOverlay &overlay);

YAML::Node buildPlannedClashProxy(const Proxy &proxy, const ClashProxyOverlay &overlay,
                                  subscription::MihomoOptionOutcomes *outcomes);
YAML::Node buildTracedClashProxy(const Proxy &proxy, const ClashProxyOverlay &overlay,
                                 subscription::MihomoOptionOutcomes *outcomes,
                                 subscription::NodeTrace trace);

// Preserve string scalars that YAML readers would otherwise resolve as other types.
YAML::Node buildYamlString(const std::string &value);

// Mark a scalar for quoted emission through dumpCanonicalClashYaml(). Use this
// when a target syntax requires quotes even though yaml-cpp would emit plain
// style, such as Stash DoH3 URLs containing a URI fragment.
YAML::Node buildQuotedYamlString(const std::string &value);

// Use the same byte budget and scalar quoting for complete documents and
// independently generated mappings in a proxy list.
std::string writeClashYaml(std::size_t max_output_bytes,
                           const std::function<void(YAML::Emitter &)> &write);
void emitCanonicalYaml(const YAML::Node &node, YAML::Emitter &emitter);
std::string dumpCanonicalClashYaml(
    const YAML::Node &node,
    std::size_t max_output_bytes = std::numeric_limits<std::size_t>::max());

#endif // CLASH_PROXY_H_INCLUDED
