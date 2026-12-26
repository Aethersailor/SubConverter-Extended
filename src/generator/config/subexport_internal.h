#ifndef SUBEXPORT_INTERNAL_H_INCLUDED
#define SUBEXPORT_INTERNAL_H_INCLUDED

#include <functional>
#include <string_view>
#include <unordered_set>
#include <vector>

#include "node_matcher.h"
#include "subexport.h"
#include "policy/node_outcome.h"

namespace subexport {

using subscription::NodeDecision;
using subscription::NodeField;
using subscription::NodeFieldAction;
using subscription::NodeReason;
using subscription::NodeTrace;

std::vector<WireGuardPeer> wireGuardPeers(const Proxy &node);
std::vector<std::string> wireGuardLocalAddresses(const Proxy &node);
std::string wireGuardAddressWithoutPrefix(std::string address);
std::string wireGuardAddressWithDefaultPrefix(std::string address);
std::string generatePeer(const WireGuardPeer &peer,
                         bool client_id_as_reserved = false);
std::string generateLoonWireGuardPeer(const WireGuardPeer &peer);
bool wireGuardStructuredConfigIsSafe(const Proxy &node);

inline tribool resolveNodeOption(tribool target_override, tribool source) {
  return target_override.define(source);
}

// A WebSocket Host header is independent of the TLS server name.
inline const std::string &trojanServerName(const Proxy &node) {
  return node.ServerName.empty() && node.TransferProtocol != "ws"
             ? node.Host
             : node.ServerName;
}

// Preserve the v1 layout: a statically linked caller can supply its own
// inline destructor, which reads emitted_ at the original offset.
class TargetNodeGenerationTracker {
public:
  TargetNodeGenerationTracker(TargetGenerationStats &stats, ProxyType type)
      : stats_(stats), type_(type) {}
  ~TargetNodeGenerationTracker() {
    if (emitted_)
      stats_.emitted_nodes++;
    else
      stats_.unsupported_by_type[type_]++;
  }
  void markEmitted() { emitted_ = true; }

private:
  TargetGenerationStats &stats_;
  ProxyType type_;
  bool emitted_ = false;
};

class TracedNodeGenerationTracker {
public:
  TracedNodeGenerationTracker(TargetGenerationStats &stats, ProxyType type,
                              NodeTrace trace)
      : tracker_(stats, type), trace_(trace) {}
  void markEmitted(NodeDecision decision = NodeDecision::Native,
                   NodeReason reason = NodeReason::None) {
    trace_.emit(decision, reason);
    tracker_.markEmitted();
  }

private:
  TargetNodeGenerationTracker tracker_;
  NodeTrace trace_;
};

class TargetGenerationStatsMirror {
public:
  TargetGenerationStatsMirror(TargetGenerationStats &source,
                              TargetGenerationStats &destination)
      : source_(source), destination_(destination) {}
  ~TargetGenerationStatsMirror() { destination_ = source_; }

private:
  TargetGenerationStats &source_;
  TargetGenerationStats &destination_;
};

using RemarkSet = std::unordered_set<std::string_view>;
// Exporters keep their source nodes alive and in place until groups are complete.
using GroupNodes = std::vector<std::reference_wrapper<const Proxy>>;

bool splitRenameGroupRule(const std::string &match, std::string &group_pattern,
                          std::string &name_pattern);
bool isNumeric(const std::string &str);
bool parseMbpsValue(std::string value, int &result);
bool surgeProxyScalarIsSafe(const std::string &value);
bool realityPublicKeyIsValid(const std::string &public_key);
bool realityShortIdIsValid(const std::string &short_id);
std::string xrayLinkOption(const Proxy &proxy, const std::string &key);
std::string shareLinkHost(const std::string &host);
std::string hysteria2PortSpec(const Proxy &proxy);
bool generatorPortIsValid(const std::string &value);
bool isV2RayProfileUuid(const std::string &value);
void processRemark(std::string &remark, const RemarkSet &used_remarks,
                   bool proc_comma = true);
void prepareRemark(Proxy &node, const RemarkSet &used_remarks,
                   bool append_type, bool quote_comma = true);
void groupGenerate(const std::string &rule, const GroupNodes &nodelist,
                   string_array &filtered_nodelist, bool add_direct,
                   extra_settings &ext);
void groupGenerate(const ParsedSelector &selector, const GroupNodes &nodelist,
                   string_array &filtered_nodelist, bool add_direct,
                   extra_settings &ext);
std::string shadowsocksShareLink(const Proxy &proxy, bool include_group,
                                 bool include_remark = true);
std::string shadowsocksRShareLink(const Proxy &proxy);

} // namespace subexport

#endif // SUBEXPORT_INTERNAL_H_INCLUDED
