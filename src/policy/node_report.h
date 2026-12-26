#ifndef SUBCONVERTER_NODE_REPORT_H
#define SUBCONVERTER_NODE_REPORT_H

#include <vector>

#include "policy/node_outcome.h"
#include "policy/surge.h"
#include "policy/target_kind.h"

namespace subscription {

inline const char *nodeReasonName(NodeReason reason) {
  switch (reason) {
  case NodeReason::None: return "";
  case NodeReason::Protocol: return "unsupported-protocol";
  case NodeReason::Version: return "unsupported-version";
  case NodeReason::ExternalMissing: return "missing-external-proxy";
  case NodeReason::Missing: return "missing-parameter";
  case NodeReason::Endpoint: return "invalid-endpoint";
  case NodeReason::Name: return "invalid-node-name";
  case NodeReason::Scalar: return "invalid-scalar";
  case NodeReason::Transport: return "unsupported-transport";
  case NodeReason::Plugin: return "unsupported-plugin";
  case NodeReason::Cipher: return "unsupported-cipher";
  case NodeReason::Options: return "incompatible-options";
  case NodeReason::Authentication: return "incompatible-auth";
  case NodeReason::Flow: return "unsupported-flow";
  case NodeReason::Packet: return "unsupported-packet-encoding";
  case NodeReason::Tls: return "incompatible-tls";
  case NodeReason::Alpn: return "incompatible-alpn";
  case NodeReason::Udp: return "unsupported-udp";
  case NodeReason::WireGuard: return "incompatible-wireguard";
  case NodeReason::Keepalive: return "different-peer-keepalive";
  case NodeReason::Deprecated: return "deprecated-option";
  case NodeReason::Disabled: return "disabled-by-config";
  case NodeReason::Canonical: return "invalid-canonical-mapping";
  case NodeReason::Snell5: return "snell-version-normalized";
  case NodeReason::SsToSsr: return "ss-to-ssr";
  case NodeReason::SsrToSs: return "ssr-to-ss";
  case NodeReason::PeerProfiles: return "wireguard-peer-profiles";
  case NodeReason::MieruGroup: return "combined-port-bindings";
  case NodeReason::External: return "external-proxy";
  case NodeReason::LimitedAlpn: return "first-alpn-only";
  case NodeReason::TransportOmitted: return "transport-omitted";
  case NodeReason::Tls13: return "unsupported-tls13";
  case NodeReason::PluginOmitted: return "plugin-omitted";
  case NodeReason::ProxyChain: return "unsupported-proxy-chain";
  }
  return "";
}

template <typename Writer>
void writeNodeOutcomes(Writer &writer, const std::vector<NodeOutcome> &nodes,
                       TargetKind target) {
  static constexpr std::array<const char *, static_cast<size_t>(NodeField::Count)> names{
      "udp", "scv", "tfo", "xudp", "alpn", "version", "transport", "plugin", "tls13"};
  writer.Key("nodes");
  writer.StartArray();
  for (size_t index = 0; index < nodes.size(); ++index) {
    const auto &node = nodes[index];
    writer.StartObject();
    writer.Key("index");
    writer.Uint64(index);
    writer.Key("protocol");
    if (node.schema_protocol)
      writer.String(node.schema_protocol);
    else
      writer.String(getProxyTypeName(node.protocol).c_str());
    if (target == TargetKind::Surge) {
      if (const auto minimum = minimumSurgeVersion(node.protocol)) {
        writer.Key("minimum_version");
        writer.Int(minimum);
      }
    }
    writer.Key("decision");
    writer.String(decisionName(node.decision));
    writer.Key("action");
    writer.String(node.decision == NodeDecision::Unsupported ? "skipped" : "emitted");
    writer.Key("reason");
    writer.String(nodeReasonName(node.reason));
    writer.Key("fields");
    writer.StartArray();
    for (size_t i = 0; i < node.fields.size(); ++i) {
      const char *decision = "native", *reason = "";
      switch (node.fields[i]) {
      case NodeFieldAction::Absent: continue;
      case NodeFieldAction::Applied: reason = "applied"; break;
      case NodeFieldAction::Overridden: reason = "overridden"; break;
      case NodeFieldAction::Fixed: reason = "fixed"; break;
      case NodeFieldAction::Unsupported: decision = "unsupported"; reason = "unsupported-option"; break;
      case NodeFieldAction::Http: reason = "http-specific"; break;
      case NodeFieldAction::Limited: decision = "approximate"; reason = "first-alpn-only"; break;
      case NodeFieldAction::Normalized: decision = "approximate"; reason = "version-normalized"; break;
      case NodeFieldAction::Omitted: decision = "unsupported"; reason = "omitted"; break;
      case NodeFieldAction::Translated: decision = "equivalent"; reason = "translated"; break;
      }
      writer.StartObject();
      writer.Key("name");
      writer.String(names[i]);
      writer.Key("decision");
      writer.String(decision);
      writer.Key("reason");
      writer.String(reason);
      writer.EndObject();
    }
    writer.EndArray();
    writer.EndObject();
  }
  writer.EndArray();
}

} // namespace subscription

#endif
