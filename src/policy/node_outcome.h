#ifndef SUBCONVERTER_NODE_OUTCOME_H
#define SUBCONVERTER_NODE_OUTCOME_H

#include <array>
#include <cstddef>
#include <cstdint>

#include "parser/config/proxy.h"
#include "policy/decision.h"

namespace subscription {

// One slot per traced input, in the order presented to the exporter.
// No labels, hostnames, addresses, credentials or free-form parser errors.
using NodeDecision = Decision;
enum class NodeReason : uint8_t {
  None,
  Protocol,
  Version,
  ExternalMissing,
  Missing,
  Endpoint,
  Name,
  Scalar,
  Transport,
  Plugin,
  Cipher,
  Options,
  Authentication,
  Flow,
  Packet,
  Tls,
  Alpn,
  Udp,
  WireGuard,
  Keepalive,
  Deprecated,
  Disabled,
  Canonical,
  Snell5,
  SsToSsr,
  SsrToSs,
  PeerProfiles,
  MieruGroup,
  External,
  LimitedAlpn,
  TransportOmitted,
  Tls13,
  PluginOmitted,
  ProxyChain,
};
enum class NodeField : uint8_t { Udp, Scv, Tfo, Xudp, Alpn, Version, Transport, Plugin, Tls13, Count };
enum class NodeFieldAction : uint8_t {
  Absent, Applied, Overridden, Fixed, Unsupported, Http, Limited, Normalized, Omitted, Translated
};

struct NodeOutcome {
  ProxyType protocol = ProxyType::Unknown;
  NodeDecision decision = NodeDecision::Unsupported;
  NodeReason reason = NodeReason::Protocol;
  std::array<NodeFieldAction, static_cast<size_t>(NodeField::Count)> fields{};
  // Only points into the generated, immutable Mihomo schema. Some native
  // protocols have no legacy ProxyType. Never borrow an input string.
  const char *schema_protocol = nullptr;
};

// The handler preallocates the detail window. Once that window is full
// only the existing all-node generation counters continue to advance.
class NodeTrace {
public:
  NodeTrace() = default;
  explicit NodeTrace(NodeOutcome &entry) : entry_(&entry) {}

  explicit operator bool() const { return entry_ != nullptr; }

  void schemaProtocol(const char *name) const {
    if (entry_)
      entry_->schema_protocol = name;
  }

  bool reject(NodeReason reason) const {
    if (entry_)
      entry_->reason = reason;
    return false;
  }

  void emit(NodeDecision decision = NodeDecision::Native,
            NodeReason reason = NodeReason::None) const {
    if (entry_) {
      entry_->decision = decision;
      entry_->reason = reason;
    }
  }

  void field(NodeField field, NodeFieldAction action) const {
    if (entry_)
      entry_->fields[static_cast<size_t>(field)] = action;
  }

  void option(NodeField key, const tribool &requested, const tribool &source,
              bool supported = true) const {
    if (!entry_ || requested.is_undef())
      return;
    field(key, !supported ? NodeFieldAction::Unsupported :
               !source.is_undef() && source != requested ? NodeFieldAction::Overridden :
               NodeFieldAction::Applied);
  }

private:
  NodeOutcome *entry_ = nullptr;
};

} // namespace subscription

#endif
