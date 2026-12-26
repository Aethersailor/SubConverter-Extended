#ifndef SUBCONVERTER_POLICY_SURGE_H
#define SUBCONVERTER_POLICY_SURGE_H

#include "parser/config/proxy.h"

namespace subscription {

// The converter's protocol gate. Zero means no version check here,
// not a guarantee that all fields or transports can be represented.
constexpr int minimumSurgeVersion(ProxyType type) {
  switch (type) {
  case ProxyType::ShadowsocksR:
    return 2;
  case ProxyType::Snell:
    return 3;
  case ProxyType::VMess:
  case ProxyType::Trojan:
  case ProxyType::WireGuard:
  case ProxyType::Hysteria2:
  case ProxyType::TUIC:
  case ProxyType::AnyTLS:
    return 4;
  case ProxyType::VLESS:
    return 6;
  default:
    return 0;
  }
}

constexpr bool surgeVersionSupports(int version, ProxyType type) {
  // The shared exporter uses -3 for Surfboard.
  if (version == -3 && (type == ProxyType::VMess || type == ProxyType::Trojan ||
                        type == ProxyType::WireGuard))
    return true;
  const int minimum = minimumSurgeVersion(type);
  return !minimum || version >= minimum;
}

} // namespace subscription

#endif
