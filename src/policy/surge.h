#ifndef SUBCONVERTER_POLICY_SURGE_H
#define SUBCONVERTER_POLICY_SURGE_H

#include "parser/config/proxy.h"

namespace subscription {

// The shared exporter uses -3 for Surfboard. Version eligibility does not
// guarantee that a particular node's transport and fields can be serialized.
constexpr bool surgeVersionSupports(int version, ProxyType type) {
  switch (type) {
  case ProxyType::ShadowsocksR:
    return version >= 2;
  case ProxyType::Snell:
    return version >= 3;
  case ProxyType::VMess:
  case ProxyType::Trojan:
  case ProxyType::WireGuard:
    return version >= 4 || version == -3;
  case ProxyType::Hysteria2:
  case ProxyType::TUIC:
  case ProxyType::AnyTLS:
    return version >= 4;
  case ProxyType::VLESS:
    return version >= 6;
  default:
    return true;
  }
}

} // namespace subscription

#endif
