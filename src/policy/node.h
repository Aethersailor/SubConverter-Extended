#ifndef SUBCONVERTER_POLICY_NODE_H
#define SUBCONVERTER_POLICY_NODE_H

#include <cstdint>

enum class NodeParserMode {
    LegacyOnly,
    MihomoOnly,
};

using SingleLinkTypes = std::uint32_t;
namespace SingleLinkType {
constexpr SingleLinkTypes Shadowsocks = 1U << 0;
constexpr SingleLinkTypes ShadowsocksR = 1U << 1;
constexpr SingleLinkTypes VMess = 1U << 2;
constexpr SingleLinkTypes Trojan = 1U << 3;
constexpr SingleLinkTypes Hysteria2 = 1U << 4;
constexpr SingleLinkTypes VLESS = 1U << 5;
constexpr SingleLinkTypes Mixed = Shadowsocks | ShadowsocksR | VMess | Trojan |
                                  Hysteria2 | VLESS;
} // namespace SingleLinkType

#endif
