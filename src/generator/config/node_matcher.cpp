#include "node_matcher.h"

#include <map>
#include <utility>

#include "parser/config/proxy.h"
#include "utils/string.h"

NodeMatcher::NodeMatcher(const std::string &rule, CompiledRegexMode mode)
    : NodeMatcher(ParsedSelector(rule), mode) {}

NodeMatcher::NodeMatcher(const ParsedSelector &selector, CompiledRegexMode mode)
    : kind_(selector.kind), real_rule_(selector.remarkPattern()) {
  switch (kind_) {
  case SelectorKind::Group:
  case SelectorKind::Server:
    selector_regex_.emplace(selector.target, CompiledRegexMode::Search);
    break;
  case SelectorKind::Type:
    selector_regex_.emplace(selector.target, CompiledRegexMode::FullMatch);
    break;
  case SelectorKind::GroupId:
  case SelectorKind::Insert:
  case SelectorKind::Port:
    range_matcher_.emplace(selector.localRange(real_rule_));
    break;
  default:
    break;
  }
  if (!real_rule_.empty())
    remark_regex_.emplace(real_rule_, mode);
}

bool NodeMatcher::matches(const Proxy &node) {
  return matchesSelector(node) &&
         (!remark_regex_ || remark_regex_->matches(node.Remark));
}

void NodeMatcher::rename(Proxy &node, const std::string &replacement) {
  if (remark_regex_ && matchesSelector(node))
    node.Remark = remark_regex_->replace(node.Remark, replacement);
}

bool NodeMatcher::matchesSelector(const Proxy &node) {
  static const std::map<ProxyType, const char *> types = {
      {ProxyType::Shadowsocks, "SS"},      {ProxyType::ShadowsocksR, "SSR"},
      {ProxyType::VMess, "VMESS"},         {ProxyType::Trojan, "TROJAN"},
      {ProxyType::Snell, "SNELL"},         {ProxyType::HTTP, "HTTP"},
      {ProxyType::HTTPS, "HTTPS"},         {ProxyType::SOCKS5, "SOCKS5"},
      {ProxyType::WireGuard, "WIREGUARD"}, {ProxyType::VLESS, "VLESS"},
      {ProxyType::Hysteria, "HYSTERIA"},   {ProxyType::Hysteria2, "HYSTERIA2"},
      {ProxyType::TUIC, "TUIC"},           {ProxyType::AnyTLS, "ANYTLS"},
      {ProxyType::Naive, "NAIVE"},         {ProxyType::Mieru, "MIERU"}};

  switch (kind_) {
  case SelectorKind::Remark:
  case SelectorKind::Literal:
  case SelectorKind::Script:
  case SelectorKind::Unknown:
    return true;
  case SelectorKind::Group:
    return selector_regex_ && selector_regex_->matches(node.Group);
  case SelectorKind::GroupId:
    return range_matcher_ && range_matcher_->matches(node.GroupId);
  case SelectorKind::Insert:
    return range_matcher_ && range_matcher_->matches(-node.GroupId);
  case SelectorKind::Type:
    return node.Type != ProxyType::Unknown && selector_regex_ &&
           selector_regex_->matches(types.at(node.Type));
  case SelectorKind::Port:
    return range_matcher_ && range_matcher_->matches(node.Port);
  case SelectorKind::Server:
    return selector_regex_ && selector_regex_->matches(node.Hostname);
  }
  return false;
}

namespace subexport {

// v1 left outputs untouched on a prefix mismatch, but cleared both before
// attempting to extract a malformed selector of the requested kind.
static bool parseSourceSelector(const std::string &rule, std::string_view prefix,
                                std::string &target, std::string &pattern) {
  if (!rule.starts_with(prefix))
    return false;
  target.clear();
  pattern.clear();
  ParsedSelector selector(rule);
  target = std::move(selector.target);
  pattern = std::move(selector.pattern);
  return !target.empty();
}

bool parseProviderGroupIdMatcher(const std::string &rule, std::string &target,
                                 std::string &real_rule) {
  return parseSourceSelector(rule, "!!GROUPID=", target, real_rule);
}

bool parseSourceGroupRule(const std::string &rule, std::string &source_pattern,
                          std::string &server_pattern) {
  return parseSourceSelector(rule, "!!GROUP=", source_pattern, server_pattern);
}

} // namespace subexport
