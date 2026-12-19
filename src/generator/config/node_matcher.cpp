#include "node_matcher.h"

#include <climits>
#include <map>

#include "parser/config/proxy.h"
#include "utils/string.h"

NodeRange::NodeRange(const std::string &range) {
  const string_array values = split(range, ",");
  std::string range_begin_str, range_end_str;
  static const std::string reg_num = "-?\\d+",
                           reg_range = "(\\d+)-(\\d+)",
                           reg_not = "\\!-?(\\d+)",
                           reg_not_range = "\\!(\\d+)-(\\d+)",
                           reg_less = "(\\d+)-",
                           reg_more = "(\\d+)\\+";
  for (const std::string &value : values) {
    if (regMatch(value, reg_num)) {
      terms_.push_back({TermKind::Equal, to_int(value, INT_MAX), 0});
    } else if (regMatch(value, reg_range)) {
      regExtract(value, reg_range, {nullptr, &range_begin_str, &range_end_str});
      terms_.push_back({TermKind::Range,
                        to_int(range_begin_str, INT_MAX),
                        to_int(range_end_str, INT_MIN)});
    } else if (regMatch(value, reg_not)) {
      terms_.push_back({TermKind::NotEqual,
                        to_int(regReplace(value, reg_not, "$1"), INT_MAX),
                        0});
    } else if (regMatch(value, reg_not_range)) {
      // Preserve the historical two-step parse and ordered overwrite
      // behavior instead of redefining the range grammar in this change.
      regExtract(value, reg_range, {nullptr, &range_begin_str, &range_end_str});
      terms_.push_back({TermKind::NotRange,
                        to_int(range_begin_str, INT_MAX),
                        to_int(range_end_str, INT_MIN)});
    } else if (regMatch(value, reg_less)) {
      terms_.push_back({TermKind::LessOrEqual,
                        to_int(regReplace(value, reg_less, "$1"), INT_MAX),
                        0});
    } else if (regMatch(value, reg_more)) {
      terms_.push_back({TermKind::GreaterOrEqual,
                        to_int(regReplace(value, reg_more, "$1"), INT_MIN),
                        0});
    }
  }
}

bool NodeRange::matches(int target) const {
  bool match = false;
  for (const Term &term : terms_) {
    switch (term.kind) {
    case TermKind::Equal:
      if (term.first == target)
        match = true;
      break;
    case TermKind::Range:
      if (target >= term.first && target <= term.second)
        match = true;
      break;
    case TermKind::NotEqual:
      match = term.first != target;
      break;
    case TermKind::NotRange:
      match = !(target >= term.first && target <= term.second);
      break;
    case TermKind::LessOrEqual:
      if (term.first >= target)
        match = true;
      break;
    case TermKind::GreaterOrEqual:
      if (term.first <= target)
        match = true;
      break;
    }
  }
  return match;
}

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

bool matchRange(const std::string &range, int target) {
  return NodeRange(range).matches(target);
}

bool matchesRemoteSource(const ParsedSelector &selector, int group_id,
                         const std::string &tag) {
  if (!selector.isSource())
    return selector.kind == SelectorKind::Remark;
  if (selector.kind == SelectorKind::GroupId)
    return matchRange(selector.target, group_id);
  return !tag.empty() && regFind(tag, selector.target);
}
