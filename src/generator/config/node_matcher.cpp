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

NodeMatcher::NodeMatcher(const std::string &rule, CompiledRegexMode mode) {
  std::string target;
  static const std::string groupid_regex =
      R"(^!!(?:GROUPID|INSERT)=([\d\-+!,]+)(?:!!(.*))?$)";
  static const std::string group_regex =
      R"(^!!(?:GROUP)=(.+?)(?:!!(.*))?$)";
  static const std::string type_regex =
      R"(^!!(?:TYPE)=(.+?)(?:!!(.*))?$)";
  static const std::string port_regex =
      R"(^!!(?:PORT)=(.+?)(?:!!(.*))?$)";
  static const std::string server_regex =
      R"(^!!(?:SERVER)=(.+?)(?:!!(.*))?$)";

  if (startsWith(rule, "!!GROUP=")) {
    kind_ = Kind::Group;
    regExtract(rule, group_regex, {nullptr, &target, &real_rule_});
    selector_regex_.emplace(target, CompiledRegexMode::Search);
  } else if (startsWith(rule, "!!GROUPID=") ||
             startsWith(rule, "!!INSERT=")) {
    kind_ = startsWith(rule, "!!INSERT=") ? Kind::Insert : Kind::GroupId;
    regExtract(rule, groupid_regex, {nullptr, &target, &real_rule_});
    range_matcher_.emplace(target);
  } else if (startsWith(rule, "!!TYPE=")) {
    kind_ = Kind::Type;
    regExtract(rule, type_regex, {nullptr, &target, &real_rule_});
    selector_regex_.emplace(target, CompiledRegexMode::FullMatch);
  } else if (startsWith(rule, "!!PORT=")) {
    kind_ = Kind::Port;
    regExtract(rule, port_regex, {nullptr, &target, &real_rule_});
    range_matcher_.emplace(target);
  } else if (startsWith(rule, "!!SERVER=")) {
    kind_ = Kind::Server;
    regExtract(rule, server_regex, {nullptr, &target, &real_rule_});
    selector_regex_.emplace(target, CompiledRegexMode::Search);
  } else {
    real_rule_ = rule;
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
  case Kind::Plain:
    return true;
  case Kind::Group:
    return selector_regex_ && selector_regex_->matches(node.Group);
  case Kind::GroupId:
    return range_matcher_ && range_matcher_->matches(node.GroupId);
  case Kind::Insert:
    return range_matcher_ && range_matcher_->matches(-node.GroupId);
  case Kind::Type:
    return node.Type != ProxyType::Unknown && selector_regex_ &&
           selector_regex_->matches(types.at(node.Type));
  case Kind::Port:
    return range_matcher_ && range_matcher_->matches(node.Port);
  case Kind::Server:
    return selector_regex_ && selector_regex_->matches(node.Hostname);
  }
  return false;
}

bool matchRange(const std::string &range, int target) {
  return NodeRange(range).matches(target);
}

namespace subexport {

bool parseProviderGroupIdMatcher(const std::string &rule,
                                 std::string &target,
                                 std::string &real_rule) {
  static const std::string groupid_regex =
      R"(^!!GROUPID=([\d\-+!,]+)(?:!!(.*))?$)";
  if (!startsWith(rule, "!!GROUPID="))
    return false;
  target.clear();
  real_rule.clear();
  return regExtract(rule, groupid_regex, {nullptr, &target, &real_rule}) &&
         !target.empty();
}

bool parseSourceGroupRule(const std::string &rule,
                          std::string &source_pattern,
                          std::string &server_pattern) {
  static const std::string group_regex =
      R"(^!!GROUP=(.+?)(?:!!(.*))?$)";
  if (!startsWith(rule, "!!GROUP="))
    return false;
  source_pattern.clear();
  server_pattern.clear();
  return regExtract(rule, group_regex, {nullptr, &source_pattern, &server_pattern}) &&
         !source_pattern.empty();
}

} // namespace subexport
