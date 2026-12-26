#include "selector.h"

#include <climits>

#include "utils/regexp.h"
#include "utils/string.h"

static const std::string localId = R"(^!!(?:GROUPID|INSERT)=([\d\-+!,]+)(?:!!(.*))?$)";

ParsedSelector::ParsedSelector(const std::string &rule) : original(rule) {
  if (rule.starts_with("[]")) {
    kind = SelectorKind::Literal;
    return;
  }
  if (rule.starts_with("script:")) {
    kind = SelectorKind::Script;
    return;
  }
  if (!rule.starts_with("!!"))
    return;

  static const std::string groupId = R"(^!!GROUPID=([\d\-+!,]+)(?:!!(.*))?$)";
  static const std::string group = R"(^!!GROUP=(.+?)(?:!!(.*))?$)";
  static const std::string type = R"(^!!TYPE=(.+?)(?:!!(.*))?$)";
  static const std::string port = R"(^!!PORT=(.+?)(?:!!(.*))?$)";
  static const std::string server = R"(^!!SERVER=(.+?)(?:!!(.*))?$)";
  if (rule.starts_with("!!GROUP=")) {
    kind = SelectorKind::Group;
    regExtract(rule, group, {nullptr, &target, &pattern});
  } else if (rule.starts_with("!!GROUPID=")) {
    kind = SelectorKind::GroupId;
    regExtract(rule, groupId, {nullptr, &target, &pattern});
  } else if (rule.starts_with("!!INSERT=")) {
    kind = SelectorKind::Insert;
    regExtract(rule, localId, {nullptr, &target, &pattern});
  } else if (rule.starts_with("!!TYPE=")) {
    kind = SelectorKind::Type;
    regExtract(rule, type, {nullptr, &target, &pattern});
  } else if (rule.starts_with("!!PORT=")) {
    kind = SelectorKind::Port;
    regExtract(rule, port, {nullptr, &target, &pattern});
  } else if (rule.starts_with("!!SERVER=")) {
    kind = SelectorKind::Server;
    regExtract(rule, server, {nullptr, &target, &pattern});
  } else {
    kind = SelectorKind::Unknown;
  }
}

std::string ParsedSelector::localRange(std::string &remark) const {
  // PCRE multiline matching historically let an INSERT line supply the first
  // valid local range. A provider can only take its range from a GROUPID line.
  if (kind != SelectorKind::GroupId ||
      original.find("\n!!INSERT=") == std::string::npos)
    return target;
  std::string range;
  remark.clear();
  regExtract(original, localId, {nullptr, &range, &remark});
  return range;
}

const std::string &ParsedSelector::remarkPattern() const {
  switch (kind) {
  case SelectorKind::Remark:
  case SelectorKind::Literal:
  case SelectorKind::Script:
  case SelectorKind::Unknown:
    return original;
  default:
    return pattern;
  }
}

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

uint64_t selectorStorageBytes(const GroupSelectors &selectors) noexcept {
  uint64_t bytes = selectors.capacity() * sizeof(ParsedSelector);
  for (const auto &selector : selectors)
    for (const auto *text : {&selector.original, &selector.target, &selector.pattern})
      if (text->capacity() > std::string().capacity())
        bytes += text->capacity() + 1;
  return bytes;
}

GroupSelectors parseGroupSelectors(const std::vector<std::string> &rules) {
  GroupSelectors selectors;
  selectors.reserve(rules.size());
  for (const auto &rule : rules)
    selectors.emplace_back(rule);
  return selectors;
}
