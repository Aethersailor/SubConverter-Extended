#include "selector.h"

#include "utils/regexp.h"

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

uint64_t selectorStorageBytes(const GroupSelectors &selectors) noexcept {
  uint64_t bytes = selectors.capacity() * sizeof(ParsedSelector);
  for (const auto &selector : selectors)
    bytes += selector.original.capacity() + selector.target.capacity() +
             selector.pattern.capacity();
  return bytes;
}

GroupSelectors parseGroupSelectors(const std::vector<std::string> &rules) {
  GroupSelectors selectors;
  selectors.reserve(rules.size());
  for (const auto &rule : rules)
    selectors.emplace_back(rule);
  return selectors;
}
