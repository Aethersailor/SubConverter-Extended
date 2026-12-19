#include "document.h"

#include <algorithm>
#include <charconv>
#include <set>
#include <sstream>
#include <string_view>

#include <yaml-cpp/eventhandler.h>
#include <yaml-cpp/yaml.h>

#include "utils/http_url.h"
#include "utils/regexp.h"

namespace subscription {
namespace {

using YAML::Node;

struct InvalidPolicy {};

void require(bool valid) {
  if (!valid)
    throw InvalidPolicy{};
}

// Check the stream before allocating a YAML graph. A byte limit alone allows
// large numbers of tiny nodes. The deepest collection in v1 is a member map.
class PolicyLimits final : public YAML::EventHandler {
  static constexpr size_t max_nodes = 65536;
  size_t nodes = 0;
  size_t depth = 0;
  CompiledRegex single_line{R"([^\x00-\x1f\x7f-\x9f\x{2028}\x{2029}]+)",
                            CompiledRegexMode::FullMatch};

  void collection(const std::string &tag, YAML::anchor_t anchor) {
    require(!anchor && tag == "?" && ++depth <= 5 && ++nodes <= max_nodes);
  }

  void OnDocumentStart(const YAML::Mark &) override { require(!nodes); }
  void OnDocumentEnd() override {}
  void OnNull(const YAML::Mark &, YAML::anchor_t) override { throw InvalidPolicy{}; }
  void OnAlias(const YAML::Mark &, YAML::anchor_t) override { throw InvalidPolicy{}; }
  void OnScalar(const YAML::Mark &, const std::string &tag, YAML::anchor_t anchor,
                const std::string &value) override {
    require(!anchor && (tag == "?" || tag == "!") && ++nodes <= max_nodes &&
            single_line.matches(value) && value.front() != ' ' && value.back() != ' ');
  }
  void OnMapStart(const YAML::Mark &, const std::string &tag, YAML::anchor_t anchor,
                  YAML::EmitterStyle::value) override {
    collection(tag, anchor);
  }
  void OnMapEnd() override { --depth; }
  void OnSequenceStart(const YAML::Mark &, const std::string &tag, YAML::anchor_t anchor,
                       YAML::EmitterStyle::value) override {
    collection(tag, anchor);
  }
  void OnSequenceEnd() override { --depth; }
};

Node readYaml(const std::string &content) {
  require(content.size() <= kMaxPolicyBytes && content.find('\0') == std::string::npos);
  std::istringstream input(content);
  YAML::Parser parser(input);
  PolicyLimits limits;
  require(parser.HandleNextDocument(limits) && !parser.HandleNextDocument(limits));
  return YAML::Load(content);
}

const std::string &scalar(const Node &node) {
  require(node && node.IsScalar());
  return node.Scalar();
}

void fields(const Node &node, std::initializer_list<std::string_view> allowed) {
  require(node && node.IsMap() && node.size() <= allowed.size());
  std::set<std::string_view> seen;
  for (const auto &field : node) {
    const auto &key = scalar(field.first);
    require(std::find(allowed.begin(), allowed.end(), key) != allowed.end() &&
            seen.insert(key).second);
  }
}

Integer number(const Node &node, Integer minimum = 1) {
  const auto &text = scalar(node);
  Integer value = 0;
  const auto end = text.data() + text.size();
  const auto parsed = std::from_chars(text.data(), end, value);
  require(node.Tag() == "?" && text.front() != '-' && parsed.ec == std::errc{} &&
          parsed.ptr == end && value >= minimum);
  return value;
}

bool choice(const Node &node, std::string_view yes, std::string_view no) {
  const auto &value = scalar(node);
  require(value == yes || value == no);
  return value == yes;
}

bool boolean(const Node &node) {
  require(node.Tag() == "?");
  return choice(node, "true", "false");
}

// Locations are data only. File scope and network authorization are checked
// separately when the selected target actually needs the resource.
std::string location(const Node &node, bool allow_local = false) {
  const auto &value = scalar(node);
  require(value.find_first_of("\\,\"|`{}") == std::string::npos &&
          value.find("[]") == std::string::npos &&
          value.find("!!import:") == std::string::npos);
  if (value.starts_with("https://") || value.starts_with("http://")) {
    const auto host = value.find("://") + 3;
    const auto end = value.find_first_of("/?#", host);
    const auto authority = std::string_view(value).substr(host, end - host);
    require(!authority.empty() && !authority.ends_with(':') &&
            value.find(' ') == std::string::npos && isValidHttpUrl(value));
  } else {
    require(allow_local && value.front() != '/' && value.back() != '/' &&
            value.find(':') == std::string::npos && !value.starts_with("!!") &&
            value != "." && !value.ends_with("/.") && value != ".." &&
            !value.starts_with("../") && !value.ends_with("/..") &&
            value.find("/../") == std::string::npos);
  }
  return value;
}

bool builtin(const std::string &name) {
  return name == "DIRECT" || name == "REJECT";
}

std::string expression(const Node &node) {
  const auto &pattern = scalar(node);
  require(!pattern.starts_with("!!") && !pattern.starts_with("[]") &&
          !pattern.starts_with("script:") && pattern.find("://") == std::string::npos &&
          pattern.find("{{") == std::string::npos && pattern.find("{%") == std::string::npos &&
          pattern.find('`') == std::string::npos && regValid(pattern));
  return pattern;
}

ParsedSelector selector(const Node &member) {
  fields(member, {"match", "source-id", "source-tag"});
  auto pattern = expression(member["match"]);
  require(!builtin(pattern));
  if (const auto id = member["source-id"]) {
    require(!member["source-tag"]);
    return {SelectorKind::GroupId, std::move(pattern), std::to_string(number(id, 0))};
  }
  if (const auto tag = member["source-tag"])
    return {SelectorKind::Group, std::move(pattern), expression(tag)};
  return {SelectorKind::Remark, std::move(pattern)};
}

void groupOptions(const Node &node, ProxyGroupConfig &group) {
  const auto type = scalar(node["type"]);
  using Type = ProxyGroupType;
  static const std::map<std::string, Type> types = {
      {"select", Type::Select}, {"url-test", Type::URLTest},
      {"fallback", Type::Fallback}, {"load-balance", Type::LoadBalance},
      {"smart", Type::Smart}, {"relay", Type::Relay}};
  const auto it = types.find(type);
  require(it != types.end());
  group.Type = it->second;
  if (const auto strategy = node["strategy"]) {
    require(group.Type == Type::LoadBalance);
    group.Strategy = choice(strategy, "round-robin", "consistent-hashing")
                         ? BalanceStrategy::RoundRobin
                         : BalanceStrategy::ConsistentHashing;
  }
  const auto probe = node["health-check"];
  if (group.Type == Type::Relay || group.Type == Type::Select) {
    require(!probe);
    return;
  }
  fields(probe, {"url", "interval", "tolerance", "timeout"});
  group.Url = location(probe["url"]);
  group.Interval = number(probe["interval"]);
  if (const auto tolerance = probe["tolerance"])
    group.Tolerance = number(tolerance, 0);
  if (const auto timeout = probe["timeout"])
    group.Timeout = number(timeout, 0);
}

// The work queue is temporary. Keep the graph in document order for target
// planning and avoid recursion even on a long chain of forward references.
void checkAcyclic(const std::vector<PolicyGroup> &groups) {
  std::vector<size_t> incoming(groups.size());
  for (const auto &group : groups)
    for (size_t to : group.references)
      ++incoming[to];
  std::vector<size_t> ready;
  for (size_t i = 0; i < incoming.size(); ++i)
    if (!incoming[i])
      ready.push_back(i);
  for (size_t i = 0; i < ready.size(); ++i)
    for (size_t to : groups[ready[i]].references)
      if (!--incoming[to])
        ready.push_back(to);
  require(ready.size() == groups.size());
}

class GroupIndex {
  std::vector<PolicyGroup> &groups;
  std::map<std::string, size_t> ids;
  // Repeated short IDs must not expand to an unbounded volume of long names.
  size_t name_budget = kMaxPolicyBytes;

  size_t resolve(const std::string &id) {
    const auto it = ids.find(id);
    require(it != ids.end());
    const auto &name = groups[it->second].config.Name;
    require(name.size() <= name_budget);
    name_budget -= name.size();
    return it->second;
  }

public:
  explicit GroupIndex(std::vector<PolicyGroup> &output) : groups(output) {}

  void read(const Node &nodes) {
    require(nodes && nodes.IsSequence() && nodes.size());
    std::set<std::string> names;
    for (const auto &node : nodes) {
      fields(node, {"id", "name", "type", "members", "health-check", "strategy"});
      const auto id = scalar(node["id"]);
      const auto name = scalar(node["name"]);
      require(!builtin(id) && regMatch(id, "[a-zA-Z0-9_.-]+") &&
              ids.emplace(id, groups.size()).second);
      // Names are also emitted as INI keys and comma-delimited rule policies.
      require(!builtin(name) && name.find_first_of(",=\";#[]\\|`{}") == std::string::npos &&
              !name.starts_with("!!") && !name.starts_with("script:") &&
              names.insert(name).second);
      auto &group = groups.emplace_back().config;
      group.Name = name;
      groupOptions(node, group);
    }

    for (size_t i = 0; i < groups.size(); ++i) {
      const auto members = nodes[i]["members"];
      require(members && members.IsSequence() && members.size());
      auto &selectors = groups[i].members;
      selectors.reserve(members.size());
      for (const auto &member : members) {
        require(member.IsMap());
        if (const auto ref = member["group"]) {
          require(member.size() == 1);
          const size_t target = resolve(scalar(ref));
          groups[i].references.push_back(target);
          selectors.emplace_back(SelectorKind::Literal, groups[target].config.Name);
        } else if (const auto literal = member["builtin"]) {
          require(member.size() == 1 && builtin(scalar(literal)));
          selectors.emplace_back(SelectorKind::Literal, scalar(literal));
        } else {
          selectors.emplace_back(selector(member));
        }
      }
    }
    checkAcyclic(groups);
  }

  void readRules(const Node &rules, size_t max_rulesets, PolicyRules &output) {
    require(rules.IsSequence() && (!max_rulesets || rules.size() <= max_rulesets));
    output.reserve(rules.size());
    for (const auto &node : rules) {
      require(node.IsMap());
      auto &rule = output.emplace_back();
      const bool final = node["final"].IsDefined();
      const auto policy = scalar(node[final ? "final" : "policy"]);
      if (builtin(policy))
        rule.group = policy;
      else
        rule.group_index = resolve(policy);
      if (final) {
        require(node.size() == 1 && output.size() == rules.size());
        rule.kind = RuleSourceKind::Final;
        continue;
      }
      fields(node, {"policy", "source", "format", "interval", "no-resolve"});
      rule.source = location(node["source"], true);
      if (const auto format = node["format"]) {
        rule.format = ruleFormat(scalar(format));
        require(rule.format.has_value());
      }
      if (const auto interval = node["interval"])
        rule.interval = number(interval);
      if (const auto no_resolve = node["no-resolve"])
        rule.options.no_resolve = boolean(no_resolve);
    }
  }
};

void readTargets(const Node &targets, PolicyDocument &result) {
  static const std::map<std::string, TargetKind> kinds = {
      {"mihomo", TargetKind::Clash}, {"surge", TargetKind::Surge},
      {"loon", TargetKind::Loon}, {"stash", TargetKind::Stash},
      {"quan", TargetKind::Quan}, {"quanx", TargetKind::QuanX},
      {"surfboard", TargetKind::Surfboard}, {"mellow", TargetKind::Mellow},
      {"singbox", TargetKind::SingBox}};
  require(targets.IsMap());
  for (const auto &entry : targets) {
    const auto it = kinds.find(scalar(entry.first));
    require(it != kinds.end());
    const auto kind = it->second;
    const auto [position, inserted] = result.targets.try_emplace(kind);
    require(inserted);
    auto &target = position->second;
    const auto &node = entry.second;
    if (kind == TargetKind::Clash) {
      fields(node, {"base", "prefer-providers", "provider-health-check"});
      if (const auto value = node["prefer-providers"])
        target.prefer_native = boolean(value);
      if (const auto probe = node["provider-health-check"]) {
        fields(probe, {"url", "interval"});
        target.health_url = location(probe["url"]);
        target.health_interval = number(probe["interval"]);
      }
    } else if (kind == TargetKind::Surge) {
      fields(node, {"base", "prefer-policy-path", "minimum-version"});
      if (const auto value = node["prefer-policy-path"])
        target.prefer_native = boolean(value);
      if (const auto version = node["minimum-version"])
        target.minimum_version = number(version);
    } else {
      fields(node, {"base"});
    }
    if (const auto base = node["base"])
      target.base = location(base, true);
  }
}

void readCompatibility(const Node &node, PolicyRequirements &options) {
  fields(node, {"unsupported-group", "unsupported-node", "approximate-mapping",
                "server-side-subscription"});
  if (const auto value = node["unsupported-group"])
    options.reject_unsupported_groups = choice(value, "error", "skip");
  if (const auto value = node["unsupported-node"])
    options.reject_unsupported_nodes = choice(value, "error", "skip");
  if (const auto value = node["approximate-mapping"])
    options.reject_approximate = choice(value, "error", "warn");
  if (const auto value = node["server-side-subscription"])
    options.deny_subscription_fetch = choice(value, "deny", "allow");
}

} // namespace

const PolicyTarget *PolicyDocument::targetFor(TargetKind kind) const {
  if (kind == TargetKind::ClashR)
    kind = TargetKind::Clash;
  const auto it = targets.find(kind);
  return it == targets.end() ? nullptr : &it->second;
}

uint64_t PolicyDocument::retainedBytes() const noexcept {
  // Account for all declared members, including groups omitted by a specific
  // target or list request. They remain alive in the selected document.
  uint64_t bytes = sizeof(PolicyDocument) + groups.capacity() * sizeof(PolicyGroup) +
                   rules.capacity() * sizeof(PolicyRule);
  for (const auto &[config, selectors, references] : groups)
    bytes += config.Name.capacity() + config.Url.capacity() +
             selectorStorageBytes(selectors) + references.capacity() * sizeof(size_t);
  for (const auto &rule : rules)
    bytes += rule.group.capacity() + rule.source.capacity() +
             rule.options.stash_format.capacity();
  for (const auto &entry : targets)
    bytes += sizeof(entry) + entry.second.base.capacity() +
             entry.second.health_url.capacity();
  return bytes;
}

std::optional<PolicyDocument> parsePolicyDocument(const std::string &content,
                                                  size_t max_rulesets) {
  try {
    const auto root = readYaml(content);
    fields(root, {"apiVersion", "kind", "groups", "rules", "targets", "compatibility"});
    require(scalar(root["apiVersion"]) == "sce/v1" && scalar(root["kind"]) == "Policy");
    PolicyDocument result;
    GroupIndex groups(result.groups);
    groups.read(root["groups"]);
    if (const auto rules = root["rules"])
      groups.readRules(rules, max_rulesets, result.rules);
    if (const auto targets = root["targets"])
      readTargets(targets, result);
    if (const auto compatibility = root["compatibility"])
      readCompatibility(compatibility, result.requirements);
    return result;
  } catch (const InvalidPolicy &) {
    return std::nullopt;
  } catch (const YAML::Exception &) {
    return std::nullopt;
  }
}

} // namespace subscription
