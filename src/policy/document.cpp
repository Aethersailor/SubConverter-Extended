#include "document.h"

#include <algorithm>
#include <charconv>
#include <iterator>
#include <set>
#include <sstream>
#include <string_view>

#include <yaml-cpp/eventhandler.h>
#include <yaml-cpp/yaml.h>

#include "utils/http_url.h"
#include "utils/network.h"
#include "utils/regexp.h"

namespace subscription {
namespace {

using YAML::Node;

struct InvalidPolicy {
  const char *code;
};

void require(bool valid, const char *code = "invalid-policy") {
  if (!valid)
    throw InvalidPolicy{code};
}

// Check the stream before allocating a YAML graph. A byte limit alone allows
// large numbers of tiny nodes. The deepest collection in v1 is a member map.
class PolicyLimits final : public YAML::EventHandler {
public:
  explicit PolicyLimits(size_t &used) : nodes(used) {}

private:
  static constexpr size_t max_nodes = 65536;
  size_t &nodes;
  size_t depth = 0;
  CompiledRegex single_line{R"([^\x00-\x1f\x7f-\x9f\x{2028}\x{2029}]+)",
                            CompiledRegexMode::FullMatch};

  void collection(const std::string &tag, YAML::anchor_t anchor) {
    require(!anchor && tag == "?" && ++depth <= 5 && ++nodes <= max_nodes);
  }

  void OnDocumentStart(const YAML::Mark &) override {}
  void OnDocumentEnd() override {}
  void OnNull(const YAML::Mark &, YAML::anchor_t) override { require(false); }
  void OnAlias(const YAML::Mark &, YAML::anchor_t) override { require(false); }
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

Node readYaml(const std::string &content, size_t &nodes) {
  require(content.size() <= kMaxPolicyBytes && content.find('\0') == std::string::npos);
  std::istringstream input(content);
  YAML::Parser parser(input);
  PolicyLimits limits(nodes);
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
          pattern.find('`') == std::string::npos && regValid(pattern), "invalid-selector");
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
  require(ready.size() == groups.size(), "group-cycle");
}

bool validId(const std::string &id) {
  return !builtin(id) && regMatch(id, "[a-zA-Z0-9_.-]+");
}

// Names are also emitted as INI keys and comma-delimited rule policies.
std::string groupName(const Node &node) {
  const auto &name = scalar(node);
  require(!builtin(name) && name.find_first_of(",=\";#[]\\|`{}") == std::string::npos &&
          !name.starts_with("!!") && !name.starts_with("script:"));
  return name;
}

bool validDomain(std::string_view host) {
  if (host.empty() || host.size() > 253 || host.back() == '.')
    return false;
  while (!host.empty()) {
    const auto label = host.substr(0, host.find('.'));
    if (label.empty() || label.size() > 63 || label.front() == '-' ||
        label.back() == '-' ||
        label.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-") !=
            std::string_view::npos)
      return false;
    if (label.size() == host.size())
      break;
    host.remove_prefix(label.size() + 1);
  }
  return true;
}

// Keep destination IDs unresolved until the base document is available.
PolicyRules readRules(const Node &rules, size_t max_rulesets, bool prepend) {
  require(rules.IsSequence(), "invalid-rule");
  require(!max_rulesets || rules.size() <= max_rulesets, "input-limit");
  PolicyRules output;
  output.reserve(rules.size());
  for (const auto &node : rules) {
    require(node.IsMap());
    auto &rule = output.emplace_back();
    const bool final = node["final"].IsDefined();
    rule.group = scalar(node[final ? "final" : "policy"]);
    require(builtin(rule.group) || validId(rule.group));
    if (final) {
      require(!prepend && node.size() == 1 && output.size() == rules.size(), "invalid-rule");
      rule.kind = RuleSourceKind::Final;
    } else if (const auto domain = node["domain"]) {
      fields(node, {"policy", "domain"});
      rule.kind = RuleSourceKind::Domain;
      rule.source = scalar(domain);
      require(validDomain(rule.source), "invalid-rule");
    } else {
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
  return output;
}

PolicyOverrides readOverrides(const Node &root, bool allow_local, size_t max_rulesets) {
  fields(root, {"apiVersion", "kind", "extends", "overrides"});
  if (root["apiVersion"] || root["kind"])
    require(scalar(root["apiVersion"]) == "sce/v1" && scalar(root["kind"]) == "Policy");
  PolicyOverrides result;
  result.parent = location(root["extends"], allow_local);
  const auto changes = root["overrides"];
  fields(changes, {"groups", "rules"});
  if (const auto names = changes["groups"]) {
    require(names.IsSequence() && names.size());
    for (const auto &entry : names) {
      fields(entry, {"id", "name"});
      const auto id = scalar(entry["id"]);
      require(validId(id) && result.names.emplace(id, groupName(entry["name"])).second);
    }
  }
  if (const auto rules = changes["rules"]) {
    fields(rules, {"prepend"});
    result.prepend = readRules(rules["prepend"], max_rulesets, true);
    require(!result.prepend.empty());
  }
  require(!result.names.empty() || !result.prepend.empty());
  return result;
}

class GroupIndex {
  std::vector<PolicyGroup> &groups;
  std::map<std::string, size_t> ids;
  // Repeated short IDs must not expand to an unbounded volume of long names.
  size_t name_budget = kMaxPolicyBytes;

  void chargeName(size_t index) {
    const auto length = groups[index].config.Name.size();
    require(length <= name_budget, "input-limit");
    name_budget -= length;
  }

  size_t resolve(const std::string &id) {
    const auto it = ids.find(id);
    require(it != ids.end(), "unknown-group");
    chargeName(it->second);
    return it->second;
  }

public:
  explicit GroupIndex(std::vector<PolicyGroup> &output) : groups(output) {}

  void read(const Node &nodes) {
    require(nodes && nodes.IsSequence() && nodes.size(), "invalid-group");
    std::set<std::string> names;
    for (const auto &node : nodes) {
      fields(node, {"id", "name", "type", "members", "health-check", "strategy"});
      const auto id = scalar(node["id"]);
      auto name = groupName(node["name"]);
      require(validId(id), "invalid-group");
      require(ids.emplace(id, groups.size()).second, "duplicate-id");
      require(names.insert(name).second, "duplicate-name");
      auto &group = groups.emplace_back().config;
      group.Name = std::move(name);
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

  void bindRules(PolicyRules &rules) {
    for (auto &rule : rules) {
      if (builtin(rule.group))
        continue;
      rule.group_index = resolve(rule.group);
      rule.group.clear();
    }
  }

  void apply(std::vector<PolicyOverrides> &layers, PolicyRules &rules) {
    // Validate each generation independently. All renames within one
    // generation are simultaneous, so swapping two names is well-defined.
    for (auto it = layers.rbegin(); it != layers.rend(); ++it) {
      if (!it->names.empty()) {
        for (auto &[id, name] : it->names) {
          const auto found = ids.find(id);
          require(found != ids.end(), "unknown-group");
          auto &group = groups[found->second];
          group.config.Name = std::move(name);
          group.name_overridden = true;
        }
        std::set<std::string_view> names;
        name_budget = kMaxPolicyBytes;
        for (const auto &group : groups) {
          require(names.insert(group.config.Name).second, "duplicate-name");
          for (const auto ref : group.references)
            chargeName(ref);
        }
        for (const auto &rule : rules)
          if (rule.group_index)
            chargeName(*rule.group_index);
      }
      bindRules(it->prepend);
      rules.insert(rules.begin(), std::make_move_iterator(it->prepend.begin()),
                   std::make_move_iterator(it->prepend.end()));
    }

    // Only group references need rebinding. Never rewrite regexes, builtin
    // actions or rule text on a display-name match.
    for (auto &group : groups) {
      size_t ref = 0;
      for (auto &member : group.members)
        if (member.kind == SelectorKind::Literal && !builtin(member.original))
          member.original = groups[group.references.at(ref++)].config.Name;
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
    require(it != kinds.end(), "invalid-target");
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
  fields(node, {"unsupported-group", "unsupported-node", "empty-group", "approximate-mapping",
                "server-side-subscription"});
  if (const auto value = node["unsupported-group"])
    options.reject_unsupported_groups = choice(value, "error", "skip");
  if (const auto value = node["unsupported-node"])
    options.reject_unsupported_nodes = choice(value, "error", "skip");
  if (const auto value = node["empty-group"])
    options.reject_empty_groups = choice(value, "error", "fallback");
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
  for (const auto &group : groups)
    bytes += group.config.Name.capacity() + group.config.Url.capacity() +
             selectorStorageBytes(group.members) + group.references.capacity() * sizeof(size_t);
  for (const auto &rule : rules)
    bytes += rule.group.capacity() + rule.source.capacity() +
             rule.options.stash_format.capacity();
  for (const auto &entry : targets)
    bytes += sizeof(entry) + entry.second.base.capacity() +
             entry.second.health_url.capacity();
  return bytes;
}

uint64_t PolicyOverrides::retainedBytes() const noexcept {
  uint64_t bytes = sizeof(PolicyOverrides) + parent.capacity() +
                   prepend.capacity() * sizeof(PolicyRule);
  for (const auto &entry : names)
    bytes += sizeof(entry) + 4 * sizeof(void *) + entry.first.capacity() +
             entry.second.capacity();
  for (const auto &rule : prepend)
    bytes += rule.group.capacity() + rule.source.capacity() +
             rule.options.stash_format.capacity();
  return bytes;
}

PolicyReadStatus PolicyReader::read(const std::string &root_path,
                                    const std::string &content, size_t max_rulesets,
                                    PolicyDocument &result) {
  try {
    require(content.size() <= kMaxPolicyBytes - bytes_, "input-limit");
    bytes_ += content.size();
    const auto root = readYaml(content, nodes_);
    if (root["extends"]) {
      // Reject a cycle or excess depth before contacting the next source.
      require(layers_.size() + 1 < kMaxPolicyLayers && bytes_ < kMaxPolicyBytes,
              "input-limit");
      const auto &current = layers_.empty() ? root_path : pending().parent;
      auto layer = readOverrides(root, !isLink(current), max_rulesets);
      require(layer.parent != root_path &&
              std::none_of(layers_.begin(), layers_.end(), [&](const auto &entry) {
                return entry.parent == layer.parent;
              }), "invalid-override");
      prepended_ += layer.prepend.size();
      require(!max_rulesets || prepended_ <= max_rulesets, "input-limit");
      layers_.push_back(std::move(layer));
      return PolicyReadStatus::NeedsParent;
    }

    fields(root, {"apiVersion", "kind", "groups", "rules", "targets", "compatibility"});
    require(scalar(root["apiVersion"]) == "sce/v1" && scalar(root["kind"]) == "Policy");
    PolicyDocument document;
    GroupIndex groups(document.groups);
    groups.read(root["groups"]);
    if (const auto rules = root["rules"]) {
      require(!max_rulesets || rules.size() <= max_rulesets - prepended_, "input-limit");
      document.rules = readRules(rules, max_rulesets, false);
      groups.bindRules(document.rules);
    }
    if (const auto targets = root["targets"])
      readTargets(targets, document);
    if (const auto compatibility = root["compatibility"])
      readCompatibility(compatibility, document.requirements);
    if (!layers_.empty()) {
      groups.apply(layers_, document.rules);
      document.override_layers = layers_.size();
      document.prepended_rules = prepended_;
    }
    result = std::move(document);
    return PolicyReadStatus::Complete;
  } catch (const InvalidPolicy &error) {
    error_ = error.code;
    return PolicyReadStatus::Invalid;
  } catch (const YAML::Exception &) {
    return PolicyReadStatus::Invalid;
  }
}

std::optional<PolicyDocument> parsePolicyDocument(const std::string &content,
                                                  size_t max_rulesets) {
  PolicyDocument result;
  if (PolicyReader{}.read({}, content, max_rulesets, result) != PolicyReadStatus::Complete)
    return std::nullopt;
  return result;
}

} // namespace subscription
