#include "clash_proxy.h"

#include <cstdint>
#include <stdexcept>
#include <string>
#include <unordered_set>

#include <yaml-cpp/emitter.h>
#include <yaml-cpp/emitfromevents.h>
#include "nodeevents.h"

#include "parser/config/canonical_proxy.h"
#include "parser/param_compat.h"
#include "policy/outcome.h"
#include "utils/bounded_output.h"

namespace {

constexpr const char *kQuotedCanonicalStringTag =
    "tag:aethersailor.github.io,2026:canonical-string";

bool isDigit(char value) { return value >= '0' && value <= '9'; }

bool allDigitsInBase(const std::string &value, size_t start, int base) {
  if (start == value.size())
    return false;
  for (size_t i = start; i < value.size(); ++i) {
    const char c = value[i];
    if (isDigit(c)) {
      if (c - '0' >= base)
        return false;
      continue;
    }
    if (base == 16 && ((c >= 'a' && c <= 'f') ||
                       (c >= 'A' && c <= 'F')))
      continue;
    return false;
  }
  return true;
}

bool isYamlNumericScalar(const std::string &value) {
  if (value.empty())
    return false;
  const char first = value.front();
  if (!isDigit(first) && first != '+' && first != '-' && first != '.')
    return false;

  std::string plain;
  plain.reserve(value.size());
  for (char c : value) {
    if (c != '_')
      plain.push_back(c);
  }

  size_t pos = 0;
  if (plain[pos] == '+' || plain[pos] == '-') {
    if (++pos == plain.size())
      return false;
  }

  if (pos + 2 <= plain.size() && plain[pos] == '0') {
    const char prefix = plain[pos + 1];
    if (prefix == 'x' || prefix == 'X')
      return allDigitsInBase(plain, pos + 2, 16);
    if (prefix == 'o' || prefix == 'O')
      return allDigitsInBase(plain, pos + 2, 8);
    if (prefix == 'b' || prefix == 'B')
      return allDigitsInBase(plain, pos + 2, 2);
  }

  bool has_mantissa_digit = false;
  while (pos < plain.size() && isDigit(plain[pos])) {
    has_mantissa_digit = true;
    ++pos;
  }
  if (pos < plain.size() && plain[pos] == '.') {
    ++pos;
    while (pos < plain.size() && isDigit(plain[pos])) {
      has_mantissa_digit = true;
      ++pos;
    }
  }
  if (!has_mantissa_digit)
    return false;

  if (pos < plain.size() && (plain[pos] == 'e' || plain[pos] == 'E')) {
    ++pos;
    if (pos < plain.size() && (plain[pos] == '+' || plain[pos] == '-'))
      ++pos;
    const size_t exponent_start = pos;
    while (pos < plain.size() && isDigit(plain[pos]))
      ++pos;
    if (pos == exponent_start)
      return false;
  }
  return pos == plain.size();
}

bool isYamlTimestampScalar(const std::string &value) {
  if (value.size() < 8 || !isDigit(value[0]) || !isDigit(value[1]) ||
      !isDigit(value[2]) || !isDigit(value[3]) || value[4] != '-')
    return false;

  size_t pos = 5;
  size_t digits = 0;
  while (pos < value.size() && digits < 2 && isDigit(value[pos])) {
    ++pos;
    ++digits;
  }
  if (digits == 0 || pos == value.size() || value[pos++] != '-')
    return false;
  digits = 0;
  while (pos < value.size() && digits < 2 && isDigit(value[pos])) {
    ++pos;
    ++digits;
  }
  if (digits == 0)
    return false;
  return pos == value.size() || value[pos] == 'T' || value[pos] == 't' ||
         value[pos] == ' ';
}

bool requiresExplicitStringStyle(const std::string &value) {
  // Match the non-string scalar forms resolved by gopkg.in/yaml.v3, which is
  // used by Mihomo. yaml-cpp does not automatically quote every one of these
  // when the original value came from a JSON string (notably leading-zero
  // integers), so relying on its default emitter loses canonical JSON types.
  static const std::unordered_set<std::string> resolved_literals = {
      "",      "~",     "null",  "Null",  "NULL",  "true",
      "True",  "TRUE",  "false", "False", "FALSE", ".nan",
      ".NaN",  ".NAN",  ".inf",  ".Inf",  ".INF",  "+.inf",
      "+.Inf", "+.INF", "-.inf", "-.Inf", "-.INF", "<<",
  };
  if (resolved_literals.find(value) != resolved_literals.end())
    return true;

  // yaml.v3 rejects leading-colon plain scalars inside flow collections.
  if (!value.empty() && value.front() == ':')
    return true;

  if (isYamlNumericScalar(value))
    return true;

  // yaml.v3 recognizes dates and RFC3339-like timestamps. Quoting the same
  // syntactic family (including an invalid date) is conservative and keeps a
  // JSON string a string without changing its value.
  return isYamlTimestampScalar(value);
}

YAML::Node stringToYaml(const std::string &value, bool force_quoted = false) {
  YAML::Node result(value);
  if (force_quoted || requiresExplicitStringStyle(value))
    result.SetTag(kQuotedCanonicalStringTag);
  return result;
}

YAML::Node jsonToYaml(const CanonicalProxy::Value &value,
                      bool reality_options = false) {
  if (value.IsNull())
    return YAML::Node(YAML::NodeType::Null);
  if (value.IsBool())
    return YAML::Node(value.GetBool());
  if (value.IsUint64())
    return YAML::Node(value.GetUint64());
  if (value.IsInt64())
    return YAML::Node(value.GetInt64());
  if (value.IsDouble())
    return YAML::Node(value.GetDouble());
  if (value.IsString())
    return stringToYaml(std::string(CanonicalProxy::text(value)));

  if (value.IsArray()) {
    YAML::Node result(YAML::NodeType::Sequence);
    for (const auto &item : value.GetArray())
      result.push_back(jsonToYaml(item));
    return result;
  }

  YAML::Node result(YAML::NodeType::Map);
  for (const auto &item : value.GetObject()) {
    const std::string key(CanonicalProxy::text(item.name));
    const bool quote_id = reality_options && key == "short-id" &&
                          item.value.IsString();
    result.force_insert(
        stringToYaml(key),
        quote_id ? stringToYaml(std::string(CanonicalProxy::text(item.value)), true)
                 : jsonToYaml(item.value));
  }
  return result;
}

enum class OverlayAction { Inherit, Write, Fixed, Unsupported };

// Consult the generated Mihomo capability table once. The serializer and
// inspector use the same decision, including protocol-fixed parameters.
OverlayAction applyBooleanOverlay(YAML::Node &mapping, const std::string &protocol,
                                  const std::string &parameter,
                                  const tribool &requested) {
  if (requested.is_undef())
    return OverlayAction::Inherit;
  if (!mihomo::isParamSupported(protocol, parameter))
    return OverlayAction::Unsupported;
  if (mihomo::isParamHardcoded(protocol, parameter))
    return OverlayAction::Fixed;
  mapping[parameter] = requested.get();
  return OverlayAction::Write;
}

void recordOverlay(subscription::NodeOptionOutcome &outcome, OverlayAction action,
                   const CanonicalProxy::Value &canonical, const char *parameter,
                   const tribool &requested, tribool http_flag = {}) {
  if (action == OverlayAction::Inherit)
    return;
  tribool emitted;
  if (action == OverlayAction::Write) {
    ++outcome.applied;
    emitted = requested;
  } else if (!http_flag.is_undef()) {
    ++outcome.http_specific;
    emitted = http_flag;
  } else {
    if (action == OverlayAction::Fixed)
      ++outcome.fixed;
    else
      ++outcome.unsupported;
    const auto field = canonical.FindMember(parameter);
    if (field != canonical.MemberEnd() && field->value.IsBool())
      emitted = field->value.GetBool();
  }
  if (emitted.is_undef())
    ++outcome.no_boolean;
  else if (emitted)
    ++outcome.true_count;
  else
    ++outcome.false_count;
}

// Use yaml-cpp's normal traversal for aliases, tags and collection styles.
// Only our private scalar tag changes the emitter's next local format.
class CanonicalEmitter final : public YAML::EmitFromEvents {
public:
  explicit CanonicalEmitter(YAML::Emitter &emitter)
      : YAML::EmitFromEvents(emitter), emitter_(emitter) {}

  void OnScalar(const YAML::Mark &mark, const std::string &tag,
                YAML::anchor_t anchor, const std::string &value) override {
    if (tag == kQuotedCanonicalStringTag) {
      emitter_ << YAML::DoubleQuoted;
      YAML::EmitFromEvents::OnScalar(mark, "", anchor, value);
    } else {
      YAML::EmitFromEvents::OnScalar(mark, tag, anchor, value);
    }
  }

private:
  YAML::Emitter &emitter_;
};

} // namespace

YAML::Node buildYamlString(const std::string &value) {
  return stringToYaml(value);
}

YAML::Node buildQuotedYamlString(const std::string &value) {
  return stringToYaml(value, true);
}

YAML::Node buildCanonicalClashProxy(const Proxy &proxy,
                                    const ClashProxyOverlay &overlay) {
  return buildPlannedClashProxy(proxy, overlay, nullptr);
}

YAML::Node buildPlannedClashProxy(const Proxy &proxy, const ClashProxyOverlay &overlay,
                                  subscription::MihomoOptionOutcomes *outcomes) {
  return buildTracedClashProxy(proxy, overlay, outcomes, {});
}

YAML::Node buildTracedClashProxy(const Proxy &proxy, const ClashProxyOverlay &overlay,
                                 subscription::MihomoOptionOutcomes *outcomes,
                                 subscription::NodeTrace trace) {
  const auto &canonical = proxy.Canonical->mapping;
  YAML::Node result(YAML::NodeType::Map);
  result["name"] = stringToYaml(proxy.Remark);
  result["server"] = stringToYaml(proxy.Hostname);
  if (canonical.HasMember("port"))
    result["port"] = proxy.Port;

  const std::string protocol(CanonicalProxy::text(canonical["type"]));
  if (trace && proxy.Type == ProxyType::Unknown) {
    const auto schema = mihomo::PARAM_COMPAT.find(protocol);
    if (schema != mihomo::PARAM_COMPAT.end())
      trace.schemaProtocol(schema->first.c_str());
  }
  // Explicit node:http links carry a request override even though the
  // compatibility table treats HTTP certificate verification as hardcoded.
  const tribool http_flag = protocol == "http" ? proxy.AllowInsecure : tribool{};
  bool insert_http_flag = !http_flag.is_undef();
  for (const auto &item : canonical.GetObject()) {
    const std::string key(CanonicalProxy::text(item.name));
    if (key == "name" || key == "server" || key == "port")
      continue;
    if (insert_http_flag && key >= "skip-cert-verify") {
      result["skip-cert-verify"] = proxy.AllowInsecure.get();
      insert_http_flag = false;
      if (key == "skip-cert-verify")
        continue;
    }
    result.force_insert(stringToYaml(key),
                        jsonToYaml(item.value, key == "reality-opts"));
  }
  if (insert_http_flag)
    result["skip-cert-verify"] = proxy.AllowInsecure.get();

  const auto udp = applyBooleanOverlay(result, protocol, "udp", overlay.udp);
  const auto scv = applyBooleanOverlay(result, protocol, "skip-cert-verify",
                                       overlay.skip_cert_verify);
  const auto tfo = applyBooleanOverlay(result, protocol, "tfo", overlay.tfo);
  const auto xudp = applyBooleanOverlay(result, protocol, "xudp", overlay.xudp);
  if (trace) {
    using namespace subscription;
    const auto record = [&](NodeField key, const char *parameter,
                            OverlayAction action, const tribool &requested) {
      if (action == OverlayAction::Write) {
        // The compatibility projection omits some native booleans. Compare
        // against the input mapping, not the reduced fields on Proxy.
        const auto original = canonical.FindMember(parameter);
        const bool changed = original != canonical.MemberEnd() &&
                             original->value.IsBool() &&
                             original->value.GetBool() != requested.get();
        trace.field(key, changed ? NodeFieldAction::Overridden : NodeFieldAction::Applied);
      } else if (action != OverlayAction::Inherit)
        trace.field(key, action == OverlayAction::Fixed ? NodeFieldAction::Fixed
                                                       : NodeFieldAction::Unsupported);
    };
    record(NodeField::Udp, "udp", udp, overlay.udp);
    record(NodeField::Tfo, "tfo", tfo, overlay.tfo);
    record(NodeField::Xudp, "xudp", xudp, overlay.xudp);
    if (!http_flag.is_undef() && scv != OverlayAction::Write)
      trace.field(NodeField::Scv, NodeFieldAction::Http);
    else
      record(NodeField::Scv, "skip-cert-verify", scv, overlay.skip_cert_verify);
  }
  if (outcomes) {
    recordOverlay(outcomes->udp, udp, canonical, "udp", overlay.udp);
    recordOverlay(outcomes->skip_cert_verify, scv, canonical, "skip-cert-verify",
                  overlay.skip_cert_verify, http_flag);
    recordOverlay(outcomes->tfo, tfo, canonical, "tfo", overlay.tfo);
  }
  return result;
}

void emitCanonicalYaml(const YAML::Node &node, YAML::Emitter &emitter) {
  CanonicalEmitter handler(emitter);
  YAML::NodeEvents(node).Emit(handler);
}

std::string writeClashYaml(size_t max_output_bytes,
                           const std::function<void(YAML::Emitter &)> &write) {
  const auto render = [&](YAML::Emitter &emitter) {
    write(emitter);
    if (!emitter.good())
      throw std::runtime_error("YAML emission failed: " + emitter.GetLastError());
  };
  if (max_output_bytes == std::numeric_limits<size_t>::max()) {
    YAML::Emitter emitter;
    render(emitter);
    return std::string(emitter.c_str(), emitter.size());
  }

  BoundedOutputSink sink(max_output_bytes);
  BoundedOutputStream stream(sink);
  YAML::Emitter emitter(stream);
  render(emitter);
  return sink.release();
}

std::string dumpCanonicalClashYaml(const YAML::Node &node,
                                   size_t max_output_bytes) {
  return writeClashYaml(max_output_bytes, [&](YAML::Emitter &out) {
    emitCanonicalYaml(node, out);
  });
}
