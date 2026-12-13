#include "clash_proxy.h"

#include <cstdint>
#include <stdexcept>
#include <string>
#include <unordered_set>

#include <nlohmann/json.hpp>
#include <yaml-cpp/emitter.h>
#include <yaml-cpp/emitfromevents.h>
#include "nodeevents.h"

#include "parser/param_compat.h"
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

YAML::Node jsonToYaml(const nlohmann::json &value, bool reality_options = false) {
  if (value.is_null())
    return YAML::Node(YAML::NodeType::Null);
  if (value.is_boolean())
    return YAML::Node(value.get<bool>());
  if (value.is_number_unsigned())
    return YAML::Node(value.get<std::uint64_t>());
  if (value.is_number_integer())
    return YAML::Node(value.get<std::int64_t>());
  if (value.is_number_float())
    return YAML::Node(value.get<double>());
  if (value.is_string())
    return stringToYaml(value.get_ref<const std::string &>());

  if (value.is_array()) {
    YAML::Node result(YAML::NodeType::Sequence);
    for (const auto &item : value)
      result.push_back(jsonToYaml(item));
    return result;
  }

  if (value.is_object()) {
    YAML::Node result(YAML::NodeType::Map);
    for (auto item = value.begin(); item != value.end(); ++item) {
      // Reality short IDs must remain quoted, including numeric-looking IDs.
      const bool quote_id = reality_options && item.key() == "short-id" &&
                            item->is_string();
      result.force_insert(stringToYaml(item.key()),
                          quote_id ? stringToYaml(item->get_ref<const std::string &>(), true)
                                   : jsonToYaml(item.value()));
    }
    return result;
  }

  throw std::runtime_error("unsupported canonical proxy JSON value");
}

void applyBooleanOverlay(YAML::Node &mapping, const std::string &protocol,
                         const std::string &parameter,
                         const tribool &requested) {
  if (requested.is_undef() ||
      !mihomo::isParamSupported(protocol, parameter) ||
      mihomo::isParamHardcoded(protocol, parameter))
    return;
  mapping[parameter] = requested.get();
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

void emitCanonicalYaml(const YAML::Node &node, YAML::Emitter &emitter) {
  CanonicalEmitter handler(emitter);
  YAML::NodeEvents(node).Emit(handler);
  if (!emitter.good())
    throw std::runtime_error("YAML emission failed: " + emitter.GetLastError());
}

} // namespace

YAML::Node buildYamlString(const std::string &value) {
  return stringToYaml(value);
}

YAML::Node buildQuotedYamlString(const std::string &value) {
  return stringToYaml(value, true);
}

YAML::Node buildCanonicalClashProxy(const Proxy &proxy,
                                    const ClashProxyOverlay &overlay) {
  const nlohmann::json canonical =
      nlohmann::json::parse(proxy.CanonicalProxyJson);
  if (!canonical.is_object())
    throw std::runtime_error("canonical proxy must be a JSON object");

  YAML::Node result(YAML::NodeType::Map);
  result["name"] = stringToYaml(proxy.Remark);
  result["server"] = stringToYaml(proxy.Hostname);
  if (canonical.contains("port"))
    result["port"] = proxy.Port;

  for (auto item = canonical.begin(); item != canonical.end(); ++item) {
    const std::string &key = item.key();
    if (key == "name" || key == "server" || key == "port")
      continue;
    // JSON object keys are unique. Avoid scanning the growing YAML mapping.
    result.force_insert(stringToYaml(key),
                        jsonToYaml(item.value(), key == "reality-opts"));
  }

  const std::string protocol = canonical.value("type", std::string());
  applyBooleanOverlay(result, protocol, "udp", overlay.udp);
  applyBooleanOverlay(result, protocol, "skip-cert-verify",
                      overlay.skip_cert_verify);
  applyBooleanOverlay(result, protocol, "tfo", overlay.tfo);
  applyBooleanOverlay(result, protocol, "xudp", overlay.xudp);
  return result;
}

std::string dumpCanonicalClashYaml(const YAML::Node &node,
                                   size_t max_output_bytes) {
  if (max_output_bytes == std::numeric_limits<size_t>::max()) {
    YAML::Emitter emitter;
    emitCanonicalYaml(node, emitter);
    return std::string(emitter.c_str(), emitter.size());
  }

  BoundedOutputSink sink(max_output_bytes);
  BoundedOutputStream stream(sink);
  YAML::Emitter emitter(stream);
  emitCanonicalYaml(node, emitter);
  return sink.release();
}
