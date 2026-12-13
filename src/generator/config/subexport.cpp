#include "subexport_internal.h"

#include <algorithm>
#include <cctype>
#include <climits>
#include <optional>

#include "handler/settings.h"
#include "handler/settings_view.h"
#include "nodemanip.h"
#include "script/script_quickjs.h"
#include "utils/bounded_output.h"
#include "utils/base64/base64.h"
#include "utils/file.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"

#ifndef NO_JS_RUNTIME
// QuickJS still receives ordinary JS objects, never borrowed native references.
template <> struct qjs::js_traits<std::reference_wrapper<const Proxy>> {
  static JSValue wrap(JSContext *ctx,
                      std::reference_wrapper<const Proxy> node) noexcept {
    return qjs::js_traits<Proxy>::wrap(ctx, node.get());
  }
};
#endif

namespace {

class PreparedRangeMatcher {
public:
  explicit PreparedRangeMatcher(const std::string &range) {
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
        regGetMatch(value, reg_range, 3,
                    static_cast<std::string *>(nullptr), &range_begin_str,
                    &range_end_str);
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
        regGetMatch(value, reg_range, 3,
                    static_cast<std::string *>(nullptr), &range_begin_str,
                    &range_end_str);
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

  bool matches(int target) const {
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

private:
  enum class TermKind {
    Equal,
    Range,
    NotEqual,
    NotRange,
    LessOrEqual,
    GreaterOrEqual,
  };

  struct Term {
    TermKind kind;
    int first;
    int second;
  };

  std::vector<Term> terms_;
};

class PreparedGroupRule {
public:
  explicit PreparedGroupRule(const std::string &rule) {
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
      regGetMatch(rule, group_regex, 3,
                  static_cast<std::string *>(nullptr), &target, &real_rule_);
      selector_regex_.emplace(target, CompiledRegexMode::Search);
    } else if (startsWith(rule, "!!GROUPID=") ||
               startsWith(rule, "!!INSERT=")) {
      kind_ = startsWith(rule, "!!INSERT=") ? Kind::Insert : Kind::GroupId;
      regGetMatch(rule, groupid_regex, 3,
                  static_cast<std::string *>(nullptr), &target, &real_rule_);
      range_matcher_.emplace(target);
    } else if (startsWith(rule, "!!TYPE=")) {
      kind_ = Kind::Type;
      regGetMatch(rule, type_regex, 3,
                  static_cast<std::string *>(nullptr), &target, &real_rule_);
      selector_regex_.emplace(target, CompiledRegexMode::FullMatch);
    } else if (startsWith(rule, "!!PORT=")) {
      kind_ = Kind::Port;
      regGetMatch(rule, port_regex, 3,
                  static_cast<std::string *>(nullptr), &target, &real_rule_);
      range_matcher_.emplace(target);
    } else if (startsWith(rule, "!!SERVER=")) {
      kind_ = Kind::Server;
      regGetMatch(rule, server_regex, 3,
                  static_cast<std::string *>(nullptr), &target, &real_rule_);
      selector_regex_.emplace(target, CompiledRegexMode::Search);
    } else {
      real_rule_ = rule;
    }
  }

  bool matches(const Proxy &node) {
    if (!matchesSelector(node))
      return false;
    if (real_rule_.empty())
      return true;
    if (!remark_regex_)
      remark_regex_.emplace(real_rule_, CompiledRegexMode::Search);
    return remark_regex_->matches(node.Remark);
  }

  const std::string &remarkPattern() const { return real_rule_; }

  bool matchesSelector(const Proxy &node) {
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

private:
  enum class Kind { Plain, Group, GroupId, Insert, Type, Port, Server };
  Kind kind_ = Kind::Plain;
  std::string real_rule_;
  std::optional<CompiledRegex> selector_regex_;
  std::optional<PreparedRangeMatcher> range_matcher_;
  std::optional<CompiledRegex> remark_regex_;
};

} // namespace

bool matchRange(const std::string &range, int target) {
  return PreparedRangeMatcher(range).matches(target);
}

bool applyMatcher(const std::string &rule, std::string &real_rule,
                  const Proxy &node) {
  PreparedGroupRule prepared(rule);
  real_rule = prepared.remarkPattern();
  return prepared.matchesSelector(node);
}

namespace subexport {

bool splitRenameGroupRule(const std::string &match,
                          std::string &group_pattern,
                          std::string &name_pattern) {
  static const std::string group_regex = R"(^!!(?:GROUP)=(.+?)(?:!!(.*))?$)";
  if (!startsWith(match, "!!GROUP="))
    return false;
  regGetMatch(match, group_regex, 3, 0, &group_pattern, &name_pattern);
  return true;
}

bool isNumeric(const std::string &str) {
  for (char c : str) {
    if (!std::isdigit(static_cast<unsigned char>(c))) {
      return false;
    }
  }
  return true;
}

bool parseMbpsValue(std::string value, int &result) {
  value = trim(value);
  for (const char *suffix : {" Mbps", "Mbps"}) {
    const size_t suffix_length = std::char_traits<char>::length(suffix);
    if (value.size() >= suffix_length &&
        value.compare(value.size() - suffix_length, suffix_length, suffix) == 0) {
      value.erase(value.size() - suffix_length);
      value = trim(value);
      break;
    }
  }
  if (!isNumeric(value) || value.empty())
    return false;
  try {
    const long long parsed = std::stoll(value);
    if (parsed < 0 || parsed > INT_MAX)
      return false;
    result = static_cast<int>(parsed);
    return true;
  } catch (const std::exception &) {
    return false;
  }
}

bool surgeProxyScalarIsSafe(const std::string &value) {
  return value.find_first_of(",\r\n") == std::string::npos;
}

bool realityPublicKeyIsValid(const std::string &public_key) {
  if (public_key.size() != 43 ||
      !std::all_of(public_key.begin(), public_key.end(), [](unsigned char c) {
        return std::isalnum(c) || c == '-' || c == '_';
      }))
    return false;
  const std::string decoded = urlSafeBase64Decode(public_key);
  return decoded.size() == 32 && urlSafeBase64Encode(decoded) == public_key;
}

bool realityShortIdIsValid(const std::string &short_id) {
  return short_id.empty() ||
         (short_id.size() <= 16 && short_id.size() % 2 == 0 &&
          std::all_of(short_id.begin(), short_id.end(), [](unsigned char c) {
            return std::isxdigit(c);
          }));
}

std::string xrayLinkOption(const Proxy &proxy, const std::string &key) {
  const auto found = std::find_if(
      proxy.XrayLinkOptions.begin(), proxy.XrayLinkOptions.end(),
      [&](const auto &item) { return item.first == key; });
  return found == proxy.XrayLinkOptions.end() ? std::string() : found->second;
}

std::string shareLinkHost(const std::string &host) {
  return host.find(':') == std::string::npos ? host : "[" + host + "]";
}

std::string hysteria2PortSpec(const Proxy &proxy) {
  if (proxy.Ports.empty())
    return std::to_string(proxy.Port);
  return proxy.Hysteria2PortsAreAdditional
             ? std::to_string(proxy.Port) + "," + proxy.Ports
             : proxy.Ports;
}

bool generatorPortIsValid(const std::string &value) {
  if (value.empty() || !isNumeric(value))
    return false;
  try {
    const unsigned long port = std::stoul(value);
    return port > 0 && port <= 65535;
  } catch (const std::exception &) {
    return false;
  }
}

bool parseProviderGroupIdMatcher(const std::string &rule,
                                 std::string &target,
                                 std::string &real_rule) {
  static const std::string groupid_regex =
      R"(^!!GROUPID=([\d\-+!,]+)(?:!!(.*))?$)";
  if (!startsWith(rule, "!!GROUPID="))
    return false;
  target.clear();
  real_rule.clear();
  return regGetMatch(rule, groupid_regex, 3,
                     static_cast<std::string *>(nullptr), &target,
                     &real_rule) == 0 &&
         !target.empty();
}

bool isV2RayProfileUuid(const std::string &value) {
  static const std::string pattern =
      "(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-"
      "[0-9a-f]{4}-[0-9a-f]{12}$";
  return regMatch(value, pattern);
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
  return regGetMatch(rule, group_regex, 3,
                     static_cast<std::string *>(nullptr), &source_pattern,
                     &server_pattern) == 0 &&
         !source_pattern.empty();
}

void processRemark(std::string &remark, const RemarkSet &used_remarks,
                   bool proc_comma) {
  // Surge treats '=' as an assignment even inside a node name.
  std::replace(remark.begin(), remark.end(), '=', '-');
  if (proc_comma && remark.find(',') != std::string::npos) {
    remark.insert(0, "\"");
    remark.append("\"");
  }
  if (used_remarks.find(remark) == used_remarks.end())
    return;
  const std::string base = remark;
  int suffix = 2;
  do {
    remark = base + " " + std::to_string(suffix++);
  } while (used_remarks.find(remark) != used_remarks.end());
}


void prepareRemark(Proxy &node, const RemarkSet &used_remarks,
                   bool append_type, bool quote_comma) {
  if (append_type)
    node.Remark = "[" + getProxyTypeName(node.Type) + "] " + node.Remark;
  processRemark(node.Remark, used_remarks, quote_comma);
}

void groupGenerate(const std::string &rule, const GroupNodes &nodelist,
                   string_array &filtered_nodelist, bool add_direct,
                   [[maybe_unused]] extra_settings &ext) {
  if (startsWith(rule, "[]") && add_direct) {
    filtered_nodelist.emplace_back(rule.substr(2));
  }
#ifndef NO_JS_RUNTIME
  else if (startsWith(rule, "script:") && ext.authorized) {
    script_safe_runner(
        ext.js_runtime, ext.js_context,
        [&](qjs::Context &ctx) {
          const size_t native_limit =
              ext.force_max_group_script_remaining_bytes;
          const bool native_limited =
              ext.force_max_group_script_limited;
          if (native_limited && native_limit == 0)
            throw BoundedOutputExceeded();
          std::string script = native_limited
                                   ? fileGetBounded(rule.substr(7),
                                                    native_limit, true)
                                   : fileGet(rule.substr(7), true);
          try {
            ctx.eval(script);
            if (!native_limited) {
              auto filter =
                  (std::function<std::string(
                      const GroupNodes &)>)ctx.eval("filter");
              std::string result_list = filter(nodelist);
              filtered_nodelist = split(regTrim(result_list), "\n");
              return;
            }

            // The script has been compiled into the separately bounded
            // QuickJS heap. Release its native copy before materialising the
            // filter result so both never consume this owner reserve.
            std::string().swap(script);
            qjs::Value filter = ctx.eval("filter");
            qjs::Value argument = ctx.newValue(nodelist);
            JSValueConst arguments[] = {argument.v};
            JSValue raw = JS_Call(ctx.ctx, filter.v, JS_UNDEFINED, 1,
                                  arguments);
            if (JS_IsException(raw))
              throw qjs::exception{ctx.ctx};
            qjs::Value result{ctx.ctx, std::move(raw)};
            size_t length = 0;
            const char *text = JS_ToCStringLen(ctx.ctx, &length, result.v);
            if (!text)
              throw qjs::exception{ctx.ctx};
            try {
              size_t begin = 0;
              size_t end = length;
              while (begin < end &&
                     std::isspace(static_cast<unsigned char>(text[begin])))
                ++begin;
              while (end > begin &&
                     std::isspace(static_cast<unsigned char>(text[end - 1])))
                --end;
              size_t lines = begin == end ? 0 : 1;
              for (size_t index = begin; index < end; ++index)
                if (text[index] == '\n')
                  ++lines;
              const uint64_t vector_bytes =
                  lines > UINT64_MAX /
                              (sizeof(std::string) * 2 + 32)
                      ? UINT64_MAX
                      : static_cast<uint64_t>(lines) *
                            (sizeof(std::string) * 2 + 32);
              const uint64_t text_bytes = end - begin;
              if (vector_bytes == UINT64_MAX ||
                  text_bytes > UINT64_MAX - vector_bytes ||
                  text_bytes + vector_bytes > native_limit)
                throw BoundedOutputExceeded();
              const size_t retained_native_bytes =
                  static_cast<size_t>(text_bytes + vector_bytes);
              reserveBoundedOutputBytes(retained_native_bytes);
              string_array selected;
              selected.reserve(lines);
              if (lines != 0) {
                size_t line_begin = begin;
                for (size_t index = begin; index <= end; ++index) {
                  if (index != end && text[index] != '\n')
                    continue;
                  selected.emplace_back(text + line_begin,
                                        index - line_begin);
                  line_begin = index + 1;
                }
              }
              filtered_nodelist = std::move(selected);
              ext.force_max_group_script_remaining_bytes -=
                  retained_native_bytes;
            } catch (...) {
              JS_FreeCString(ctx.ctx, text);
              throw;
            }
            JS_FreeCString(ctx.ctx, text);
          } catch (qjs::exception) {
            script_print_stack(ctx);
          }
        },
        effectiveSettings().scriptCleanContext);
  }
#endif // NO_JS_RUNTIME
  else {
    PreparedGroupRule prepared(rule);
    std::unordered_set<std::string> seen(filtered_nodelist.begin(),
                                         filtered_nodelist.end());
    for (const Proxy &x : nodelist) {
      if (prepared.matches(x) && seen.insert(x.Remark).second)
        filtered_nodelist.emplace_back(x.Remark);
    }
  }
}

} // namespace subexport

void replaceAll(std::string &input, const std::string &search,
                const std::string &replace) {
  size_t pos = 0;
  while ((pos = input.find(search, pos)) != std::string::npos) {
    input.replace(pos, search.length(), replace);
    pos += replace.length();
  }
}
