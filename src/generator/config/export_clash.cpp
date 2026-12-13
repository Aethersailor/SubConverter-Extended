#include "subexport_internal.h"

#include <algorithm>
#include <limits>
#include <type_traits>

#include "external_rules.h"
#include "generator/config/clash_proxy.h"
#include "generator/config/clash_group_defaults.h"
#include "generator/template/templates.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "utils/bitwise.h"
#include "utils/bounded_output.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/redact.h"
#include "utils/regexp.h"
#include "utils/stl_extra.h"
#include "utils/urlencode.h"

using namespace subexport;

static bool providerEmojiPattern(const std::string &pattern,
                                std::string &converted) {
  // Search uses PCRE2_UTF without UCP. regexp2's shorthand classes and word
  // boundaries are Unicode by default, so spell out the server's ASCII sets.
  auto shorthand = [](char code) -> std::string {
    switch (code) {
    case 'd':
      return "[0-9]";
    case 'D':
      return "[^0-9]";
    case 's':
      return R"([\x09-\x0D\x20])";
    case 'S':
      return R"([^\x09-\x0D\x20])";
    case 'w':
      return "(?-i:[A-Za-z0-9_])";
    case 'W':
      return "(?-i:[^A-Za-z0-9_])";
    case 'b':
      return "(?-i:(?<![A-Za-z0-9_])(?=[A-Za-z0-9_])|"
             "(?<=[A-Za-z0-9_])(?![A-Za-z0-9_]))";
    case 'B':
      return "(?-i:(?<=[A-Za-z0-9_])(?=[A-Za-z0-9_])|"
             "(?<![A-Za-z0-9_])(?![A-Za-z0-9_]))";
    default:
      return {};
    }
  };
  // regexp2 lowercases input for IgnoreCase; PCRE uses Unicode simple folding.
  // These ASCII letters differ (long s is folded, dotted capital I is not).
  auto folded = [](char code) -> std::string {
    if (code == 'i' || code == 'I')
      return "(?-i:[Ii])";
    if (code == 's' || code == 'S')
      return R"((?-i:[Ss\x{17F}]))";
    return {};
  };
  constexpr int extended = 1, caseless = 2;
  int mode = 0;
  std::vector<int> modes;
  auto escape_argument = [&](char code, size_t &position, std::string &output) {
    if (position >= pattern.size())
      return;
    if (code == 'c' ||
        ((code == 'p' || code == 'P') && pattern[position] != '{')) {
      output += pattern[position++];
    } else if ((code == 'k' &&
                (pattern[position] == '<' || pattern[position] == '\'')) ||
               ((code == 'p' || code == 'P') && pattern[position] == '{')) {
      const char close = pattern[position] == '<' ? '>' :
                         pattern[position] == '{' ? '}' : '\'';
      const size_t end = pattern.find(close, position + 1);
      output += pattern.substr(position, end - position + 1);
      position = end + 1;
    }
  };
  for (size_t i = 0; i < pattern.size();) {
    const char ch = pattern[i++];
    if (ch == '\\' && i < pattern.size()) {
      const char code = pattern[i++];
      if (std::string("CEhHKNoQRvVX").find(code) != std::string::npos)
        return false;
      const auto replacement = shorthand(code);
      converted += replacement.empty() ? std::string("\\") + code : replacement;
      escape_argument(code, i, converted);
    } else if (ch == '[') {
      const size_t start = i - 1;
      const bool negate = i < pattern.size() && pattern[i] == '^';
      if (negate)
        ++i;
      std::string literal, alternatives;
      bool first = true, changed = false;
      auto flush = [&] {
        if (!literal.empty()) {
          alternatives += "[" + literal + "]|";
          literal.clear();
        }
      };
      for (; i < pattern.size(); first = false) {
        char item = pattern[i++];
        if (item == ']' && !first)
          break;
        if (item == '\\' && i < pattern.size()) {
          const char code = pattern[i++];
          if (std::string("CEhHKNoQRvVX").find(code) != std::string::npos)
            return false;
          const auto replacement =
              (code == 'b' || code == 'B') ? std::string() : shorthand(code);
          if (!replacement.empty()) {
            flush();
            alternatives += replacement + "|";
            changed = true;
            continue;
          }
          literal += std::string("\\") + code;
          escape_argument(code, i, literal);
        } else {
          // POSIX classes and .NET class subtraction have different meanings.
          if (item == '[' && i < pattern.size() &&
              (pattern[i] == ':' || (i > start + 2 && pattern[i - 2] == '-')))
            return false;
          // Caseless letter ranges have further Unicode folding differences.
          // Withhold these rather than grow this adapter into a regex compiler.
          if ((mode & caseless) && item == '-' && !first &&
              i < pattern.size() && pattern[i] != ']' &&
              !(pattern[i - 2] >= '0' && pattern[i - 2] <= '9' &&
                pattern[i] >= '0' && pattern[i] <= '9'))
            return false;
          const auto replacement = (mode & caseless) ? folded(item) : "";
          if (!replacement.empty()) {
            flush();
            alternatives += replacement + "|";
            changed = true;
            continue;
          }
          if (item == ']' || item == '^' || item == '[')
            literal += '\\';
          literal += item;
        }
      }
      if (!changed) {
        converted += pattern.substr(start, i - start);
      } else {
        // Keep each shorthand separate: case folding an ASCII \w inside a
        // larger class would admit Unicode characters such as the Kelvin sign.
        flush();
        alternatives.pop_back();
        converted += negate ? "(?!(?:" + alternatives + "))[\\s\\S]"
                            : "(?:" + alternatives + ")";
      }
    } else if (ch == '#' && (mode & extended)) {
      const size_t end = pattern.find('\n', i);
      converted += pattern.substr(
          i - 1, end == std::string::npos ? end : end - i + 1);
      i = end == std::string::npos ? pattern.size() : end;
    } else if (ch == '(') {
      if (i < pattern.size() && pattern[i] == '*')
        return false;
      if (pattern.compare(i, 2, "?#") == 0) {
        const size_t end = pattern.find(')', i + 2);
        converted += pattern.substr(i - 1, end - i + 2);
        i = end + 1;
        continue;
      }
      if (pattern.compare(i, 2, "?P") == 0)
        return false;
      if ((pattern.compare(i, 2, "?<") == 0 && i + 2 < pattern.size() &&
           pattern[i + 2] != '=' && pattern[i + 2] != '!') ||
          pattern.compare(i, 2, "?'") == 0) {
        const size_t end = pattern.find(pattern[i + 1] == '<' ? '>' : '\'', i + 2);
        modes.push_back(mode);
        converted += pattern.substr(i - 1, end - i + 2);
        i = end + 1;
        continue;
      }
      size_t end = i;
      int next = mode;
      bool enable = true;
      if (end < pattern.size() && pattern[end] == '?') {
        for (++end; end < pattern.size(); ++end) {
          const char option = pattern[end];
          if (option == '-')
            enable = false;
          else if (option == 'x' || option == 'i') {
            const int flag = option == 'x' ? extended : caseless;
            next = enable ? next | flag : next & ~flag;
          } else if (option != 'm' && option != 'n' && option != 's')
            break;
        }
        if (end < pattern.size() && pattern[end] != ':' && pattern[end] != ')' &&
            (end > i + 1 ||
             std::string("=!<>").find(pattern[end]) == std::string::npos))
          return false;
      }
      if (end > i + 1 && end < pattern.size() &&
          (pattern[end] == ':' || pattern[end] == ')')) {
        if (pattern[end] == ':')
          modes.push_back(mode);
        mode = next;
        converted += pattern.substr(i - 1, end - i + 2);
        i = end + 1;
      } else {
        modes.push_back(mode);
        converted += ch;
      }
    } else {
      if ((ch == '*' || ch == '+' || ch == '?') &&
          i < pattern.size() && pattern[i] == '+')
        return false;
      if (ch == ')' && !modes.empty()) {
        mode = modes.back();
        modes.pop_back();
      }
      const auto replacement = (mode & caseless) ? folded(ch) : "";
      converted += replacement.empty() ? std::string(1, ch) : replacement;
    }
  }
  return true;
}

static void appendProviderEmojiOverrides(YAML::Node &overrides,
                                        const ProxyProvider &provider,
                                        const extra_settings &ext) {
  RegexMatchConfigs rules;
  std::vector<std::string> patterns;
  Proxy source;
  source.Group = provider.tag;
  source.GroupId = provider.groupId;
  for (const RegexMatchConfig &rule : ext.emoji_array) {
    std::string pattern = rule.Match;
    bool unsupported = !rule.Script.empty() && ext.authorized;
    if (!unsupported && (pattern.empty() || rule.Replace.empty()))
      continue;
    if (!unsupported && (startsWith(pattern, "!!GROUP=") ||
                         startsWith(pattern, "!!GROUPID=") ||
                         startsWith(pattern, "!!INSERT="))) {
      NodeMatcher matcher(rule.Match);
      if (!matcher.matchesSelector(source) || matcher.remarkPattern().empty())
        continue;
      pattern = matcher.remarkPattern();
    } else if (!unsupported && startsWith(pattern, "!!")) {
      unsupported = true;
    }
    if (!unsupported && !CompiledRegex(pattern, CompiledRegexMode::Search).valid())
      continue;
    // Combining independent expressions changes numbered capture references.
    // Extended-mode line comments can also consume the generated closing groups.
    // Withhold the complete addition rather than change first-match priority.
    unsupported = unsupported ||
                  regFind(pattern,
                          R"((?:^|[^\\])(?:\\\\)*\\(?:[1-9]|g|k[<'][0-9])|)"
                          R"(\(\?\(|\(\?[imnsx-]*x[imnsx-]*\))");
    std::string converted;
    unsupported = unsupported || !providerEmojiPattern(pattern, converted);
    if (unsupported) {
      writeLog(LOG_LEVEL_WARNING,
               "PROVIDER_EMOJI_UNSUPPORTED: emoji addition requires name "
               "regexes without scripts, node-property conditions, numbered "
               "references, conditionals, unscoped extended mode or "
               "caseless character ranges or PCRE-only syntax; "
               "addition skipped");
      return;
    }
    rules.push_back({pattern, rule.Replace, ""});
    patterns.push_back(std::move(converted));
  }
  if (rules.empty())
    return;

  std::string capture_prefix = "sce_emoji_";
  while (std::any_of(rules.begin(), rules.end(), [&](const auto &rule) {
    return rule.Match.find(capture_prefix) != std::string::npos;
  }))
    capture_prefix += "_";

  // Encode every nonempty name before decoding it. Two distinct separator
  // characters make the single captured first rune identify its branch even
  // when the original name contains our header or separators. No-match names
  // are restored last. Decoded emoji names cannot start with this space-free
  // header, so subsequent decoding rules cannot modify them a second time.
  std::string header;
  for (size_t index = 0;; ++index) {
    header = "SCE" + std::to_string(index) + ":";
    if (std::none_of(rules.begin(), rules.end(), [&](const auto &rule) {
          return startsWith(rule.Replace + " ", header);
        }))
      break;
  }
  auto append = [&](const std::string &pattern, const std::string &target) {
    YAML::Node item;
    item["pattern"] = pattern;
    item["target"] = target;
    overrides.push_back(item);
  };
  auto search = [](const std::string &pattern) {
    return R"([\s\S]*?(?m:(?:)" + pattern + "))";
  };
  const std::string name = capture_prefix + "name";
  std::string selector = "\\A(?<" + name + ">(?:";
  std::string target = header;
  for (size_t index = 0; index < rules.size(); ++index) {
    const std::string slot = capture_prefix + std::to_string(index);
    if (index)
      selector += "|";
    selector += "(?=" + search(patterns[index]) + ")(?<" + slot +
                ">[\\s\\S])";
    target += ":_${" + slot + "}";
  }
  selector += R"(|[\s\S])[\s\S]*)\z)";
  append(selector, target + ":_${" + name + "}");
  for (size_t index = 0; index < rules.size(); ++index) {
    append("\\A" + header + "(?::_){" + std::to_string(index + 1) +
               R"(}[\s\S](?::_){)" + std::to_string(rules.size() - index) +
               "}(?<" + name + R"(>[\s\S]*)\z)",
           replaceAllDistinct(rules[index].Replace, "$", "$$") + " ${" +
               name + "}");
  }
  append("\\A" + header + "(?::_){" + std::to_string(rules.size() + 1) +
             "}(?<" + name + R"(>[\s\S]*)\z)",
         "${" + name + "}");
  // Empty names have no rune to encode. Their first match is independent of
  // provider contents, so resolve it once using the server's own regex engine.
  const auto empty_name = std::find_if(rules.begin(), rules.end(),
                                     [](const auto &rule) {
                                       return regFind("", rule.Match);
                                     });
  if (empty_name != rules.end())
    append(R"(\A\z)", replaceAllDistinct(empty_name->Replace, "$", "$$") + " ");
}

static YAML::Node buildProviderProxyNameOverride(const ProxyProvider &provider,
                                                 const extra_settings &ext) {
  YAML::Node proxy_name_node(YAML::NodeType::Sequence);
  if (ext.provider_emoji_enabled && ext.remove_emoji) {
    YAML::Node remove;
    // Match removeEmoji's UTF-8 F0 9F range and preserve all-emoji names.
    remove["pattern"] =
        R"(\A[\x{1F000}-\x{1FFFF}]+(?=[^\x{1F000}-\x{1FFFF}]))";
    remove["target"] = "";
    proxy_name_node.push_back(remove);
    YAML::Node spaces;
    // trim() removes ASCII spaces but deliberately preserves all-space names.
    spaces["pattern"] = R"(\A +(?=[^ ])|(?<=[^ ]) +\z)";
    spaces["target"] = "";
    proxy_name_node.push_back(spaces);
  }

  for (const RegexMatchConfig &rule : ext.rename_array) {
    if (!ext.rename_for_providers)
      break;
    if (!rule.Script.empty() || rule.Match.empty())
      continue;

    std::string group_pattern, name_pattern;
    if (splitRenameGroupRule(rule.Match, group_pattern, name_pattern)) {
      if (group_pattern.empty() || name_pattern.empty())
        continue;
      if (!provider.tag.empty() && regFind(provider.tag, group_pattern)) {
        YAML::Node item;
        item["pattern"] = name_pattern;
        item["target"] = rule.Replace;
        proxy_name_node.push_back(item);
      }
      continue;
    }

    if (startsWith(rule.Match, "!!"))
      continue;

    YAML::Node item;
    item["pattern"] = rule.Match;
    item["target"] = rule.Replace;
    proxy_name_node.push_back(item);
  }

  if (ext.provider_emoji_enabled && ext.add_emoji)
    appendProviderEmojiOverrides(proxy_name_node, provider, ext);

  return proxy_name_node;
}

// Helper function to insert proxy-providers before proxy-groups
static void insertProxyProvidersBeforeGroups(std::string &yaml_str,
                                             const std::string &providers_yaml,
                                             bool new_field_name) {
  std::string providers_content = providers_yaml;
  if (providers_content.find("---") == 0) {
    size_t newline_pos = providers_content.find('\n');
    if (newline_pos != std::string::npos) {
      providers_content = providers_content.substr(newline_pos + 1);
    }
  }

  // 为每一行添加2个空格的缩进（YAML格式要求）
  std::string indented_content;
  std::istringstream stream(providers_content);
  std::string line;
  while (std::getline(stream, line)) {
    if (!line.empty()) {
      indented_content += "  " + line + "\n"; // 添加2个空格缩进
    } else {
      indented_content += "\n";
    }
  }

  std::string providers_str = "proxy-providers:\n" + indented_content;
  // 确保末尾有换行符，避免与 proxy-groups 连在一起
  if (!providers_str.empty() && providers_str.back() != '\n') {
    providers_str += "\n";
  }
  std::string groups_key = new_field_name ? "proxy-groups:" : "Proxy Group:";

  size_t groups_pos = yaml_str.find(groups_key);
  if (groups_pos != std::string::npos) {
    yaml_str.insert(groups_pos, providers_str);
  }
}

// Helper function to insert proxies before proxy-groups
static void insertProxiesBeforeTarget(std::string &yaml_str,
                                      const std::string &proxies_yaml,
                                      bool new_field_name) {
  std::string proxies_content = proxies_yaml;
  // 移除 YAML 文档分隔符 "---"
  if (proxies_content.find("---") == 0) {
    size_t newline_pos = proxies_content.find('\n');
    if (newline_pos != std::string::npos) {
      proxies_content = proxies_content.substr(newline_pos + 1);
    }
  }

  // 为每一行添加2个空格的缩进（YAML格式要求）
  std::string indented_content;
  std::istringstream stream(proxies_content);
  std::string line;
  while (std::getline(stream, line)) {
    if (!line.empty()) {
      indented_content += "  " + line + "\n";
    } else {
      indented_content += "\n";
    }
  }

  // 构建完整的 proxies 字符串
  std::string proxies_key = new_field_name ? "proxies" : "Proxy";
  std::string proxies_str = proxies_key + ":\n" + indented_content;

  // 确保末尾有换行符
  if (!proxies_str.empty() && proxies_str.back() != '\n') {
    proxies_str += "\n";
  }

  // 始终在 proxy-groups 之前插入
  // 这样顺序是：proxy-providers → proxies → proxy-groups
  std::string target_key = new_field_name ? "proxy-groups:" : "Proxy Group:";

  size_t target_pos = yaml_str.find(target_key);
  if (target_pos != std::string::npos) {
    yaml_str.insert(target_pos, proxies_str);
  }
}

const string_array clashr_protocols = {"origin",          "auth_sha1_v4",
                                       "auth_aes128_md5", "auth_aes128_sha1",
                                       "auth_chain_a",    "auth_chain_b"};
const string_array clashr_obfs = {
    "plain",       "http_simple",        "http_post",
    "random_head", "tls1.2_ticket_auth", "tls1.2_ticket_fastauth"};
const string_array clash_ssr_ciphers = {
    "rc4-md5",     "aes-128-ctr", "aes-192-ctr",   "aes-256-ctr", "aes-128-cfb",
    "aes-192-cfb", "aes-256-cfb", "chacha20-ietf", "xchacha20",   "none"};

static bool isProviderRegexRule(const std::string &rule) {
  return !rule.empty() && rule[0] != '[' && rule != "DIRECT" &&
         rule != "REJECT";
}

static YAML::Node providersMatchingGroupId(
    const std::string &target, const std::vector<ProxyProvider> &providers) {
  YAML::Node use_node(YAML::NodeType::Sequence);
  for (const ProxyProvider &p : providers) {
    if (p.groupId >= 0 && matchRange(target, p.groupId))
      use_node[use_node.size()] = p.name;
  }
  return use_node;
}

static YAML::Node providersMatchingGroupTag(
    const std::string &target, const std::vector<ProxyProvider> &providers) {
  YAML::Node use_node(YAML::NodeType::Sequence);
  for (const ProxyProvider &p : providers) {
    if (!p.tag.empty() && regFind(p.tag, target))
      use_node[use_node.size()] = p.name;
  }
  return use_node;
}

namespace {

template <typename Integer>
void setClashInteger(YAML::Node slot, Integer value) {
  static_assert(std::is_integral_v<Integer> && !std::is_same_v<Integer, bool>);
  slot = std::to_string(value);
}

void setClashBoolean(YAML::Node slot, bool value) {
  slot = std::string(value ? "true" : "false");
}

void fillClashStringSequence(YAML::Node target, const string_array &values) {
  for (size_t index = 0; index < values.size(); ++index)
    target[index] = values[index];
}

} // namespace

static void proxyToClashImpl(std::vector<Proxy> &nodes, YAML::Node &yamlnode,
                  const ProxyGroupConfigs &extra_proxy_group, bool clashR,
                  extra_settings &ext, std::string_view base_source) {
  const char *groups_field = ext.clash_new_field_name
      ? "proxy-groups" : "Proxy Group";
  const ClashHealthDefaultsByName health_defaults =
      ext.nodelist ? ClashHealthDefaultsByName{} :
          collectClashHealthDefaults(yamlnode, extra_proxy_group, groups_field, base_source);
  YAML::Node proxies, original_groups;
  const bool collect_group_nodes = !ext.nodelist && !extra_proxy_group.empty();
  GroupNodes nodelist;
  RemarkSet used_remarks;
  used_remarks.reserve(nodes.size());
  /// proxies style

  bool proxy_block = false, proxy_compact = false, group_block = false,
       group_compact = false;
  switch (hash_(ext.clash_proxies_style)) {
  case "block"_hash:
    proxy_block = true;
    break;
  default:
  case "flow"_hash:
    break;
  case "compact"_hash:
    proxy_compact = true;
    break;
  }
  switch (hash_(ext.clash_proxy_groups_style)) {
  case "block"_hash:
    group_block = true;
    break;
  default:
  case "flow"_hash:
    break;
  case "compact"_hash:
    group_compact = true;
    break;
  }

  for (Proxy &x : nodes) {
    YAML::Node singleproxy;

    prepareRemark(x, used_remarks, ext.append_proxy_type, false);

    const auto udp = resolveNodeOption(ext.udp, x.UDP);
    const auto xudp = resolveNodeOption(ext.xudp, x.XUDP);
    const auto scv = resolveNodeOption(ext.skip_cert_verify, x.AllowInsecure);
    const auto tfo = resolveNodeOption(ext.tfo, x.TCPFastOpen);

    // Mihomo-produced nodes keep one complete typed mapping. Clash output is
    // derived from that canonical document, while legacy target generators
    // continue to use the compatibility projection in Proxy.
    if (!x.CanonicalProxyJson.empty()) {
      try {
        singleproxy = buildCanonicalClashProxy(
            x, ClashProxyOverlay{udp, scv, tfo, xudp});
      } catch (const std::exception &e) {
        writeLog(LOG_LEVEL_ERROR, "MIHOMO_CANONICAL_PROXY_INVALID detail=" +
                        summarizeSensitiveTextForLog(e.what()));
        continue;
      }

      // Preserve the existing compact representation for Mihomo-parsed nodes.
      singleproxy.SetStyle(YAML::EmitterStyle::Flow);
      proxies.push_back(singleproxy);
      if (collect_group_nodes)
        nodelist.emplace_back(x);
      used_remarks.emplace(x.Remark);

      continue;
    }

    singleproxy["name"] = x.Remark;
    singleproxy["server"] = x.Hostname;
    singleproxy["port"] = x.Port;
    switch (x.Type) {
    case ProxyType::Shadowsocks: {
      // latest clash core removed support for chacha20 encryption
      if (ext.filter_deprecated && x.EncryptMethod == "chacha20")
        continue;
      singleproxy["type"] = "ss";
      singleproxy["cipher"] = x.EncryptMethod;
      singleproxy["password"] = x.Password;
      if (std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) &&
          !x.Password.empty())
        singleproxy["password"].SetTag("str");
      const auto pluginopts = replaceAllDistinct(x.PluginOption, ";", "&");
      switch (hash_(x.Plugin)) {
      case "simple-obfs"_hash:
      case "obfs-local"_hash:
        singleproxy["plugin"] = "obfs";
        singleproxy["plugin-opts"]["mode"] =
            urlDecode(getUrlArg(pluginopts, "obfs"));
        singleproxy["plugin-opts"]["host"] =
            urlDecode(getUrlArg(pluginopts, "obfs-host"));
        break;
      case "v2ray-plugin"_hash:
        singleproxy["plugin"] = "v2ray-plugin";
        singleproxy["plugin-opts"]["mode"] = getUrlArg(pluginopts, "mode");
        singleproxy["plugin-opts"]["host"] = getUrlArg(pluginopts, "host");
        singleproxy["plugin-opts"]["path"] = getUrlArg(pluginopts, "path");
        singleproxy["plugin-opts"]["tls"] =
            pluginopts.find("tls") != std::string::npos;
        singleproxy["plugin-opts"]["mux"] =
            pluginopts.find("mux") != std::string::npos;
        if (!scv.is_undef())
          singleproxy["plugin-opts"]["skip-cert-verify"] = scv.get();
        break;
      }
      break;
    }
    case ProxyType::VMess:
      singleproxy["type"] = "vmess";
      singleproxy["uuid"] = x.UserId;
      singleproxy["alterId"] = x.AlterId;
      singleproxy["cipher"] = x.EncryptMethod;
      singleproxy["tls"] = x.TLSSecure;
      if (!x.AlpnList.empty()) {
        for (auto &item : x.AlpnList) {
          singleproxy["alpn"].push_back(item);
        }
      } else if (!x.Alpn.empty())
        singleproxy["alpn"].push_back(x.Alpn);
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      if (!x.ServerName.empty())
        singleproxy["servername"] = x.ServerName;
      switch (hash_(x.TransferProtocol)) {
      case "tcp"_hash:
        break;
      case "ws"_hash:
        singleproxy["network"] = x.TransferProtocol;
        if (ext.clash_new_field_name) {
          singleproxy["ws-opts"]["path"] = x.Path;
          if (!x.Host.empty())
            singleproxy["ws-opts"]["headers"]["Host"] = x.Host;
          if (!x.Edge.empty())
            singleproxy["ws-opts"]["headers"]["Edge"] = x.Edge;
        } else {
          singleproxy["ws-path"] = x.Path;
          if (!x.Host.empty())
            singleproxy["ws-headers"]["Host"] = x.Host;
          if (!x.Edge.empty())
            singleproxy["ws-headers"]["Edge"] = x.Edge;
        }
        break;
      case "http"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["http-opts"]["method"] = "GET";
        singleproxy["http-opts"]["path"].push_back(x.Path);
        if (!x.Host.empty())
          singleproxy["http-opts"]["headers"]["Host"].push_back(x.Host);
        if (!x.Edge.empty())
          singleproxy["http-opts"]["headers"]["Edge"].push_back(x.Edge);
        break;
      case "h2"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["h2-opts"]["path"] = x.Path;
        if (!x.Host.empty())
          singleproxy["h2-opts"]["host"].push_back(x.Host);
        break;
      case "grpc"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["servername"] = x.Host;
        singleproxy["grpc-opts"]["grpc-service-name"] = x.Path;
        break;
      default:
        continue;
      }
      break;
    case ProxyType::ShadowsocksR:
      // ignoring all nodes with unsupported obfs, protocols and encryption
      if (ext.filter_deprecated) {
        if (!clashR &&
            std::find(clash_ssr_ciphers.cbegin(), clash_ssr_ciphers.cend(),
                      x.EncryptMethod) == clash_ssr_ciphers.cend())
          continue;
        if (std::find(clashr_protocols.cbegin(), clashr_protocols.cend(),
                      x.Protocol) == clashr_protocols.cend())
          continue;
        if (std::find(clashr_obfs.cbegin(), clashr_obfs.cend(), x.OBFS) ==
            clashr_obfs.cend())
          continue;
      }

      singleproxy["type"] = "ssr";
      singleproxy["cipher"] =
          x.EncryptMethod == "none" ? "dummy" : x.EncryptMethod;
      singleproxy["password"] = x.Password;
      if (std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) &&
          !x.Password.empty())
        singleproxy["password"].SetTag("str");
      singleproxy["protocol"] = x.Protocol;
      singleproxy["obfs"] = x.OBFS;
      if (clashR) {
        singleproxy["protocolparam"] = x.ProtocolParam;
        singleproxy["obfsparam"] = x.OBFSParam;
      } else {
        singleproxy["protocol-param"] = x.ProtocolParam;
        singleproxy["obfs-param"] = x.OBFSParam;
      }
      break;
    case ProxyType::SOCKS5:
      singleproxy["type"] = "socks5";
      if (!x.Username.empty())
        singleproxy["username"] = x.Username;
      if (!x.Password.empty()) {
        singleproxy["password"] = x.Password;
        if (std::all_of(x.Password.begin(), x.Password.end(), ::isdigit))
          singleproxy["password"].SetTag("str");
      }
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      break;
    case ProxyType::HTTP:
    case ProxyType::HTTPS:
      singleproxy["type"] = "http";
      if (!x.Username.empty())
        singleproxy["username"] = x.Username;
      if (!x.Password.empty()) {
        singleproxy["password"] = x.Password;
        if (std::all_of(x.Password.begin(), x.Password.end(), ::isdigit))
          singleproxy["password"].SetTag("str");
      }
      singleproxy["tls"] = x.TLSSecure;
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      break;
    case ProxyType::Trojan:
      singleproxy["type"] = "trojan";
      singleproxy["password"] = x.Password;
      if (const auto &server_name = trojanServerName(x); !server_name.empty())
        singleproxy["sni"] = server_name;
      if (!x.AlpnList.empty()) {
        for (auto &item : x.AlpnList) {
          singleproxy["alpn"].push_back(item);
        }
      } else if (!x.Alpn.empty())
        singleproxy["alpn"].push_back(x.Alpn);
      if (std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) &&
          !x.Password.empty()) {
        singleproxy["password"].SetTag("str");
      }
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      switch (hash_(x.TransferProtocol)) {
      case "tcp"_hash:
        break;
      case "grpc"_hash:
        singleproxy["network"] = x.TransferProtocol;
        if (!x.Path.empty())
          singleproxy["grpc-opts"]["grpc-service-name"] = x.Path;
        break;
      case "ws"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["ws-opts"]["path"] = x.Path;
        if (!x.Host.empty())
          singleproxy["ws-opts"]["headers"]["Host"] = x.Host;
        break;
      }
      break;
    case ProxyType::Snell:
      if ((clashR && x.SnellVersion >= 4) || x.SnellVersion > 5 ||
          !x.Path.empty() || !x.SnellMode.empty() || x.SnellUDPPort != 0 ||
          !x.SnellUserKey.empty() || !x.SnellNetwork.empty() ||
          (!x.SnellReuse.is_undef() && x.SnellVersion != 4 &&
           x.SnellVersion != 5))
        continue;
      singleproxy["type"] = "snell";
      singleproxy["psk"] = x.Password;
      if (x.SnellVersion != 0)
        singleproxy["version"] = x.SnellVersion;
      if (!x.SnellReuse.is_undef())
        singleproxy["reuse"] = x.SnellReuse.get();
      if (udp && x.SnellVersion >= 3 && x.SnellVersion <= 5)
        singleproxy["udp"] = true;
      {
        const std::string snell_obfs =
            !x.ShadowTLSPassword.empty() ? "shadow-tls" : x.OBFS;
        if (!snell_obfs.empty()) {
          singleproxy["obfs-opts"]["mode"] = snell_obfs;
          const std::string &snell_host = x.ShadowTLSSNI.empty()
                                              ? x.Host
                                              : x.ShadowTLSSNI;
          if (!snell_host.empty())
            singleproxy["obfs-opts"]["host"] = snell_host;
        }
        if (snell_obfs == "shadow-tls") {
          if (!x.ShadowTLSPassword.empty())
            singleproxy["obfs-opts"]["password"] = x.ShadowTLSPassword;
          if (x.ShadowTLSVersion > 0)
            singleproxy["obfs-opts"]["version"] = x.ShadowTLSVersion;
          if (!x.AlpnList.empty())
            singleproxy["obfs-opts"]["alpn"] = x.AlpnList;
        }
      }
      if (!x.Fingerprint.empty())
        singleproxy["client-fingerprint"] = x.Fingerprint;
      if (std::all_of(x.Password.begin(), x.Password.end(), ::isdigit) &&
          !x.Password.empty())
        singleproxy["psk"].SetTag("str");
      break;
    case ProxyType::WireGuard:
      if (!wireGuardStructuredConfigIsSafe(x))
        continue;
      singleproxy["type"] = "wireguard";
      singleproxy["private-key"] = x.PrivateKey;
      {
        const auto addresses = wireGuardLocalAddresses(x);
        for (const std::string &address : addresses) {
          const std::string bare = wireGuardAddressWithoutPrefix(address);
          if (singleproxy["ip"].IsDefined() || !isIPv4(bare)) {
            if (!singleproxy["ipv6"].IsDefined() && isIPv6(bare))
              singleproxy["ipv6"] = bare;
          } else {
            singleproxy["ip"] = bare;
          }
        }
      }
      {
        const auto peers = wireGuardPeers(x);
        if (peers.size() == 1) {
          const WireGuardPeer &peer = peers.front();
          singleproxy["server"] = peer.Hostname;
          singleproxy["port"] = peer.Port;
          singleproxy["public-key"] = peer.PublicKey;
          if (!peer.PreSharedKey.empty())
            singleproxy["pre-shared-key"] = peer.PreSharedKey;
          if (!peer.Reserved.empty())
            for (const std::string &value : split(peer.Reserved, ","))
              singleproxy["reserved"].push_back(to_int(trim(value), 0));
        } else {
          singleproxy.remove("server");
          singleproxy.remove("port");
          for (const WireGuardPeer &peer : peers) {
            YAML::Node yaml_peer;
            yaml_peer["server"] = peer.Hostname;
            yaml_peer["port"] = peer.Port;
            yaml_peer["public-key"] = peer.PublicKey;
            if (!peer.PreSharedKey.empty())
              yaml_peer["pre-shared-key"] = peer.PreSharedKey;
            if (!peer.AllowedIPs.empty())
              for (const std::string &allowed : split(peer.AllowedIPs, ","))
                yaml_peer["allowed-ips"].push_back(trim(allowed));
            if (!peer.Reserved.empty())
              for (const std::string &value : split(peer.Reserved, ","))
                yaml_peer["reserved"].push_back(to_int(trim(value), 0));
            if (peer.KeepAlive > 0)
              yaml_peer["persistent-keepalive"] = peer.KeepAlive;
            singleproxy["peers"].push_back(yaml_peer);
          }
        }
      }
      if (!x.DnsServers.empty())
        singleproxy["dns"] = x.DnsServers;
      if (x.Mtu > 0)
        singleproxy["mtu"] = x.Mtu;
      break;
    case ProxyType::Hysteria:
      if (x.AuthStr.empty() && !x.Auth.empty())
        continue;
      if (x.UpMbps.empty() || x.DownMbps.empty() ||
          !x.TransferProtocol.empty() || !x.HysteriaHopInterval.empty())
        continue;
      singleproxy["type"] = "hysteria";
      if (!x.AuthStr.empty())
        singleproxy["auth-str"] = x.AuthStr;
      singleproxy["up"] = x.UpMbps;
      singleproxy["down"] = x.DownMbps;
      if (!x.Ports.empty()) {
        singleproxy["ports"] = x.Ports;
      }
      if (!tfo.is_undef()) {
        singleproxy["fast-open"] = tfo.get();
      }
      if (!x.FakeType.empty())
        singleproxy["protocol"] = x.FakeType;
      if (!x.ServerName.empty())
        singleproxy["sni"] = x.ServerName;
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      if (x.Insecure == "1")
        singleproxy["skip-cert-verify"] = true;
      if (!x.AlpnList.empty())
        singleproxy["alpn"] = x.AlpnList;
      else if (!x.Alpn.empty())
        singleproxy["alpn"].push_back(x.Alpn);
      if (!x.OBFSParam.empty())
        singleproxy["obfs"] = x.OBFSParam;
      break;
    case ProxyType::Hysteria2:
      if (!x.Hysteria2RealmUrl.empty() ||
          !x.Hysteria2GeckoMinPacketSize.empty() ||
          !x.Hysteria2GeckoMaxPacketSize.empty())
        continue;
      singleproxy["type"] = "hysteria2";
      singleproxy["password"] = x.Password;
      singleproxy["auth"] = x.Password;
      if (!x.PublicKey.empty()) {
        singleproxy["ca-str"] = x.PublicKey;
      }
      if (!x.Fingerprint.empty())
        singleproxy["fingerprint"] = x.Fingerprint;
      if (!x.ServerName.empty()) {
        singleproxy["sni"] = x.ServerName;
      }
      if (!x.UpMbps.empty())
        singleproxy["up"] = x.UpMbps;
      if (!x.DownMbps.empty())
        singleproxy["down"] = x.DownMbps;
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      if (!x.Alpn.empty())
        singleproxy["alpn"].push_back(x.Alpn);
      if (!x.OBFSParam.empty())
        singleproxy["obfs"] = x.OBFSParam;
      if (!x.OBFSPassword.empty())
        singleproxy["obfs-password"] = x.OBFSPassword;
      if (!x.Ports.empty())
        singleproxy["ports"] = hysteria2PortSpec(x);
      break;
    case ProxyType::TUIC:
      singleproxy["type"] = "tuic";
      if (!x.Password.empty()) {
        singleproxy["password"] = x.Password;
      }
      if (!x.UserId.empty()) {
        singleproxy["uuid"] = x.UserId;
      }
      if (!x.token.empty()) {
        singleproxy["token"] = x.token;
      }
      if (!x.ServerName.empty()) {
        singleproxy["sni"] = x.ServerName;
      }
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      if (!x.Alpn.empty())
        singleproxy["alpn"].push_back(x.Alpn);
      singleproxy["disable-sni"] = x.DisableSni.get();
      singleproxy["reduce-rtt"] = x.ReduceRtt.get();
      singleproxy["request-timeout"] = x.RequestTimeout;
      if (!x.UdpRelayMode.empty()) {
        if (x.UdpRelayMode == "native" || x.UdpRelayMode == "quic") {
          singleproxy["udp-relay-mode"] = x.UdpRelayMode;
        }
      }
      if (!x.CongestionControl.empty()) {
        singleproxy["congestion-controller"] = x.CongestionControl;
      }
      break;
    case ProxyType::AnyTLS:
      singleproxy["type"] = "anytls";
      if (!x.Password.empty()) {
        singleproxy["password"] = x.Password;
      }
      if (!x.Fingerprint.empty()) {
        singleproxy["client-fingerprint"] = x.Fingerprint;
      }
      if (!udp.is_undef()) {
        singleproxy["udp"] = udp.get();
      }
      if (!x.ServerName.empty()) {
        singleproxy["sni"] = x.SNI;
      }
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      if (!x.AlpnList.empty()) {
        for (auto &item : x.AlpnList) {
          singleproxy["alpn"].push_back(item);
        }
      }
      if (x.IdleSessionCheckInterval != 30)
        singleproxy["idle-session-check-interval"] =
            x.IdleSessionCheckInterval;
      if (x.IdleSessionTimeout != 30)
        singleproxy["idle-session-timeout"] = x.IdleSessionTimeout;
      if (x.MinIdleSession != 0)
        singleproxy["min-idle-session"] = x.MinIdleSession;
      break;
    case ProxyType::Mieru:
      // Mihomo has no per-proxy Mieru MTU field. Do not silently emit a node
      // whose explicit simple-link MTU would be lost.
      if (x.Mtu > 0)
        continue;
      singleproxy["type"] = "mieru";
      if (!x.Password.empty()) {
        singleproxy["password"] = x.Password;
      }
      if (!x.Username.empty()) {
        singleproxy["username"] = x.Username;
      }
      if (!x.Multiplexing.empty()) {
        singleproxy["multiplexing"] = x.Multiplexing;
      }
      if (!x.TransferProtocol.empty()) {
        singleproxy["transport"] = x.TransferProtocol;
      }
      if (!x.MieruHandshakeMode.empty()) {
        singleproxy["handshake-mode"] = x.MieruHandshakeMode;
      }
      if (!x.MieruTrafficPattern.empty()) {
        singleproxy["traffic-pattern"] = x.MieruTrafficPattern;
      }
      if (!x.Ports.empty()) {
        singleproxy["port-range"] = x.Ports;
        singleproxy.remove("port");
      }
      break;
    case ProxyType::VLESS:
      singleproxy["type"] = "vless";
      singleproxy["uuid"] = x.UserId;
      singleproxy["tls"] = x.TLSSecure;
      if (!x.AlpnList.empty()) {
        for (auto &item : x.AlpnList) {
          singleproxy["alpn"].push_back(item);
        }
      }
      if (!tfo.is_undef())
        singleproxy["tfo"] = tfo.get();
      if (xudp && udp)
        singleproxy["xudp"] = true;
      if (!x.PacketEncoding.empty()) {
        singleproxy["packet-encoding"] = x.PacketEncoding;
      }
      if (!x.Flow.empty())
        singleproxy["flow"] = x.Flow;
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      if (!x.PublicKey.empty()) {
        singleproxy["reality-opts"]["public-key"] = x.PublicKey;
      }
      if (!x.ServerName.empty())
        singleproxy["servername"] = x.ServerName;
      if (!x.ShortId.empty()) {
        singleproxy["reality-opts"]["short-id"] = "" + x.ShortId;
      }
      if (!x.PublicKey.empty() || x.Flow == "xtls-rprx-vision") {
        singleproxy["client-fingerprint"] = "chrome";
      }
      if (!x.Fingerprint.empty()) {
        singleproxy["client-fingerprint"] = x.Fingerprint;
      }
      switch (hash_(x.TransferProtocol)) {
      case "tcp"_hash:
        singleproxy["network"] = x.TransferProtocol;
        break;
      case "ws"_hash:
        singleproxy["network"] = x.TransferProtocol;
        if (ext.clash_new_field_name) {
          singleproxy["ws-opts"]["path"] = x.Path;
          if (!x.Host.empty())
            singleproxy["ws-opts"]["headers"]["Host"] = x.Host;
          if (!x.Edge.empty())
            singleproxy["ws-opts"]["headers"]["Edge"] = x.Edge;
          if (!x.V2rayHttpUpgrade.is_undef()) {
            singleproxy["ws-opts"]["v2ray-http-upgrade"] =
                x.V2rayHttpUpgrade.get();
          }
        } else {
          singleproxy["ws-path"] = x.Path;
          if (!x.Host.empty())
            singleproxy["ws-headers"]["Host"] = x.Host;
          if (!x.Edge.empty())
            singleproxy["ws-headers"]["Edge"] = x.Edge;
        }
        break;
      case "http"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["http-opts"]["method"] = "GET";
        singleproxy["http-opts"]["path"].push_back(x.Path);
        if (!x.Host.empty())
          singleproxy["http-opts"]["headers"]["Host"].push_back(x.Host);
        if (!x.Edge.empty())
          singleproxy["http-opts"]["headers"]["Edge"].push_back(x.Edge);
        break;
      case "h2"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["h2-opts"]["path"] = x.Path;
        if (!x.Host.empty())
          singleproxy["h2-opts"]["host"].push_back(x.Host);
        break;
      case "grpc"_hash:
        singleproxy["network"] = x.TransferProtocol;
        singleproxy["grpc-opts"]["grpc-mode"] = x.GRPCMode;
        singleproxy["grpc-opts"]["grpc-service-name"] = x.GRPCServiceName;
        break;
      default:
        continue;
      }
      break;
    default:
      continue;
    }

    // UDP is not supported yet in clash using snell
    // sees in
    // https://dreamacro.github.io/clash/configuration/outbound.html#snell
    if (udp && x.Type != ProxyType::Snell && x.Type != ProxyType::TUIC)
      singleproxy["udp"] = true;
    if (proxy_block)
      singleproxy.SetStyle(YAML::EmitterStyle::Block);
    else
      singleproxy.SetStyle(YAML::EmitterStyle::Flow);
    proxies.push_back(singleproxy);
    used_remarks.emplace(x.Remark);
    if (collect_group_nodes)
      nodelist.emplace_back(x);
  }

  if (proxy_compact)
    proxies.SetStyle(YAML::EmitterStyle::Flow);

  if (ext.nodelist) {
    YAML::Node provider;
    provider["proxies"] = proxies;
    yamlnode.reset(provider);
    return;
  }

  // 只有当存在节点时才写入 proxies 字段
  // 纯 proxy-provider 模式下不生成 proxies 字段（模板中已移除占位符）
  if (!nodes.empty() || proxies.size() > 0) {
    if (ext.clash_new_field_name)
      yamlnode["proxies"] = proxies;
    else
      yamlnode["Proxy"] = proxies;
  }

  // 立即生成 proxy-providers 配置段（在 proxy-groups 之前）
  if (ext.use_proxy_provider && !ext.providers.empty()) {
    YAML::Node provider_node;
    const YAML::Node base_providers = static_cast<const YAML::Node &>(yamlnode)["proxy-providers"];
    std::unordered_set<std::string> template_paths;
    if (base_providers.IsDefined() && base_providers.IsMap() && base_providers.size()) {
      std::unordered_set<std::string_view> overrides;
      for (const auto &provider : ext.providers)
        overrides.insert(provider.name);
      for (const auto &entry : base_providers) {
        if (!entry.first.IsScalar() || overrides.contains(entry.first.Scalar()))
          continue;
        // Build a fresh map: overriding an anchored template entry in place
        // would also replace unrelated providers aliased to it.
        provider_node[entry.first.Scalar()] = entry.second;
        if (!entry.second.IsMap()) continue;
        const auto path = entry.second["path"];
        if (path.IsScalar())
          template_paths.insert(normalizeClashProviderPath(path.Scalar()));
      }
    }
    if (!template_paths.empty()) {
      auto used_paths = template_paths;
      for (const auto &provider : ext.providers)
        used_paths.insert(normalizeClashProviderPath(provider.path));
      for (auto &provider : ext.providers) {
        if (!template_paths.contains(normalizeClashProviderPath(provider.path)))
          continue;
        const auto stem = provider.path.substr(0, provider.path.rfind('.'));
        for (size_t suffix = 1;; ++suffix) {
          auto path = stem + "_" + std::to_string(suffix) + ".yaml";
          if (used_paths.insert(normalizeClashProviderPath(path)).second) {
            provider.path = std::move(path);
            break;
          }
        }
      }
    }
    const std::string health_check_url =
        ext.provider_health_check_url.empty()
            ? "https://www.gstatic.com/generate_204"
            : ext.provider_health_check_url;

    for (const ProxyProvider &p : ext.providers) {
      YAML::Node single_provider = provider_node[p.name];
      single_provider["type"] = std::string("http");
      single_provider["url"] = p.url;
      setClashInteger(single_provider["interval"], p.interval);
      if (p.proxy_direct)
        single_provider["proxy"] = std::string("DIRECT");
      single_provider["path"] = p.path;

      // 添加过滤器
      if (!p.filter.empty()) {
        single_provider["filter"] = p.filter;
      }
      if (!p.exclude_filter.empty()) {
        single_provider["exclude-filter"] = p.exclude_filter;
      }

      if (!p.user_agent.empty()) {
        YAML::Node header = single_provider["header"]["User-Agent"];
        header[header.size()] = p.user_agent;
        if (p.user_agent_explicit)
          header[header.size() - 1].SetTag("tag:yaml.org,2002:str");
      }
      for (const auto &[name, value] : p.headers) {
        YAML::Node header = single_provider["header"][name];
        header[header.size()] = value;
      }

      // 健康检查配置
      YAML::Node health_check = single_provider["health-check"];
      setClashBoolean(health_check["enable"], true);
      health_check["url"] = health_check_url;
      setClashInteger(health_check["interval"], 300);

      bool has_override = false;
      YAML::Node override_node;

      if (!ext.skip_cert_verify.is_undef()) {
        override_node["skip-cert-verify"] = ext.skip_cert_verify.get();
        has_override = true;
      }

      if (!ext.udp.is_undef()) {
        override_node["udp"] = ext.udp.get();
        has_override = true;
      }

      if (!p.dialer_proxy.empty()) {
        override_node["dialer-proxy"] = buildQuotedYamlString(p.dialer_proxy);
        has_override = true;
      }

      YAML::Node proxy_name_node = buildProviderProxyNameOverride(p, ext);
      if (proxy_name_node.size() > 0) {
        override_node["proxy-name"] = proxy_name_node;
        has_override = true;
      }

      if (has_override) {
        single_provider["override"] = override_node;
      }
    }

    if (base_providers.IsDefined())
      yamlnode.remove("proxy-providers");
    yamlnode["proxy-providers"] = provider_node;
    writeLog(LOG_LEVEL_INFO,
             "已生成 " + std::to_string(ext.providers.size()) +
                 " 个 proxy provider。");
  }

  std::unordered_set<std::string_view> emitted_group_names;
  if (extra_proxy_group.size() > 1) {
    constexpr size_t name_bytes = sizeof(std::string_view) + 128;
    if (extra_proxy_group.size() >
        std::numeric_limits<size_t>::max() / name_bytes)
      throw BoundedOutputExceeded();
    reserveBoundedOutputBytes(extra_proxy_group.size() * name_bytes);
    emitted_group_names.reserve(extra_proxy_group.size());
  }
  for (const ProxyGroupConfig &x : extra_proxy_group) {
    // Unsupported types had no observable side effects before the old switch.
    switch (x.Type) {
    case ProxyGroupType::Select:
    case ProxyGroupType::Relay:
    case ProxyGroupType::LoadBalance:
    case ProxyGroupType::Smart:
    case ProxyGroupType::URLTest:
    case ProxyGroupType::Fallback:
      break;
    default:
      continue;
    }
    const bool first = extra_proxy_group.size() == 1 ||
        emitted_group_names.emplace(x.Name).second;
    // All emitted groups share one arena. A duplicate still executes the
    // complete generation path, but its temporary result is discarded.
    YAML::Node singlegroup = first
        ? original_groups[original_groups.size()] : YAML::Node();
    string_array filtered_nodelist;

    singlegroup["name"] = x.Name;
    if (x.Type == ProxyGroupType::Smart)
      singlegroup["type"] = std::string("url-test");
    else
      singlegroup["type"] = x.TypeStr();

    switch (x.Type) {
    case ProxyGroupType::Select:
      if (!x.Url.empty())
        singlegroup["url"] = x.Url;
      break;
    case ProxyGroupType::Relay:
      break;
    case ProxyGroupType::LoadBalance:
      singlegroup["strategy"] = x.StrategyStr();
      [[fallthrough]];
    case ProxyGroupType::Smart:
      [[fallthrough]];
    case ProxyGroupType::URLTest:
      if (!x.Lazy.is_undef())
        setClashBoolean(singlegroup["lazy"], x.Lazy.get());
      [[fallthrough]];
    case ProxyGroupType::Fallback:
      singlegroup["url"] = x.Url;
      if (x.Interval > 0)
        setClashInteger(singlegroup["interval"], x.Interval);
      if (x.Tolerance > 0)
        setClashInteger(singlegroup["tolerance"], x.Tolerance);
      break;
    default:
      continue;
    }
    if (!x.DisableUdp.is_undef())
      setClashBoolean(singlegroup["disable-udp"], x.DisableUdp.get());

    for (const auto &y : x.Proxies)
      groupGenerate(y, nodelist, filtered_nodelist, true, ext);

    // 对于 proxy-provider 模式的处理
    if (ext.use_proxy_provider && !ext.providers.empty()) {
      // 检查策略组是否包含正则表达式（用于匹配节点）
      bool has_regex = false;
      std::string regex_pattern;
      bool has_provider_match = false;
      YAML::Node provider_use_node;

      for (const auto &proxy : x.Proxies) {
        // 如果不是以 [] 开头，则认为是正则表达式
        if (isProviderRegexRule(proxy)) {
          // Only ordinary regexes reach the next iteration. Keep later
          // selectors/scripts out of the filter and preserve regex order.
          if (has_regex) {
            if (!startsWith(proxy, "!!") && !startsWith(proxy, "script:")) {
              regex_pattern += '`';
              regex_pattern += proxy;
            }
            continue;
          }
          std::string groupid_target, groupid_filter;
          if (parseProviderGroupIdMatcher(proxy, groupid_target,
                                          groupid_filter)) {
            YAML::Node matched_providers =
                providersMatchingGroupId(groupid_target, ext.providers);
            if (matched_providers.size() > 0) {
              has_provider_match = true;
              provider_use_node = matched_providers;
              regex_pattern = groupid_filter;
              has_regex = !regex_pattern.empty();
              break;
            }
            continue;
          }

          std::string group_target, group_filter;
          if (splitRenameGroupRule(proxy, group_target, group_filter)) {
            YAML::Node matched_providers =
                providersMatchingGroupTag(group_target, ext.providers);
            if (matched_providers.size() > 0) {
              has_provider_match = true;
              provider_use_node = matched_providers;
              regex_pattern = group_filter;
              has_regex = !regex_pattern.empty();
              break;
            }
          }

          has_regex = true;
          regex_pattern = proxy;
          // Preserve the first-rule behavior of special or unresolved rules.
          if (startsWith(proxy, "!!") || startsWith(proxy, "script:"))
            break;
        }
      }

      if (has_provider_match) {
        singlegroup["use"] = provider_use_node;
        if (has_regex)
          singlegroup["filter"] = regex_pattern;
      } else if (has_regex && !regex_pattern.empty()) {
        // 只有包含正则表达式的策略组才引用 provider
        // 不包含正则的策略组只引用其他策略组，不需要 provider
        // 添加 use 字段引用所有原始 provider
        YAML::Node use_node = singlegroup["use"];
        for (const ProxyProvider &p : ext.providers) {
          // groupId >= 0 表示这是原始订阅的 provider
          if (p.groupId >= 0) {
            use_node[use_node.size()] = p.name;
          }
        }
        // 添加 filter 字段
        singlegroup["filter"] = regex_pattern;
      }
    }

    if (!x.UsingProvider.empty()) {
      YAML::Node use = singlegroup["use"];
      if (use.IsDefined())
        use = YAML::Node();
      fillClashStringSequence(use, x.UsingProvider);
    } else {
      // 在 proxy-provider 模式下，不自动添加 DIRECT
      // 策略组应该只引用 provider 或其他策略组
      if (filtered_nodelist.empty() && !ext.use_proxy_provider)
        filtered_nodelist.emplace_back("DIRECT");
    }
    if (!filtered_nodelist.empty())
      fillClashStringSequence(singlegroup["proxies"], filtered_nodelist);
    if (first && !health_defaults.empty())
      applyClashHealthDefaults(singlegroup, health_defaults, x);
    if (group_block)
      singlegroup.SetStyle(YAML::EmitterStyle::Block);
    else
      singlegroup.SetStyle(YAML::EmitterStyle::Flow);
  }
  if (group_compact)
    original_groups.SetStyle(YAML::EmitterStyle::Flow);

  // 生成 proxy-groups 配置段
  if (ext.clash_new_field_name)
    yamlnode["proxy-groups"] = original_groups;
  else
    yamlnode["Proxy Group"] = original_groups;
}

void proxyToClash(std::vector<Proxy> &nodes, YAML::Node &yamlnode,
                  const ProxyGroupConfigs &extra_proxy_group, bool clashR,
                  extra_settings &ext) {
  proxyToClashImpl(nodes, yamlnode, extra_proxy_group, clashR, ext, {});
}

std::string proxyToClash(std::vector<Proxy> &nodes,
                         const std::string &base_conf,
                         std::vector<RulesetContent> &ruleset_content_array,
                         const ProxyGroupConfigs &extra_proxy_group,
                         bool clashR, extra_settings &ext,
                         size_t max_output_bytes) {
  const size_t max_allowed_rules = effectiveSettings().maxAllowedRules;
  YAML::Node yamlnode;

  try {
    yamlnode = YAML::Load(base_conf);
  } catch (std::exception &e) {
    writeLog(LOG_LEVEL_ERROR, "CLASH_BASE_CONFIG_PARSE_FAILED detail=" +
                    summarizeSensitiveTextForLog(e.what()));
    return "";
  }

  proxyToClashImpl(nodes, yamlnode, extra_proxy_group, clashR, ext, base_conf);

  // 关键修复：在所有早期返回之前提取 proxy-providers
  // 这样所有返回路径都会使用正确的顺序
  const bool bounded_output =
      max_output_bytes != std::numeric_limits<size_t>::max();
  YAML::Node proxy_providers_node;
  bool has_proxy_providers_node = false;
  std::string proxy_providers_yaml;
  if (yamlnode["proxy-providers"].IsDefined()) {
    proxy_providers_node = yamlnode["proxy-providers"];
    has_proxy_providers_node = true;
    if (!bounded_output)
      proxy_providers_yaml = YAML::Dump(proxy_providers_node);
    yamlnode.remove("proxy-providers"); // 从 yamlnode 中移除
  }

  // 提取 proxies 字段，用于手动控制输出顺序
  YAML::Node proxies_node;
  bool has_proxies_node = false;
  std::string proxies_yaml;
  std::string proxies_field_name =
      ext.clash_new_field_name ? "proxies" : "Proxy";
  if (yamlnode[proxies_field_name].IsDefined()) {
    proxies_node = yamlnode[proxies_field_name];
    has_proxies_node = true;
    if (!bounded_output)
      proxies_yaml = dumpCanonicalClashYaml(proxies_node);
    yamlnode.remove(proxies_field_name); // 从 yamlnode 中移除
  }

  auto dump_with_extracted_fields = [&]() {
    if (bounded_output) {
      YAML::Node ordered(YAML::NodeType::Map);
      bool inserted = false;
      const std::string groups_field_name =
          ext.clash_new_field_name ? "proxy-groups" : "Proxy Group";
      for (const auto &entry : yamlnode) {
        const std::string key = entry.first.as<std::string>();
        if (!inserted && key == groups_field_name) {
          if (has_proxy_providers_node)
            ordered["proxy-providers"] = proxy_providers_node;
          if (has_proxies_node)
            ordered[proxies_field_name] = proxies_node;
          inserted = true;
        }
        ordered[entry.first] = entry.second;
      }
      if (!inserted) {
        if (has_proxy_providers_node)
          ordered["proxy-providers"] = proxy_providers_node;
        if (has_proxies_node)
          ordered[proxies_field_name] = proxies_node;
      }
      return dumpCanonicalClashYaml(ordered, max_output_bytes);
    }
    std::string result = YAML::Dump(yamlnode);
    if (!proxy_providers_yaml.empty()) {
      insertProxyProvidersBeforeGroups(result, proxy_providers_yaml,
                                       ext.clash_new_field_name);
    }
    if (!proxies_yaml.empty()) {
      insertProxiesBeforeTarget(result, proxies_yaml,
                                ext.clash_new_field_name);
    }
    return finalizeCanonicalClashYaml(result);
  };

  const bool has_external_rules =
      !ext.rule_prepend.empty() || !ext.rule_append.empty();
  const std::string rules_field_name =
      ext.clash_new_field_name ? "rules" : "Rule";
  string_array original_rules;
  if (has_external_rules &&
      yamlnode[rules_field_name].IsDefined() &&
      yamlnode[rules_field_name].IsSequence()) {
    original_rules = safe_as<string_array>(yamlnode[rules_field_name]);
  }

  auto merge_external_rules = [&](const string_array &generated_rules) {
    const string_array kept_original =
        ext.overwrite_original_rules ? string_array{} : original_rules;
    string_array merged;
    if (!mergeClashRulesWithinLimit(
            ext.rule_prepend, kept_original, generated_rules,
            ext.rule_append, max_allowed_rules, merged)) {
      ext.external_rule_error =
          "Invalid request: the final Clash rule count exceeds "
          "max_allowed_rules (" +
          std::to_string(max_allowed_rules) +
          ").\n"
          "无效请求：最终 Clash 规则数量超过 max_allowed_rules 限制（" +
          std::to_string(max_allowed_rules) + "）。";
      return false;
    }
    yamlnode[rules_field_name] = std::move(merged);
    return true;
  };

  if (ext.nodelist) {
    return dump_with_extracted_fields();
  }

  /*
  if(ext.enable_rule_generator)
      rulesetToClash(yamlnode, ruleset_content_array,
  ext.overwrite_original_rules, ext.clash_new_field_name, ext.rule_stats);

  return YAML::Dump(yamlnode);
  */
  if (!ext.enable_rule_generator) {
    if (has_external_rules) {
      yamlnode.remove(rules_field_name);
      if (!merge_external_rules({}))
        return "";
    }
    return dump_with_extracted_fields();
  }

  if (!ext.managed_config_prefix.empty() || ext.clash_script) {
    if (yamlnode["mode"].IsDefined()) {
      if (ext.clash_new_field_name)
        yamlnode["mode"] = ext.clash_script ? "script" : "rule";
      else
        yamlnode["mode"] = ext.clash_script ? "Script" : "Rule";
    }

    if (has_external_rules)
      yamlnode.remove(rules_field_name);
    ext.external_rule_error = renderClashScript(
        yamlnode, ruleset_content_array, ext.managed_config_prefix,
        ext.clash_script,
        has_external_rules ? true : ext.overwrite_original_rules,
        ext.clash_classical_ruleset, ext.rule_stats);
    if (!ext.external_rule_error.empty())
      return "";
    if (has_external_rules) {
      string_array generated_rules;
      if (yamlnode[rules_field_name].IsDefined() &&
          yamlnode[rules_field_name].IsSequence())
        generated_rules = safe_as<string_array>(yamlnode[rules_field_name]);
      yamlnode.remove(rules_field_name);
      if (!merge_external_rules(generated_rules))
        return "";
    }
    return dump_with_extracted_fields();
  }

  if (has_external_rules) {
    yamlnode.remove(rules_field_name);
    rulesetToClash(yamlnode, ruleset_content_array, true,
                   ext.clash_new_field_name, ext.rule_stats, max_output_bytes);
    string_array generated_rules;
    if (yamlnode[rules_field_name].IsDefined() &&
        yamlnode[rules_field_name].IsSequence())
      generated_rules = safe_as<string_array>(yamlnode[rules_field_name]);
    yamlnode.remove(rules_field_name);
    if (!merge_external_rules(generated_rules))
      return "";
    return dump_with_extracted_fields();
  }

  if (bounded_output) {
    rulesetToClash(yamlnode, ruleset_content_array,
                   ext.overwrite_original_rules, ext.clash_new_field_name,
                   ext.rule_stats, max_output_bytes);
    return dump_with_extracted_fields();
  }

  std::string output_content =
      rulesetToClashStr(yamlnode, ruleset_content_array,
                        ext.overwrite_original_rules, ext.clash_new_field_name,
                        ext.rule_stats, max_output_bytes);

  // 提取 proxy-providers，手动控制输出顺序
  // 使用之前在 998-1002 行已提取的 proxy_providers_yaml
  std::string proxy_providers_str;
  if (!proxy_providers_yaml.empty()) {
    writeLog(LOG_LEVEL_INFO, "正在使用先前提取的 proxy-providers");

    // proxy_providers_yaml 已经是 YAML::Dump 的结果
    // 需要移除可能的文档分隔符 "---"
    std::string content = proxy_providers_yaml;
    size_t start_pos = 0;
    if (content.find("---") == 0) {
      size_t newline_pos = content.find('\n');
      if (newline_pos != std::string::npos) {
        start_pos = newline_pos + 1;
      }
    }

    if (start_pos < content.length()) {
      content = content.substr(start_pos);

      // 为每一行添加 2 个空格的缩进（YAML 格式要求）
      std::string indented_content;
      std::istringstream stream(content);
      std::string line;
      while (std::getline(stream, line)) {
        if (!line.empty()) {
          indented_content += "  " + line + "\n"; // 添加 2 个空格缩进
        } else {
          indented_content += "\n";
        }
      }

      proxy_providers_str = "proxy-providers:\n" + indented_content;

      // 确保末尾有换行符，避免与 proxy-groups 连在一起
      if (!proxy_providers_str.empty() && proxy_providers_str.back() != '\n') {
        proxy_providers_str += "\n";
      }

      writeLog(LOG_LEVEL_INFO,
               "已准备待插入的 proxy-providers，长度：" +
                   std::to_string(proxy_providers_str.length()));
    }
  } else {
    writeLog(LOG_LEVEL_INFO, "没有需要插入的 proxy-providers");
  }

  std::string yamlnode_str = YAML::Dump(yamlnode);

  // 在 proxy-groups 之前插入 proxy-providers
  if (!proxy_providers_str.empty()) {
    writeLog(LOG_LEVEL_INFO,
        "正在尝试将 proxy-providers 插入到 proxy-groups 前，大小：" +
            std::to_string(proxy_providers_str.length()));

    std::string proxy_groups_key =
        ext.clash_new_field_name ? "proxy-groups:" : "Proxy Group:";
    size_t groups_pos = yamlnode_str.find(proxy_groups_key);

    if (groups_pos != std::string::npos) {
      writeLog(LOG_LEVEL_INFO,
               "已在位置 " + std::to_string(groups_pos) + " 找到 proxy-groups");
      // 在 proxy-groups: 这一行之前插入
      yamlnode_str.insert(groups_pos, proxy_providers_str);
      writeLog(LOG_LEVEL_INFO, "已将 proxy-providers 插入到 proxy-groups 前");
    } else {
      writeLog(LOG_LEVEL_WARNING, "未找到 proxy-groups，将追加到末尾");
      // 如果找不到 proxy-groups，尝试在文件末尾插入
      yamlnode_str += proxy_providers_str;
    }
  } else {
    writeLog(LOG_LEVEL_WARNING, "proxy-providers 内容为空，没有内容需要插入");
  }

  // 插入 proxies 字段（在 proxy-groups 之前）
  if (!proxies_yaml.empty()) {
    insertProxiesBeforeTarget(yamlnode_str, proxies_yaml,
                              ext.clash_new_field_name);
  }

  output_content.insert(0, yamlnode_str);
  replaceAll(output_content, "!<str> ", "");
  return finalizeCanonicalClashYaml(output_content);
}
