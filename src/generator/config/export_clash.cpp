#include "subexport_internal.h"

#include <algorithm>
#include <functional>
#include <limits>
#include <type_traits>
#include <unordered_map>

#include "external_rules.h"
#include "policy/provider_filter.h"
#include "generator/config/clash_proxy.h"
#include "generator/config/clash_group_defaults.h"
#include "generator/config/clash_export.h"
#include "generator/config/planned_rules.h"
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
    if (!unsupported && startsWith(pattern, "!!")) {
      const ParsedSelector selector(rule.Match);
      if (selector.kind == SelectorKind::Group ||
          selector.kind == SelectorKind::GroupId ||
          selector.kind == SelectorKind::Insert) {
        NodeMatcher matcher(selector);
        if (!matcher.matchesSelector(source) || matcher.remarkPattern().empty())
          continue;
        pattern = matcher.remarkPattern();
      } else {
        unsupported = true;
      }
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

    const ParsedSelector selector(rule.Match);
    if (selector.kind == SelectorKind::Group) {
      if (selector.target.empty() || selector.pattern.empty())
        continue;
      if (!provider.tag.empty() && regFind(provider.tag, selector.target)) {
        YAML::Node item;
        item["pattern"] = selector.pattern;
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

void addClashShadowsocksPlugin(YAML::Node &singleproxy, const Proxy &x,
                               tribool scv) {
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
}

bool addClashV2RayTransport(YAML::Node &singleproxy, const Proxy &x,
                            bool new_field_name) {
  const bool vless = x.Type == ProxyType::VLESS;
  switch (hash_(x.TransferProtocol)) {
  case "tcp"_hash:
    if (vless)
      singleproxy["network"] = x.TransferProtocol;
    break;
  case "ws"_hash:
    singleproxy["network"] = x.TransferProtocol;
    if (new_field_name) {
      singleproxy["ws-opts"]["path"] = x.Path;
      if (!x.Host.empty())
        singleproxy["ws-opts"]["headers"]["Host"] = x.Host;
      if (!x.Edge.empty())
        singleproxy["ws-opts"]["headers"]["Edge"] = x.Edge;
      if (vless && !x.V2rayHttpUpgrade.is_undef()) {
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
    if (vless) {
      singleproxy["grpc-opts"]["grpc-mode"] = x.GRPCMode;
      singleproxy["grpc-opts"]["grpc-service-name"] = x.GRPCServiceName;
    } else {
      singleproxy["servername"] = x.Host;
      singleproxy["grpc-opts"]["grpc-service-name"] = x.Path;
    }
    break;
  default:
    return false;
  }
  return true;
}

void addClashVlessTlsOptions(YAML::Node &singleproxy, const Proxy &x,
                             tribool scv) {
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
}

void addClashSnellObfs(YAML::Node &singleproxy, const Proxy &x) {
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

void addClashWireGuardPeers(YAML::Node &singleproxy, const Proxy &x) {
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

void addClashHysteriaTls(YAML::Node &singleproxy, const Proxy &x, tribool scv) {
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
}

RemarkSet forEachClashProxy(
    std::vector<Proxy> &nodes, bool clashR, const extra_settings &ext,
    const subscription::ExportPlan &plan,
    const std::function<void(const Proxy &, const YAML::Node &)> &emit) {
  RemarkSet used_remarks;
  used_remarks.reserve(nodes.size());
  const bool proxy_block = ext.clash_proxies_style == "block";

  for (Proxy &x : nodes) {
    const auto trace = plan.node(nodes, x);
    YAML::Node singleproxy;

    // A filtered node must not force a suffix on the next accepted name.
    // Only reserve the remark after its mapping reaches the output.
    prepareRemark(x, used_remarks, ext.append_proxy_type, false);

    const auto udp = resolveNodeOption(ext.udp, x.UDP);
    const auto xudp = resolveNodeOption(ext.xudp, x.XUDP);
    const auto scv = resolveNodeOption(ext.skip_cert_verify, x.AllowInsecure);
    const auto tfo = resolveNodeOption(ext.tfo, x.TCPFastOpen);

    // Mihomo-produced nodes keep one complete typed mapping. Clash output is
    // derived from that canonical document, while legacy target generators
    // continue to use the compatibility projection in Proxy.
    if (x.Canonical) {
      try {
        singleproxy = buildTracedClashProxy(
            x, ClashProxyOverlay{udp, scv, tfo, xudp}, plan.mihomoOptions(), trace);
      } catch (const std::exception &e) {
        writeLog(LOG_LEVEL_ERROR, "MIHOMO_CANONICAL_PROXY_INVALID detail=" +
                        summarizeSensitiveTextForLog(e.what()));
        trace.reject(NodeReason::Canonical);
        continue;
      }

      // Canonical mappings stay in flow style even when the legacy
      // projection below is configured to use block style.
      singleproxy.SetStyle(YAML::EmitterStyle::Flow);
      emit(x, singleproxy);
      trace.emit();
      used_remarks.emplace(x.Remark);
      continue;
    }

    singleproxy["name"] = x.Remark;
    singleproxy["server"] = x.Hostname;
    singleproxy["port"] = x.Port;
    switch (x.Type) {
    case ProxyType::Shadowsocks: {
      // latest clash core removed support for chacha20 encryption
      if (ext.filter_deprecated && x.EncryptMethod == "chacha20") {
        trace.reject(NodeReason::Deprecated);
        continue;
      }
      singleproxy["type"] = "ss";
      singleproxy["cipher"] = x.EncryptMethod;
      singleproxy["password"] = buildYamlString(x.Password);
      addClashShadowsocksPlugin(singleproxy, x, scv);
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
      if (!addClashV2RayTransport(singleproxy, x, ext.clash_new_field_name)) {
        trace.reject(NodeReason::Transport);
        continue;
      }
      break;
    case ProxyType::ShadowsocksR:
      // ignoring all nodes with unsupported obfs, protocols and encryption
      if (ext.filter_deprecated) {
        if (!clashR &&
            std::find(clash_ssr_ciphers.cbegin(), clash_ssr_ciphers.cend(),
                      x.EncryptMethod) == clash_ssr_ciphers.cend()) {
          trace.reject(NodeReason::Cipher);
          continue;
        }
        if (std::find(clashr_protocols.cbegin(), clashr_protocols.cend(),
                      x.Protocol) == clashr_protocols.cend()) {
          trace.reject(NodeReason::Deprecated);
          continue;
        }
        if (std::find(clashr_obfs.cbegin(), clashr_obfs.cend(), x.OBFS) ==
            clashr_obfs.cend()) {
          trace.reject(NodeReason::Deprecated);
          continue;
        }
      }

      singleproxy["type"] = "ssr";
      singleproxy["cipher"] =
          x.EncryptMethod == "none" ? "dummy" : x.EncryptMethod;
      singleproxy["password"] = buildYamlString(x.Password);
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
      if (!x.Password.empty())
        singleproxy["password"] = buildYamlString(x.Password);
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      break;
    case ProxyType::HTTP:
    case ProxyType::HTTPS:
      singleproxy["type"] = "http";
      if (!x.Username.empty())
        singleproxy["username"] = x.Username;
      if (!x.Password.empty())
        singleproxy["password"] = buildYamlString(x.Password);
      singleproxy["tls"] = x.TLSSecure;
      if (!scv.is_undef())
        singleproxy["skip-cert-verify"] = scv.get();
      break;
    case ProxyType::Trojan:
      singleproxy["type"] = "trojan";
      singleproxy["password"] = buildYamlString(x.Password);
      if (const auto &server_name = trojanServerName(x); !server_name.empty())
        singleproxy["sni"] = server_name;
      if (!x.AlpnList.empty()) {
        for (auto &item : x.AlpnList) {
          singleproxy["alpn"].push_back(item);
        }
      } else if (!x.Alpn.empty())
        singleproxy["alpn"].push_back(x.Alpn);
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
           x.SnellVersion != 5)) {
        trace.reject(NodeReason::Options);
        continue;
      }
      singleproxy["type"] = "snell";
      singleproxy["psk"] = buildYamlString(x.Password);
      if (x.SnellVersion != 0)
        singleproxy["version"] = x.SnellVersion;
      if (!x.SnellReuse.is_undef())
        singleproxy["reuse"] = x.SnellReuse.get();
      if (udp && x.SnellVersion >= 3 && x.SnellVersion <= 5)
        singleproxy["udp"] = true;
      addClashSnellObfs(singleproxy, x);
      if (!x.Fingerprint.empty())
        singleproxy["client-fingerprint"] = x.Fingerprint;
      break;
    case ProxyType::WireGuard:
      if (!wireGuardStructuredConfigIsSafe(x)) {
        trace.reject(NodeReason::WireGuard);
        continue;
      }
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
      addClashWireGuardPeers(singleproxy, x);
      if (!x.DnsServers.empty())
        singleproxy["dns"] = x.DnsServers;
      if (x.Mtu > 0)
        singleproxy["mtu"] = x.Mtu;
      break;
    case ProxyType::Hysteria:
      if (x.AuthStr.empty() && !x.Auth.empty()) {
        trace.reject(NodeReason::Authentication);
        continue;
      }
      if (x.UpMbps.empty() || x.DownMbps.empty() ||
          !x.TransferProtocol.empty() || !x.HysteriaHopInterval.empty()) {
        trace.reject(NodeReason::Options);
        continue;
      }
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
      addClashHysteriaTls(singleproxy, x, scv);
      if (!x.OBFSParam.empty())
        singleproxy["obfs"] = x.OBFSParam;
      break;
    case ProxyType::Hysteria2:
      if (!x.Hysteria2RealmUrl.empty() ||
          !x.Hysteria2GeckoMinPacketSize.empty() ||
          !x.Hysteria2GeckoMaxPacketSize.empty()) {
        trace.reject(NodeReason::Options);
        continue;
      }
      singleproxy["type"] = "hysteria2";
      singleproxy["password"] = buildYamlString(x.Password);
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
        singleproxy["password"] = buildYamlString(x.Password);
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
        singleproxy["password"] = buildYamlString(x.Password);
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
      if (x.Mtu > 0) {
        trace.reject(NodeReason::Options);
        continue;
      }
      singleproxy["type"] = "mieru";
      if (!x.Password.empty()) {
        singleproxy["password"] = buildYamlString(x.Password);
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
      addClashVlessTlsOptions(singleproxy, x, scv);
      if (!addClashV2RayTransport(singleproxy, x, ext.clash_new_field_name)) {
        trace.reject(NodeReason::Transport);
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
    singleproxy.SetStyle(proxy_block ? YAML::EmitterStyle::Block
                                     : YAML::EmitterStyle::Flow);
    emit(x, singleproxy);
    if (x.Type == ProxyType::Trojan && !x.TransferProtocol.empty() &&
        x.TransferProtocol != "tcp" && x.TransferProtocol != "grpc" &&
        x.TransferProtocol != "ws") {
      trace.field(NodeField::Transport, NodeFieldAction::Omitted);
      trace.emit(NodeDecision::Approximate, NodeReason::TransportOmitted);
    } else {
      trace.emit();
    }
    used_remarks.emplace(x.Remark);
  }
  return used_remarks;
}

std::string dumpClashList(std::vector<Proxy> &nodes, bool clashR,
                          const extra_settings &ext, size_t limit,
                          ClashExport &output, const subscription::ExportPlan &plan) {
  // List entries are built independently, so aliases never cross entries.
  // A full template still needs a single traversal for its shared anchors.
  return writeClashYaml(limit, [&](YAML::Emitter &out) {
    out << YAML::BeginMap << YAML::Key << "proxies" << YAML::Value;
    bool started = false;
    forEachClashProxy(nodes, clashR, ext, plan, [&](const Proxy &, const YAML::Node &item) {
      ++output.emitted_nodes;
      if (!started) {
        if (ext.clash_proxies_style == "compact")
          out << YAML::Flow;
        out << YAML::BeginSeq;
        started = true;
      }
      emitCanonicalYaml(item, out);
    });
    if (started)
      out << YAML::EndSeq;
    else
      out << YAML::Null;
    out << YAML::EndMap;
  });
}

static bool addPolicyProviders(YAML::Node &group, const GroupSelectors &selectors,
                               const std::vector<ProxyProvider> &providers,
                               bool has_local_members) {
  using Filter = subscription::ProviderFilter;
  Filter filter(selectors);
  // A structured group is ordered by member declaration. Within a single
  // selector keep source order, and emit each selected provider just once.
  using RankedProvider = std::pair<size_t, size_t>;
  std::vector<RankedProvider> selected;
  reserveBoundedOutputBytes(providers.size() * sizeof(RankedProvider));
  selected.reserve(providers.size());
  for (size_t i = 0; i < providers.size(); ++i) {
    const auto &provider = providers[i];
    const auto match = filter.add(provider.groupId, provider.tag);
    if (match == Filter::Match::None)
      continue;
    if (match == Filter::Match::Incompatible)
      return false;
    selected.emplace_back(filter.firstSelector(), i);
  }
  if (filter.empty())
    return has_local_members;
  const auto pattern = filter.pattern();
  if (!pattern)
    return false;
  std::sort(selected.begin(), selected.end());
  for (const auto &item : selected) {
    const auto &name = providers[item.second].name;
    reserveBoundedOutputBytes(512 + 4 * name.size());
    group["use"].push_back(buildYamlString(name));
  }
  group["filter"] = buildYamlString(*pattern);
  return true;
}

struct ClashGroupCandidates {
  size_t remaining = 0;
  size_t provider_count = 0;
  std::vector<ClashGroupCandidates *> parents;
};

using ClashCandidatesByName =
    std::unordered_map<std::string_view, ClashGroupCandidates>;

// References may precede their definitions. Propagate emptiness through nested
// groups once, without rerunning selectors/scripts or recursing on user input.
void pruneEmptyClashCandidates(YAML::Node groups, ClashCandidatesByName &by_name,
                               std::vector<ClashGroupCandidates *> &empty,
                               bool structured) {
  // Prepay vector growth in small batches of actual group references. Avoid
  // acquiring the shared memory budget for every edge in a large template.
  constexpr size_t batch_size = 64;
  size_t prepaid = 0;
  for (const auto &group : groups) {
    auto &parent = by_name.at(group["name"].Scalar());
    const auto proxies = group["proxies"];
    // Relay members are mandatory hops. Removing one would change the route.
    if (!parent.remaining || !proxies || group["type"].Scalar() == "relay")
      continue;
    for (const auto &proxy : proxies) {
      auto child = by_name.find(proxy.Scalar());
      if (child == by_name.end())
        continue;
      if (!prepaid) {
        reserveBoundedOutputBytes(batch_size * 2 * sizeof(ClashGroupCandidates *));
        prepaid = batch_size;
      }
      --prepaid;
      child->second.parents.push_back(&parent);
    }
  }
  while (!empty.empty()) {
    auto *child = empty.back();
    empty.pop_back();
    for (auto *parent : child->parents)
      if (--parent->remaining == 0)
        empty.push_back(parent);
  }

  for (auto group : groups) {
    auto proxies = group["proxies"];
    if (!proxies || group["type"].Scalar() == "relay")
      continue;
    size_t kept = 0;
    for (size_t i = 0; i < proxies.size(); ++i) {
      const auto proxy = proxies[i];
      const auto &name = proxy.Scalar();
      const auto child = by_name.find(name);
      if (child != by_name.end() && !child->second.remaining)
        continue;
      if (kept != i) {
        // Keep numeric and boolean-looking policy names quoted after pruning.
        if (structured)
          proxies[kept] = buildYamlString(name);
        else
          proxies[kept] = name;
      }
      ++kept;
    }
    if (kept == 0) {
      if (group["use"]) {
        group.remove("proxies");
        group["empty-fallback"] = "REJECT";
        continue;
      }
      proxies[kept++] = "REJECT";
    }
    while (proxies.size() > kept)
      proxies.remove(proxies.size() - 1);
  }
}

void populateClashConfig(std::vector<Proxy> &nodes, YAML::Node &yamlnode,
                         const subscription::ExportPlan &group_plan,
                         bool clashR, extra_settings &ext,
                         std::string_view base_source, ClashExport &output) {
  const auto &extra_proxy_group = group_plan.configs();
  auto *options = group_plan.mihomoOptions();
  const char *groups_field = ext.clash_new_field_name
      ? "proxy-groups" : "Proxy Group";
  const auto health_defaults = collectClashHealthDefaults(
      yamlnode, extra_proxy_group, groups_field, base_source);
  const bool group_block = ext.clash_proxy_groups_style == "block";
  const bool group_compact = ext.clash_proxy_groups_style == "compact";
  YAML::Node proxies, original_groups;
  GroupNodes nodelist;
  group_plan.validateNodeNames(forEachClashProxy(
      nodes, clashR, ext, group_plan, [&](const Proxy &proxy, const YAML::Node &item) {
        if (group_plan.structured() &&
            (proxy.Remark == "GLOBAL" || subscription::mihomoReservedName(proxy.Remark)))
          throw subscription::PolicyNameConflict{};
        ++output.emitted_nodes;
        proxies.push_back(item);
        if (!extra_proxy_group.empty())
          nodelist.emplace_back(proxy);
      }));
  if (ext.clash_proxies_style == "compact")
    proxies.SetStyle(YAML::EmitterStyle::Flow);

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
      YAML::Node single_provider;
      if (group_plan.structured()) {
        single_provider = YAML::Node(YAML::NodeType::Map);
        provider_node.force_insert(buildYamlString(p.name), single_provider);
      } else {
        single_provider = provider_node[p.name];
      }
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
      setClashInteger(health_check["interval"], output.health_interval);

      bool has_override = false;
      YAML::Node override_node;

      if (!ext.skip_cert_verify.is_undef()) {
        override_node["skip-cert-verify"] = ext.skip_cert_verify.get();
        if (options)
          ++options->skip_cert_verify.provider_overrides;
        has_override = true;
      }

      if (!ext.udp.is_undef()) {
        override_node["udp"] = ext.udp.get();
        if (options)
          ++options->udp.provider_overrides;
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

  ClashCandidatesByName candidates;
  std::vector<ClashGroupCandidates *> empty_groups;
  if (!extra_proxy_group.empty()) {
    constexpr size_t name_bytes = sizeof(ClashCandidatesByName::value_type) +
        sizeof(ClashGroupCandidates *) + 128;
    if (extra_proxy_group.size() >
        std::numeric_limits<size_t>::max() / name_bytes)
      throw BoundedOutputExceeded();
    reserveBoundedOutputBytes(extra_proxy_group.size() * name_bytes);
    candidates.reserve(extra_proxy_group.size());
    empty_groups.reserve(extra_proxy_group.size());
  }
  for (const auto &entry : group_plan.entries()) {
    const auto &x = entry.config;
    const auto &projection = entry.projection;
    if (projection.action == subscription::GroupAction::Skip)
      continue;
    const auto [candidate, first] = candidates.try_emplace(x.Name);
    // All emitted groups share one arena. A duplicate still executes the
    // complete generation path, but its temporary result is discarded.
    YAML::Node singlegroup = first
        ? original_groups[original_groups.size()] : YAML::Node();
    string_array filtered_nodelist;

    singlegroup["name"] = group_plan.structured() ? buildYamlString(x.Name)
                                                  : YAML::Node(x.Name);
    singlegroup["type"] = projection.type;
    if (projection.probe) {
      if (x.Type == ProxyGroupType::LoadBalance)
        singlegroup["strategy"] = x.StrategyStr();
      if (x.Type != ProxyGroupType::Fallback && !x.Lazy.is_undef())
        setClashBoolean(singlegroup["lazy"], x.Lazy.get());
      singlegroup["url"] = x.Url;
      if (x.Interval > 0)
        setClashInteger(singlegroup["interval"], x.Interval);
      if (x.Tolerance > 0)
        setClashInteger(singlegroup["tolerance"], x.Tolerance);
      if (group_plan.structured() && x.Timeout > 0)
        setClashInteger(singlegroup["timeout"], x.Timeout);
    } else if (x.Type == ProxyGroupType::Select && !x.Url.empty())
      singlegroup["url"] = x.Url;
    if (!x.DisableUdp.is_undef())
      setClashBoolean(singlegroup["disable-udp"], x.DisableUdp.get());

    const auto selectors = entry.selectors();
    for (const auto &selector : selectors)
      groupGenerate(selector, nodelist, filtered_nodelist, true, ext);

    const bool use_providers = ext.use_proxy_provider && !ext.providers.empty();
    if (use_providers && group_plan.structured()) {
      if (!addPolicyProviders(singlegroup, *entry.typed_members, ext.providers,
                              !filtered_nodelist.empty())) {
        ext.external_rule_error =
            "The policy group is empty or needs distinct provider filters.\n"
            "策略组为空或不同来源需要不同过滤器，请拆分策略组。";
        return;
      }
    } else if (use_providers) {
      // 检查策略组是否包含正则表达式（用于匹配节点）
      bool has_regex = false;
      std::string regex_pattern;
      bool has_provider_match = false;
      YAML::Node provider_use_node;

      for (const auto &selector : selectors) {
        const auto &proxy = selector.original;
        // 如果不是以 [] 开头，则认为是正则表达式
        if (isProviderRegexRule(proxy)) {
          // Only ordinary regexes reach the next iteration. Keep later
          // selectors/scripts out of the filter and preserve regex order.
          if (has_regex) {
            if (selector.kind == SelectorKind::Remark) {
              regex_pattern += '`';
              regex_pattern += proxy;
            }
            continue;
          }
          // A missing ID match advances to the next selector. An unresolved
          // GROUP (even an empty capture) keeps the original filter fallback.
          const bool by_id = selector.kind == SelectorKind::GroupId &&
                             selector.isSource();
          if (by_id || selector.kind == SelectorKind::Group) {
            YAML::Node matched_providers = by_id
                ? providersMatchingGroupId(selector.target, ext.providers)
                : providersMatchingGroupTag(selector.target, ext.providers);
            if (matched_providers.size() > 0) {
              has_provider_match = true;
              provider_use_node = matched_providers;
              regex_pattern = selector.pattern;
              has_regex = !regex_pattern.empty();
              break;
            }
            if (by_id)
              continue;
          }

          has_regex = true;
          regex_pattern = proxy;
          // Preserve the first-rule behavior of special or unresolved rules.
          if (selector.kind != SelectorKind::Remark)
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
    }
    if (first) {
      // A provider can supply nodes later. Only a genuinely empty group needs
      // a placeholder for rules referencing it; never invent a direct route.
      const auto use = static_cast<const YAML::Node &>(singlegroup)["use"];
      auto &state = candidate->second;
      state.provider_count = use ? use.size() : 0;
      state.remaining = filtered_nodelist.size() + (state.provider_count ? 1 : 0);
      if (!state.remaining) {
        empty_groups.push_back(&state);
        filtered_nodelist.emplace_back("REJECT");
      } else if (filtered_nodelist.empty()) {
        // Mihomo otherwise uses COMPATIBLE (direct) when a provider filter
        // returns no nodes. Keep the provider live for future refreshes.
        singlegroup["empty-fallback"] = "REJECT";
      }
    }
    if (!filtered_nodelist.empty()) {
      if (group_plan.structured()) {
        for (const auto &member : filtered_nodelist)
          singlegroup["proxies"].push_back(buildYamlString(member));
      } else {
        fillClashStringSequence(singlegroup["proxies"], filtered_nodelist);
      }
    }
    if (first && !health_defaults.empty())
      applyClashHealthDefaults(singlegroup, health_defaults, x.Name,
                               projection.type);
    if (group_block)
      singlegroup.SetStyle(YAML::EmitterStyle::Block);
    else
      singlegroup.SetStyle(YAML::EmitterStyle::Flow);
  }
  if (!empty_groups.empty())
    pruneEmptyClashCandidates(original_groups, candidates, empty_groups,
                               group_plan.structured());
  if (group_plan.tracing()) {
    // One live slot represents all providers during propagation. Report the
    // actual reference count and exclude the synthetic REJECT placeholder.
    for (const auto &entry : group_plan.entries()) {
      if (entry.projection.action == subscription::GroupAction::Skip)
        continue;
      const auto &state = candidates.at(entry.config.Name);
      const auto local = state.remaining - (state.provider_count ? 1 : 0);
      group_plan.recordGroup(entry, local, state.provider_count,
                             local ? subscription::GroupFallback::None
                                   : subscription::GroupFallback::Reject);
    }
  }
  if (group_compact)
    original_groups.SetStyle(YAML::EmitterStyle::Flow);

  // 生成 proxy-groups 配置段
  if (ext.clash_new_field_name)
    yamlnode["proxy-groups"] = original_groups;
  else
    yamlnode["Proxy Group"] = original_groups;
}

} // namespace

std::string proxyToClash(std::vector<Proxy> &nodes,
                         const std::string &base_conf,
                         std::vector<RulesetContent> &ruleset_content_array,
                         const ProxyGroupConfigs &extra_proxy_group,
                         bool clashR, extra_settings &ext,
                         size_t max_output_bytes) {
  ClashExport output;
  const auto target = clashR ? subscription::TargetKind::ClashR
                             : subscription::TargetKind::Clash;
  const subscription::GroupPlan group_plan(extra_proxy_group, target);
  return generateClashConfig(nodes, base_conf, ruleset_content_array,
                             group_plan, clashR, ext, max_output_bytes, output);
}

std::string generateClashConfig(std::vector<Proxy> &nodes,
                                const std::string &base_conf,
                                std::vector<RulesetContent> &ruleset_content_array,
                                const subscription::ExportPlan &group_plan,
                                bool clashR, extra_settings &ext,
                                size_t max_output_bytes, ClashExport &output) {
  output.emitted_nodes = 0;
  if (ext.nodelist)
    return dumpClashList(nodes, clashR, ext, max_output_bytes, output, group_plan);

  const size_t max_allowed_rules = effectiveSettings().maxAllowedRules;
  YAML::Node yamlnode;

  try {
    yamlnode = YAML::Load(base_conf);
  } catch (std::exception &e) {
    writeLog(LOG_LEVEL_ERROR, "CLASH_BASE_CONFIG_PARSE_FAILED detail=" +
                    summarizeSensitiveTextForLog(e.what()));
    return "";
  }

  if (group_plan.structured() && !yamlnode.IsMap())
    return "";
  populateClashConfig(nodes, yamlnode, group_plan, clashR, ext, base_conf,
                      output);
  if (group_plan.structured() && !ext.external_rule_error.empty())
    return "";

  const auto dump_document = [&] {
    // Reorder whole nodes. Textual insertion can match a nested key or a
    // string value and loses providers when a template has no groups.
    const YAML::Node &root = yamlnode;
    const char *proxies_key = ext.clash_new_field_name ? "proxies" : "Proxy";
    const char *groups_key = ext.clash_new_field_name ? "proxy-groups" : "Proxy Group";
    const auto providers = root["proxy-providers"];
    const auto proxies = root[proxies_key];
    if (!providers.IsDefined() && !proxies.IsDefined())
      return dumpCanonicalClashYaml(root, max_output_bytes);

    YAML::Node ordered(YAML::NodeType::Map);
    const auto insert_sources = [&] {
      if (providers.IsDefined())
        ordered["proxy-providers"] = providers;
      if (proxies.IsDefined())
        ordered[proxies_key] = proxies;
    };
    bool inserted = false;
    for (const auto &entry : root) {
      if (entry.first.IsScalar()) {
        const auto &key = entry.first.Scalar();
        if (key == "proxy-providers" || key == proxies_key)
          continue;
        if (!inserted && key == groups_key) {
          insert_sources();
          inserted = true;
        }
      }
      ordered.force_insert(entry.first, entry.second);
    }
    if (!inserted)
      insert_sources();
    return dumpCanonicalClashYaml(ordered, max_output_bytes);
  };

  const bool has_external_rules =
      !ext.rule_prepend.empty() || !ext.rule_append.empty();
  const std::string rules_field_name =
      ext.clash_new_field_name ? "rules" : "Rule";
  // Both generators replace the rule sequence when external rules are set.
  // Keep a separate copy so the final merge can restore the template rules
  // exactly once, between the prepended rules and the generated rules.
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

  if (!ext.enable_rule_generator) {
    if (has_external_rules) {
      yamlnode.remove(rules_field_name);
      if (!merge_external_rules({}))
        return "";
    }
    return dump_document();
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
    ext.external_rule_error = renderClashScriptPlanned(
        yamlnode, ruleset_content_array, ext.managed_config_prefix,
        ext.clash_script,
        has_external_rules ? true : ext.overwrite_original_rules,
        ext.clash_classical_ruleset, ext.rule_stats,
        group_plan.ruleOutcomes());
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
    return dump_document();
  }

  if (has_external_rules) {
    yamlnode.remove(rules_field_name);
    rulesetToClashPlanned(yamlnode, ruleset_content_array, true, ext.clash_new_field_name,
                          ext.rule_stats, max_output_bytes, group_plan.ruleOutcomes());
    string_array generated_rules;
    if (yamlnode[rules_field_name].IsDefined() &&
        yamlnode[rules_field_name].IsSequence())
      generated_rules = safe_as<string_array>(yamlnode[rules_field_name]);
    yamlnode.remove(rules_field_name);
    if (!merge_external_rules(generated_rules))
      return "";
    return dump_document();
  }

  // Keep policy names containing YAML punctuation inside the emitter.
  // The legacy unbounded path retains its separate rule string.
  if (group_plan.structured() ||
      max_output_bytes != std::numeric_limits<size_t>::max()) {
    rulesetToClashPlanned(yamlnode, ruleset_content_array, ext.overwrite_original_rules,
                          ext.clash_new_field_name, ext.rule_stats, max_output_bytes,
                          group_plan.ruleOutcomes());
    return dump_document();
  }

  auto rules = rulesetToClashStr(yamlnode, ruleset_content_array,
                                 ext.overwrite_original_rules,
                                 ext.clash_new_field_name, ext.rule_stats,
                                 max_output_bytes);
  return dump_document() + rules;
}
