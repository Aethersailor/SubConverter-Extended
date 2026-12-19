#include <algorithm>
#include <iterator>
#include <string>
#include <utility>
#include <vector>

#include "handler/settings.h"
#include "handler/settings_view.h"
#include "handler/webget.h"
#include "node_matcher.h"
#include "nodemanip.h"
#include "parser/config/proxy.h"
#include "parser/infoparser.h"
#include "parser/mihomo_bridge.h"
#include "parser/mihomo_scheme_utils.h"
#include "parser/subparser.h"
#include "script/script_quickjs.h"
#include "subexport.h"
#include "utils/file.h"
#include "utils/force_max_cooperation.h"
#include "utils/bounded_output.h"
#include "utils/logger.h"
#include "utils/map_extra.h"
#include "utils/network.h"
#include "utils/regexp.h"
#include "utils/redact.h"
#include "utils/string.h"
#include "utils/urlencode.h"

int explodeConf(const std::string &filepath, std::vector<Proxy> &nodes) {
  return explodeConfContent(fileGet(filepath), nodes);
}

static bool isBrowserUA(const std::string &ua) {
  static const std::vector<std::string> browser_keywords = {
      "Mozilla/",        "AppleWebKit/", "Chrome/",
      "Safari/",         "Firefox/",     "Edg/",
      "Edge/",           "OPR/",         "Opera/",
      "Brave/",          "Vivaldi/",     "YaBrowser/",
      "SamsungBrowser/", "UCBrowser/",   "Maxthon/",
      "QQBrowser/",      "Sogou/",       "360SE",
      "360EE",           "Whale/",       "MSIE "};

  for (const auto &keyword : browser_keywords) {
    if (ua.find(keyword) != std::string::npos)
      return true;
  }
  return false;
}

static void recordParserInvocation(parse_settings &parse_set) {
  if (parse_set.parser_stats)
    parse_set.parser_stats->invocations++;
}

static void recordParserFailure(parse_settings &parse_set) {
  if (parse_set.parser_stats)
    parse_set.parser_stats->failures++;
}

static void filterNodes(std::vector<Proxy> &nodes, const string_array &excluded,
                        const string_array &included, int groupID,
                        const std::string &custom_group);

static int addSubscriptionNodes(std::string &link, std::vector<Proxy> &allNodes,
                                int groupID, parse_settings &parse_set,
                                const std::string &custom_group,
                                bool local_source, SubscriptionFetch access) {
  ProxyPolicy &proxy = *parse_set.proxy;
  std::string &subInfo = *parse_set.sub_info;
  string_array &exclude_remarks = *parse_set.exclude_remarks;
  string_array &include_remarks = *parse_set.include_remarks;
  string_icase_map *request_headers = parse_set.request_header;
  std::vector<Proxy> nodes;
  std::string fetched, response_headers;
  SharedOwnedWebGetAsyncPayload resolved;

  const std::string source_branch = local_source ? "local" : "sub";
  if (local_source) {
    if (parse_set.fetch_context != FetchContext::TrustedConfig) {
      writeLog(LOG_LEVEL_WARNING,
               "NODE_SOURCE_FAILED branch=local reason=untrusted_source");
      return -1;
    }
    fetched = fileGet(link);
  } else if (startsWith(link, "data:") ||
             startsWith(link, "surge:///install-config") ||
             (mihomo::isHttpSchemeLink(link) && mihomo::httpHasSubscriptionPath(link))) {
    if (startsWith(link, "surge:///install-config"))
      link = urlDecode(getUrlArg(link, "url"));
    // Check the final URL before cache lookup or asynchronous fan-out.
    if (access == SubscriptionFetch::InlineOnly && !startsWith(link, "data:"))
      return kAddNodesFetchDenied;
    writeLog(LOG_LEVEL_VERBOSE, "正在下载订阅数据...");

    // Replace browser UA with clash.meta to avoid subscription-side blocks.
    if (request_headers) {
      auto ua_it = request_headers->find("User-Agent");
      if (ua_it != request_headers->end() && isBrowserUA(ua_it->second)) {
        writeLog(LOG_LEVEL_VERBOSE,
                 "检测到浏览器 UA，已替换为 clash.meta UA 以避免被拦截");
        ua_it->second = "clash.meta";
      }
    }

    const string_icase_map empty_headers;
    const auto &headers = request_headers ? *request_headers : empty_headers;
    const bool found = parse_set.resolved_subscription_lookup &&
        parse_set.resolved_subscription_lookup(
            link, parse_set.fetch_context, headers, resolved);
    if (!found && parse_set.require_resolved_subscription) {
      if (parse_set.missing_subscription_sources)
        parse_set.missing_subscription_sources->push_back(
            {link, parse_set.fetch_context, headers});
      writeLog(LOG_LEVEL_DEBUG,
               "NODE_SOURCE_SUSPENDED branch=sub reason=needs_fetch");
      return kAddNodesNeedsFetch;
    }
    if (!found)
      fetched = webGet(link, proxy, effectiveSettings().cacheSubscription,
                       &response_headers, request_headers, parse_set.fetch_context);
  } else {
    // Bare HTTP proxies and Mihomo share links follow subscription filtering.
    fetched = std::move(link);
  }
  const std::string &strSub = resolved ? resolved->content : fetched;
  const std::string &extra_headers =
      resolved ? resolved->response_headers : response_headers;
  if (!strSub.empty()) {
    if (parse_set.parser_mode == NodeParserMode::MihomoOnly) {
      recordParserInvocation(parse_set);
      writeLog(LOG_LEVEL_VERBOSE,
               "NODE_PARSER_INVOKE parser=mihomo branch=" + source_branch);
#ifdef USE_MIHOMO_PARSER
      try {
        nodes = mihomo::parseSubscription(strSub);
      } catch (const BoundedOutputExceeded &) {
        throw;
      } catch (const std::exception &e) {
        recordParserFailure(parse_set);
        writeLog(LOG_LEVEL_ERROR,
                 "NODE_PARSER_FAILED parser=mihomo branch=" + source_branch +
                     " detail=" +
                     summarizeSensitiveTextForLog(e.what()));
        return -1;
      }
      if (nodes.empty()) {
        recordParserFailure(parse_set);
        writeLog(LOG_LEVEL_ERROR,
                 "NODE_PARSER_FAILED parser=mihomo branch=" + source_branch +
                     " reason=no_nodes");
        return -1;
      }
      writeLog(LOG_LEVEL_VERBOSE,
               "Mihomo 解析器成功解析 " + std::to_string(nodes.size()) +
                   " 个节点。");
#else
      recordParserFailure(parse_set);
      writeLog(LOG_LEVEL_ERROR,
               "NODE_PARSER_FAILED parser=mihomo branch=" + source_branch +
                   " reason=unavailable");
      return -1;
#endif
    } else {
      recordParserInvocation(parse_set);
      writeLog(LOG_LEVEL_VERBOSE,
               "NODE_PARSER_INVOKE parser=legacy branch=" + source_branch);
      if (explodeConfContent(strSub, nodes, parse_set.surge_vless) == 0) {
        recordParserFailure(parse_set);
        writeLog(LOG_LEVEL_ERROR,
                 "NODE_PARSER_FAILED parser=legacy branch=" + source_branch +
                     " reason=no_nodes");
        return -1;
      }
    }

    if (startsWith(strSub, "ssd://")) {
      getSubInfoFromSSD(strSub, subInfo);
    } else {
      if (!getSubInfoFromHeader(extra_headers, subInfo))
        getSubInfoFromNodes(nodes, *parse_set.stream_rules, *parse_set.time_rules, subInfo);
    }
    const size_t input_count = nodes.size();
    filterNodes(nodes, exclude_remarks, include_remarks, groupID, custom_group);
    // Avoid retaining a large, mostly filtered source in the merged result.
    if (allNodes.empty() && nodes.size() == input_count)
      allNodes = std::move(nodes);
    else
      allNodes.insert(allNodes.end(), std::make_move_iterator(nodes.begin()),
                      std::make_move_iterator(nodes.end()));
  } else {
    writeLog(LOG_LEVEL_ERROR,
             "NODE_SOURCE_FAILED branch=" + source_branch +
                 (local_source ? " reason=read_empty" : " reason=fetch_empty"));
    return -1;
  }
  return 0;
}

int addNodes(std::string link, std::vector<Proxy> &allNodes, int groupID,
             parse_settings &parse_set) {
  return addPolicyNodes(std::move(link), allNodes, groupID, parse_set,
                        SubscriptionFetch::Allow);
}

int addPolicyNodes(std::string link, std::vector<Proxy> &allNodes, int groupID,
                   parse_settings &parse_set, SubscriptionFetch access) {
  const bool authorized = parse_set.authorized;
  std::string custom_group;

  std::erase(link, '"');

  /// script:filepath,arg1,arg2,...
  if (authorized && startsWith(link, "script:"))
    script_safe_runner(
        parse_set.js_runtime, parse_set.js_context,
        [&](qjs::Context &ctx) {
          const auto args = split(link.substr(7), ",");
          if (args.empty())
            return;
          try {
            ctx.eval(fileGet(args.front(), false));
            auto parse = (std::function<std::string(const std::string &,
                                                    const string_array &)>)
                             ctx.eval("parse");
            const string_array rest = args.size() > 2
                                          ? string_array(args.begin() + 2, args.end())
                                          : string_array{};
            link = parse(args.size() > 1 ? args[1] : "", rest);
          } catch (const qjs::exception &) {
            script_print_stack(ctx);
          }
        },
        effectiveSettings().scriptCleanContext);

  /// tag:group_name,link
  if (startsWith(link, "tag:")) {
    string_size pos = link.find(",");
    if (pos != link.npos) {
      custom_group = link.substr(4, pos - 4);
      link.erase(0, pos + 1);
    }
  }

  if (link == "nullnode") {
    allNodes.emplace_back();
    return 0;
  }

  const bool use_mihomo_parser =
      parse_set.parser_mode == NodeParserMode::MihomoOnly;
  bool explicit_http_node = false;
  // The node: prefix selects a direct HTTP proxy. Without it, Mihomo
  // also accepts HTTP URLs as subscription sources.
  if (startsWith(link, "node:")) {
    link.erase(0, 5);
    if (!use_mihomo_parser || !mihomo::isExplicitHttpNodeUri(link))
      return -1;
    explicit_http_node = true;
  }
  const bool isMihomoScheme =
      use_mihomo_parser && mihomo::isSupportedSchemeLink(link);

  const bool direct =
      parse_set.force_direct_link || explicit_http_node ||
      (!use_mihomo_parser && isLegacyHttpProxyUri(link)) ||
      startsWith(link, "https://t.me/socks") || startsWith(link, "tg://socks") ||
      startsWith(link, "https://t.me/http") || startsWith(link, "tg://http") ||
      startsWith(link, "Netch://");
  const bool subscription = isLink(link) || isMihomoScheme;
  const bool install = startsWith(link, "surge:///install-config");
  const bool local = !direct && !subscription && !install && fileExist(link);
  if (link.find('|') != std::string::npos &&
      (subscription || (!direct && install) || local)) {
    for (const auto &item : split(link, "|")) {
      if (item.empty())
        continue;
      const int result = addPolicyNodes(item, allNodes, groupID, parse_set, access);
      if (result == kAddNodesFetchDenied ||
          (result == -1 && !effectiveSettings().skipFailedLinks))
        return result;
    }
    return 0;
  }
  if (!direct && (subscription || install || local))
    return addSubscriptionNodes(link, allNodes, groupID, parse_set,
                                custom_group, local, access);

  if (use_mihomo_parser) {
    recordParserInvocation(parse_set);
    writeLog(LOG_LEVEL_VERBOSE,
             "NODE_PARSER_INVOKE parser=mihomo branch=direct");
#ifdef USE_MIHOMO_PARSER
    try {
      auto parsed_nodes = mihomo::parseSubscription(link);
      if (parsed_nodes.empty()) {
        recordParserFailure(parse_set);
        writeLog(LOG_LEVEL_ERROR,
                 "NODE_PARSER_FAILED parser=mihomo branch=direct reason=no_nodes");
        return -1;
      }
      for (auto &node : parsed_nodes) {
        if (explicit_http_node) {
          if (node.Type != ProxyType::HTTP)
            return -1;
          node.AllowInsecure = parse_set.explicit_http_skip_cert_verify;
        }
        node.GroupId = groupID;
        if (!custom_group.empty())
          node.Group = custom_group;
        allNodes.emplace_back(std::move(node));
      }
    } catch (const BoundedOutputExceeded &) {
      throw;
    } catch (const std::exception &e) {
      recordParserFailure(parse_set);
      writeLog(LOG_LEVEL_ERROR,
               "NODE_PARSER_FAILED parser=mihomo branch=direct detail=" +
                   summarizeSensitiveTextForLog(e.what()));
      return -1;
    }
#else
    recordParserFailure(parse_set);
    writeLog(LOG_LEVEL_ERROR,
             "NODE_PARSER_FAILED parser=mihomo branch=direct reason=unavailable");
    return -1;
#endif
  } else {
    recordParserInvocation(parse_set);
    writeLog(LOG_LEVEL_VERBOSE,
             "NODE_PARSER_INVOKE parser=legacy branch=direct");
    // A Mieru link can yield one node per port binding. The single-node
    // parser would discard a profile with multiple bindings.
    if (startsWith(link, "mierus://")) {
      std::vector<Proxy> parsed_nodes;
      explodeMierusNodes(link, parsed_nodes);
      if (parsed_nodes.empty()) {
        recordParserFailure(parse_set);
        writeLog(LOG_LEVEL_ERROR,
                 "NODE_PARSER_FAILED parser=legacy branch=direct reason=no_nodes");
        return -1;
      }
      for (auto &parsed_node : parsed_nodes) {
        parsed_node.GroupId = groupID;
        if (!custom_group.empty())
          parsed_node.Group = custom_group;
        allNodes.emplace_back(std::move(parsed_node));
      }
      return 0;
    }
    Proxy node;
    explode(link, node);
    if (node.Type == ProxyType::Unknown) {
      recordParserFailure(parse_set);
      writeLog(LOG_LEVEL_ERROR,
               "NODE_PARSER_FAILED parser=legacy branch=direct reason=no_nodes");
      return -1;
    }
    node.GroupId = groupID;
    if (!custom_group.empty())
      node.Group = custom_group;
    allNodes.emplace_back(std::move(node));
  }
  return 0;
}

namespace {

using NodeMatchers = std::vector<NodeMatcher>;

bool matchesAny(NodeMatchers &matchers, const Proxy &node) {
  return std::any_of(matchers.begin(), matchers.end(),
                     [&node](NodeMatcher &matcher) { return matcher.matches(node); });
}

NodeMatchers prepareTransforms(const RegexMatchConfigs &rules,
                               const extra_settings &ext,
                               CompiledRegexMode mode) {
  NodeMatchers matchers;
  matchers.reserve(rules.size());
  for (const auto &rule : rules) {
    if (ext.authorized && !rule.Script.empty())
      matchers.emplace_back("");
    else
      matchers.emplace_back(rule.Match, mode);
  }
  return matchers;
}

void nodeRenamePrepared(Proxy &node, const RegexMatchConfigs &rename_array,
                        NodeMatchers &prepared,
                        extra_settings &ext) {
  std::string &remark = node.Remark;
  if (rename_array.empty())
    return;
  const std::string original_remark = remark;
  std::string returned_remark;

  for (std::size_t index = 0; index < rename_array.size(); ++index) {
    const RegexMatchConfig &rule = rename_array[index];
    if (!rule.Script.empty() && ext.authorized) {
      script_safe_runner(
          ext.js_runtime, ext.js_context,
          [&](qjs::Context &ctx) {
            std::string script = rule.Script;
            if (startsWith(script, "path:"))
              script = fileGet(script.substr(5), true);
            try {
              ctx.eval(script);
              auto rename =
                  (std::function<std::string(const Proxy &)>)ctx.eval("rename");
              returned_remark = rename(node);
              if (!returned_remark.empty())
                remark = returned_remark;
            } catch (qjs::exception) {
              script_print_stack(ctx);
            }
          },
          effectiveSettings().scriptCleanContext);
      continue;
    }
    prepared[index].rename(node, rule.Replace);
  }
  if (remark.empty())
    remark = original_remark;
}

std::string addEmojiPrepared(const Proxy &node,
                             const RegexMatchConfigs &emoji_array,
                             NodeMatchers &prepared,
                             extra_settings &ext) {
  std::string ret;
  for (std::size_t index = 0; index < emoji_array.size(); ++index) {
    const RegexMatchConfig &rule = emoji_array[index];
    if (!rule.Script.empty() && ext.authorized) {
      std::string result;
      script_safe_runner(
          ext.js_runtime, ext.js_context,
          [&](qjs::Context &ctx) {
            std::string script = rule.Script;
            if (startsWith(script, "path:"))
              script = fileGet(script.substr(5), true);
            try {
              ctx.eval(script);
              auto getEmoji =
                  (std::function<std::string(const Proxy &)>)ctx.eval(
                      "getEmoji");
              ret = getEmoji(node);
              if (!ret.empty())
                result = ret + " " + node.Remark;
            } catch (qjs::exception) {
              script_print_stack(ctx);
            }
          },
          effectiveSettings().scriptCleanContext);
      if (!result.empty())
        return result;
      continue;
    }
    if (rule.Replace.empty())
      continue;
    if (!prepared[index].remarkPattern().empty() && prepared[index].matches(node))
      return rule.Replace + " " + node.Remark;
  }
  return node.Remark;
}

template <class Compare>
void stableSortCooperatively(std::vector<Proxy> &nodes, Compare compare,
                             ForceMaxCooperativeBatch &checkpoint) {
  constexpr std::size_t kSortChunk = 256;
  for (std::size_t begin = 0; begin < nodes.size(); begin += kSortChunk) {
    const std::size_t end = std::min(nodes.size(), begin + kSortChunk);
    std::stable_sort(nodes.begin() + static_cast<std::ptrdiff_t>(begin),
                     nodes.begin() + static_cast<std::ptrdiff_t>(end), compare);
    checkpoint.complete(end - begin);
  }
  for (std::size_t width = kSortChunk; width < nodes.size();) {
    const std::size_t step =
        width > nodes.size() - width ? nodes.size() : width * 2;
    for (std::size_t begin = 0; begin < nodes.size(); begin += step) {
      const std::size_t middle = std::min(nodes.size(), begin + width);
      const std::size_t end = std::min(nodes.size(), begin + step);
      if (middle != end) {
        std::inplace_merge(
            nodes.begin() + static_cast<std::ptrdiff_t>(begin),
            nodes.begin() + static_cast<std::ptrdiff_t>(middle),
            nodes.begin() + static_cast<std::ptrdiff_t>(end), compare);
      }
      checkpoint.complete(end - begin);
    }
    if (width > nodes.size() / 2)
      break;
    width *= 2;
  }
}

} // namespace

static void filterNodes(std::vector<Proxy> &nodes, const string_array &exclude_remarks,
                        const string_array &include_remarks, int groupID,
                        const std::string &custom_group) {
  const size_t input_count = nodes.size();
  size_t ignored_count = 0;
  int node_index = 0;
  NodeMatchers exclude_matchers(exclude_remarks.begin(), exclude_remarks.end());
  NodeMatchers include_matchers(include_remarks.begin(), include_remarks.end());
  ForceMaxCooperativeBatch checkpoint(
      effectiveSettings().resourceControlEffective == "force_max");
  auto write_iter = nodes.begin();
  for (auto iter = nodes.begin(); iter != nodes.end(); ++iter) {
    if (matchesAny(exclude_matchers, *iter) ||
        (!include_matchers.empty() && !matchesAny(include_matchers, *iter))) {
      ignored_count++;
      checkpoint.complete();
      continue;
    }

    iter->Id = node_index;
    iter->GroupId = groupID;
    if (!custom_group.empty())
      iter->Group = custom_group;
    ++node_index;
    if (write_iter != iter)
      *write_iter = std::move(*iter);
    ++write_iter;
    checkpoint.complete();
  }
  nodes.erase(write_iter, nodes.end());
  writeLog(LOG_LEVEL_VERBOSE,
           "NODE_FILTER_RESULT input_count=" + std::to_string(input_count) +
               " kept_count=" + std::to_string(nodes.size()) +
               " ignored_count=" + std::to_string(ignored_count));
  writeLog(LOG_LEVEL_VERBOSE, "过滤完成。");
}

static std::string removeEmoji(const std::string &remark) {
  size_t pos = 0;
  while (pos + 4 <= remark.size() && remark[pos] == static_cast<char>(0xf0) &&
         remark[pos + 1] == static_cast<char>(0x9f))
    pos += 4;
  return pos == remark.size() ? remark : remark.substr(pos);
}

void preprocessNodes(std::vector<Proxy> &nodes, extra_settings &ext) {
  if (nodes.empty() && !ext.sort_flag)
    return;
  auto prepared_renames = prepareTransforms(
      ext.rename_array, ext, CompiledRegexMode::Replace);
  auto prepared_emojis =
      ext.add_emoji
          ? prepareTransforms(ext.emoji_array, ext,
                                 CompiledRegexMode::Search)
          : NodeMatchers{};
  ForceMaxCooperativeBatch checkpoint(
      effectiveSettings().resourceControlEffective == "force_max");
  for (Proxy &x : nodes) {
    if (ext.remove_emoji)
      x.Remark = trim(removeEmoji(x.Remark));

    nodeRenamePrepared(x, ext.rename_array, prepared_renames, ext);

    if (ext.add_emoji)
      x.Remark = addEmojiPrepared(x, ext.emoji_array, prepared_emojis, ext);
    checkpoint.complete();
  }

  if (ext.sort_flag) {
    bool failed = true;
    if (ext.sort_script.size() && ext.authorized) {
      std::string script = ext.sort_script;
      if (startsWith(script, "path:"))
        script = fileGet(script.substr(5), false);
      script_safe_runner(
          ext.js_runtime, ext.js_context,
          [&](qjs::Context &ctx) {
            try {
              ctx.eval(script);
              auto compare =
                  (std::function<int(const Proxy &, const Proxy &)>)ctx.eval(
                      "compare");
              auto comparer = [&](const Proxy &a, const Proxy &b) {
                if (a.Type == ProxyType::Unknown)
                  return 1;
                if (b.Type == ProxyType::Unknown)
                  return 0;
                return compare(a, b);
              };
              std::stable_sort(nodes.begin(), nodes.end(), comparer);
              failed = false;
            } catch (qjs::exception) {
              script_print_stack(ctx);
            }
          },
          effectiveSettings().scriptCleanContext);
    }
    if (failed)
      stableSortCooperatively(
          nodes,
          [](const Proxy &a, const Proxy &b) { return a.Remark < b.Remark; },
          checkpoint);
  }
}
