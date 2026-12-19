#include "node_transform.h"

#include <algorithm>
#include <functional>

#include "generator/config/node_matcher.h"
#include "generator/config/nodemanip.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "script/script_quickjs.h"
#include "utils/file.h"
#include "utils/force_max_cooperation.h"
#include "utils/string.h"

namespace subscription {
namespace {

using NodeMatchers = std::vector<NodeMatcher>;

NodeMatchers prepareTransforms(const RegexMatchConfigs &rules,
                               const NodeOptions &options,
                               CompiledRegexMode mode) {
  NodeMatchers matchers;
  matchers.reserve(rules.size());
  for (const auto &rule : rules) {
    if (options.authorized && !rule.Script.empty())
      matchers.emplace_back("");
    else
      matchers.emplace_back(rule.Match, mode);
  }
  return matchers;
}

void nodeRenamePrepared(Proxy &node, NodeMatchers &prepared,
                        const NodeOptions &options, const TransformRuntime &runtime) {
  const auto &rename_array = options.rename_array;
  std::string &remark = node.Remark;
  if (rename_array.empty())
    return;
  const std::string original_remark = remark;
  std::string returned_remark;

  for (std::size_t index = 0; index < rename_array.size(); ++index) {
    const RegexMatchConfig &rule = rename_array[index];
    if (!rule.Script.empty() && options.authorized) {
      script_safe_runner(
          runtime.js_runtime, runtime.js_context,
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
          runtime.clean_context);
      continue;
    }
    prepared[index].rename(node, rule.Replace);
  }
  if (remark.empty())
    remark = original_remark;
}

std::string addEmojiPrepared(const Proxy &node, NodeMatchers &prepared,
                             const NodeOptions &options, const TransformRuntime &runtime) {
  const auto &emoji_array = options.emoji_array;
  std::string ret;
  for (std::size_t index = 0; index < emoji_array.size(); ++index) {
    const RegexMatchConfig &rule = emoji_array[index];
    if (!rule.Script.empty() && options.authorized) {
      std::string result;
      script_safe_runner(
          runtime.js_runtime, runtime.js_context,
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
          runtime.clean_context);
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

std::string removeEmoji(const std::string &remark) {
  size_t pos = 0;
  while (pos + 4 <= remark.size() && remark[pos] == static_cast<char>(0xf0) &&
         remark[pos + 1] == static_cast<char>(0x9f))
    pos += 4;
  return pos == remark.size() ? remark : remark.substr(pos);
}

void preprocess(std::vector<Proxy> &nodes, const NodeOptions &options,
                TransformRuntime runtime) {
  if (nodes.empty() && !options.sort_flag)
    return;
  auto prepared_renames = prepareTransforms(
      options.rename_array, options, CompiledRegexMode::Replace);
  auto prepared_emojis =
      options.add_emoji
          ? prepareTransforms(options.emoji_array, options,
                                 CompiledRegexMode::Search)
          : NodeMatchers{};
  ForceMaxCooperativeBatch checkpoint(runtime.force_max);
  for (Proxy &x : nodes) {
    if (options.remove_emoji)
      x.Remark = trim(removeEmoji(x.Remark));

    nodeRenamePrepared(x, prepared_renames, options, runtime);

    if (options.add_emoji)
      x.Remark = addEmojiPrepared(x, prepared_emojis, options, runtime);
    checkpoint.complete();
  }

  if (options.sort_flag) {
    bool failed = true;
    if (options.sort_script.size() && options.authorized) {
      std::string script = options.sort_script;
      if (startsWith(script, "path:"))
        script = fileGet(script.substr(5), false);
      script_safe_runner(
          runtime.js_runtime, runtime.js_context,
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
          runtime.clean_context);
    }
    if (failed)
      stableSortCooperatively(
          nodes,
          [](const Proxy &a, const Proxy &b) { return a.Remark < b.Remark; },
          checkpoint);
  }
}

} // namespace

void applyNodeTransforms(std::vector<Proxy> &nodes, const NodeTransformPlan &plan,
                         TransformRuntime runtime) {
  // Preserve the historical order: filter sees the original group. Rename
  // and emoji rules see the request override, then sorting sees final names.
  std::string filterScript = plan.filter_script;
  if (!filterScript.empty()) {
    if (startsWith(filterScript, "path:"))
      filterScript = fileGet(filterScript.substr(5), false);
    script_safe_runner(
        runtime.js_runtime, runtime.js_context,
        [&](qjs::Context &ctx) {
          try {
            ctx.eval(filterScript);
            auto filter =
                (std::function<bool(const Proxy &)>)ctx.eval("filter");
            nodes.erase(std::remove_if(nodes.begin(), nodes.end(), filter),
                        nodes.end());
          } catch (const qjs::exception &) {
            script_print_stack(ctx);
          }
        },
        runtime.clean_context);
  }

  if (!plan.group.empty())
    for (Proxy &node : nodes)
      node.Group = plan.group;

  preprocess(nodes, plan.nodes, runtime);
}

} // namespace subscription

// The public entry point only handles naming and sorting. Its callers may
// have already filtered and assigned groups themselves.
void preprocessNodes(std::vector<Proxy> &nodes, extra_settings &ext) {
  if (nodes.empty() && !ext.sort_flag)
    return;
  const auto &settings = effectiveSettings();
  subscription::preprocess(nodes, subscription::bindNodeOptions(ext),
                           {ext.js_runtime, ext.js_context,
                            settings.scriptCleanContext,
                            settings.resourceControlEffective == "force_max"});
}
