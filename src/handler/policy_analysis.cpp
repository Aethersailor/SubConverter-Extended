#include "handler/policy_analysis.h"

#include <algorithm>
#include <array>
#include <atomic>
#include <iostream>
#include <set>
#include <string_view>
#include <utility>
#include <vector>

#ifdef _WIN32
#include <cstdio>
#include <fcntl.h>
#include <io.h>
#endif

#include <nlohmann/json.hpp>

#include "handler/legacy_policy.h"
#include "handler/policy_input.h"
#include "handler/settings_view.h"
#include "handler/subscription_route.h"
#include "policy/compatibility.h"
#include "policy/provider_filter.h"
#include "policy/rule_plan.h"
#include "policy/rule_projection.h"
#include "policy/source_plan.h"
#include "utils/defer.h"
#include "utils/force_max_memory.h"
#include "utils/network.h"
#include "utils/string.h"

namespace subscription {
namespace {

using Json = nlohmann::json;
constexpr size_t kDetailLimit = 128;
constexpr size_t kMaxSources = 32;

struct SourceSample {
  bool remote;
  std::string tag;
};

struct AnalysisInput {
  std::vector<std::string> documents;
  std::vector<SourceSample> sources;
  int surge_version = 3;
  bool list = false;
  bool expand = false;
};

struct AnalysisError {
  const char *code;
  int status = 400;
  int document = -1;
};

void check(bool valid) {
  if (!valid)
    throw AnalysisError{"invalid-request"};
}

void checkKeys(const Json &object, std::initializer_list<std::string_view> allowed) {
  check(object.is_object());
  for (auto it = object.begin(); it != object.end(); ++it)
    check(std::find(allowed.begin(), allowed.end(), it.key()) != allowed.end());
}

// The envelope is deliberately shallow. Limit container growth and reject
// repeated fields before the JSON decoder can silently overwrite them.
Json envelope(const std::string &body) {
  size_t events = 0;
  std::array<std::set<std::string>, 4> keys;
  using Event = Json::parse_event_t;
  check(body.find('\0') == std::string::npos);
  return Json::parse(body, [&](int depth, Event event, const Json &value) {
    check(depth >= 0 && static_cast<size_t>(depth) < keys.size() && ++events <= 512);
    if (event == Event::object_start)
      keys[depth].clear();
    if (event == Event::key)
      check(depth > 0 && keys[depth - 1].insert(value.get<std::string>()).second);
    return true;
  });
}

AnalysisInput readInput(const std::string &body, bool json) {
  AnalysisInput input;
  if (body.size() > kMaxAnalysisBytes)
    throw AnalysisError{"input-limit", 413};
  if (json) {
    const auto root = envelope(body);
    checkKeys(root, {"documents", "sources", "surge_version", "list", "expand"});
    const auto &docs = root.at("documents");
    check(docs.is_array() && !docs.empty() && docs.size() <= kMaxPolicyLayers);
    for (const auto &doc : docs) {
      check(doc.is_string());
      input.documents.push_back(doc.get<std::string>());
    }
    if (root.contains("surge_version")) {
      const auto &version = root.at("surge_version");
      check(version.is_number_unsigned() && version >= 1 && version <= 99);
      input.surge_version = version.get<int>();
    }
    input.expand = root.value("expand", false);
    input.list = root.value("list", false);
    if (root.contains("sources")) {
      const auto &samples = root.at("sources");
      check(samples.is_array() && !samples.empty() && samples.size() <= kMaxSources);
      for (const auto &item : samples) {
        checkKeys(item, {"type", "tag"});
        const auto &type = item.at("type");
        check(type == "node" || type == "remote");
        auto tag = item.value("tag", std::string{});
        if (item.contains("tag")) {
          check(!tag.empty() && tag.size() <= 64 &&
                tag.find_first_of(",|:/\\@?#=&%") == std::string::npos &&
                std::none_of(tag.begin(), tag.end(), [](unsigned char c) {
                  return c <= 0x20 || c == 0x7f;
                }));
        }
        input.sources.push_back({type == "remote", std::move(tag)});
      }
    }
  } else {
    input.documents.push_back(body);
  }
  if (input.sources.empty())
    input.sources.push_back({false, {}});
  return input;
}

std::shared_ptr<const PolicyDocument> compileDocuments(const AnalysisInput &input,
                                                       const Settings &settings) {
  PolicyReader reader;
  PolicyDocument document;
  for (size_t i = 0; i < input.documents.size(); ++i) {
    // Parents must be supplied in order. Never open extends, base or rule
    // locations, even if an identical URL is in the service fetch cache.
    const auto state = reader.read({}, input.documents[i], settings.maxAllowedRulesets,
                                   document);
    if (state == PolicyReadStatus::Invalid)
      throw AnalysisError{reader.error(), 400, static_cast<int>(i)};
    if (state == PolicyReadStatus::Complete) {
      if (i + 1 != input.documents.size())
        throw AnalysisError{"unexpected-parent", 400, static_cast<int>(i + 1)};
      return std::make_shared<const PolicyDocument>(std::move(document));
    }
  }
  throw AnalysisError{"parent-required", 400, static_cast<int>(input.documents.size())};
}

SourceCatalog sampleCatalog(const AnalysisInput &input) {
  SourceCatalog sources;
  sources.reserve(input.sources.size());
  for (const auto &sample : input.sources) {
    auto &source = sources.emplace_back();
    source.kind = sample.remote ? SourceKind::RemoteSubscription : SourceKind::Node;
    if (!sample.tag.empty()) {
      source.prefixed = std::make_unique<TaggedLink>();
      source.prefixed->tag = sample.tag;
      source.prefixed->has_tag = true;
    }
  }
  return sources;
}

// A missing tag may be supplied by a parsed subscription. A client-managed
// subscription, however, is selected solely by the tag in the source list.
enum class SourceMatch { None, NeedsParsedTag, Possible };

struct GroupMatch {
  SourceMatch sources = SourceMatch::None;
  size_t literals = 0;
  bool has_builtin = false;
};

std::vector<GroupMatch> matchGroupSources(const PolicyDocument &document,
                                          const std::vector<SourceSample> &sources) {
  std::vector<GroupMatch> matches;
  matches.reserve(document.groups.size());
  for (const auto &group : document.groups) {
    bool needs_tag = false;
    auto &match = matches.emplace_back();
    const auto may_match = [&](const ParsedSelector &selector) {
      if (selector.kind == SelectorKind::Literal) {
        ++match.literals;
        match.has_builtin |= selector.literalValue() == "DIRECT" ||
                             selector.literalValue() == "REJECT";
        return false;
      }
      if (!selector.isSource())
        return true;
      // Structured source-id is a single validated ordinal, never a range.
      if (selector.kind == SelectorKind::GroupId)
        return to_number<size_t>(selector.target, sources.size()) < sources.size();
      for (size_t i = 0; i < sources.size(); ++i) {
        if (sources[i].tag.empty()) {
          if (!sources[i].remote)
            return true;
          needs_tag = true;
        } else if (matchesRemoteSource(selector, static_cast<int>(i), sources[i].tag))
          return true;
      }
      return false;
    };
    const bool possible = std::any_of(group.members.begin(), group.members.end(), may_match);
    // Literal counts are needed only when no dynamic selector can match.
    match.sources = possible ? SourceMatch::Possible :
                    needs_tag ? SourceMatch::NeedsParsedTag : SourceMatch::None;
  }
  return matches;
}

PolicyIssue providerIssue(const GroupPlan &groups, const SourceDeliveryPlan &plan,
                          const std::vector<GroupMatch> &matches) {
  if (plan.remotes.empty())
    return {};
  const bool mihomo = plan.mode == RemoteSubscriptionMode::ClashProxyProvider;
  if (!mihomo && plan.mode != RemoteSubscriptionMode::StashProxyProvider)
    return {};
  std::vector<bool> used(plan.sources.size());
  for (const auto &entry : groups.entries()) {
    ProviderFilter filter(*entry.typed_members);
    for (const auto &remote : plan.remotes) {
      auto match = filter.add(static_cast<int>(remote.index),
                              plan.sources[remote.index].options().tag);
      if (match == ProviderFilter::Match::Incompatible)
        return {"incompatible-provider-filters", "", entry.input_index};
      if (match == ProviderFilter::Match::Selected)
        used[remote.index] = true;
    }
    if (mihomo && !filter.empty() && !filter.pattern())
      return {"incompatible-provider-filters", "", entry.input_index};
    const auto &match = matches[entry.input_index];
    if (mihomo && filter.empty() && !match.literals && match.sources != SourceMatch::Possible)
      return {"no-provider-match", "", entry.input_index};
  }
  if (!mihomo && std::any_of(plan.remotes.begin(), plan.remotes.end(),
                             [&](const auto &r) { return !used[r.index]; }))
    return {"unreferenced-provider"};
  return {};
}

Json analyzeTarget(const AnalysisInput &input,
                   const std::shared_ptr<const PolicyDocument> &document,
                   const std::vector<GroupMatch> &matches,
                   const TargetDescriptor &client, const Settings &settings) {
  ParsedSubRequest request;
  request.dialect = ConfigDialect::Policy;
  request.target_descriptor = &client;
  request.target = client.name;
  request.surge_version = input.surge_version;
  request.generate_node_list = input.list;
  request.expand_rulesets = input.expand;
  // Match the default of a conversion without an explicit insert query.
  // Inspect literal inserts and import markers without resolving their contents.
  request.enable_insert.define(settings.enableInsert);
  EffectiveSubPolicy policy;
  LegacyPolicyAdapter adapter{settings, request, policy};
  adapter.initialize();
  policy.document = document;
  PolicyResources resources;
  auto issue = applyPolicyDocument(*document, settings, request, policy, resources);
  adapter.finish();
  const auto context = policy.contextFor(request, settings);
  std::optional<TargetPlan> target;
  if (!issue.code)
    target.emplace(compileTargetPlan(context, settings, resources));
  size_t native = 0, mapped = 0, skipped = 0, adjusted = 0;
  Json details = Json::array();
  if (target && target->fullConfig()) {
    const auto &entries = target->groups.entries();
    const auto &changes = target->groups.adjustments();
    mapped = changes.mapped;
    native = entries.size() - mapped;
    skipped = changes.skipped;
    adjusted = changes.adjusted_probes;
    size_t next = 0;
    for (size_t i = 0; i < std::min(kDetailLimit, document->groups.size()); ++i) {
      const auto &group = document->groups[i];
      const auto *projection = next < entries.size() && entries[next].input_index == i
                                   ? &entries[next++].projection : nullptr;
      const auto capability = groupDecision(projection);
      details.push_back({{"index", i}, {"input_type", proxyGroupTypeName(group.config.Type)},
                         {"action", !projection ? "skipped" :
                            projection->action == GroupAction::Mapped ? "mapped" : "native"},
                         {"decision", decisionName(capability.decision)},
                         {"reason", capability.reason},
                         {"planned_type", projection ? Json(projection->type) : Json(nullptr)},
                         {"probe_adjusted", projection && projection->adjusted_probe}});
    }
  }

  Json rule_details = Json::array();
  size_t literal = 0, server = 0, client_rules = 0, omitted_no_resolve = 0;
  if (target && target->rules) {
    for (size_t i = 0; i < target->rules->entries.size(); ++i) {
      const auto &rule = target->rules->entries[i];
      const bool omitted = omitsNoResolve(client.kind, rule);
      if (omitted)
        ++omitted_no_resolve;
      if (i < kDetailLimit) {
        rule_details.push_back({{"index", i}, {"kind", ruleKind(rule)},
                                {"acquisition", ruleAcquisition(rule)},
                                {"decision", decisionName(ruleDecision(rule).decision)}});
        if (omitted)
          rule_details.back()["omitted_options"] = Json::array({"no-resolve"});
      }
      if (rule.isInline())
        ++literal;
      else if (rule.delivery != RulesetDelivery::ServerFetched)
        ++client_rules;
      else
        ++server;
      if (!issue.code && !rule.isInline() && !isLink(rule.source) &&
          requiresLocalExpansion(rule.type(), target->rules->mode)) {
        issue.code = "local-rule-requires-expand";
        issue.rule_index = i;
      }
    }
  }
  const auto remote_inputs = static_cast<size_t>(
      std::count_if(input.sources.begin(), input.sources.end(),
                    [](const auto &sample) { return sample.remote; }));
  size_t remote = 0, local = 0;
  const char *delivery = "not-planned";
  std::string reason;
  if (!issue.code) {
    const auto plan = target->compileSources(sampleCatalog(input));
    remote = plan.remotes.size();
    local = plan.sources.size() - remote;
    delivery = remoteSubscriptionModeName(remote ? plan.mode :
                                         RemoteSubscriptionMode::ServerSideParse);
    if (remote_inputs > remote)
      reason = plan.reason;
    if (remote_inputs > remote && target->compatibility.deny_subscription_fetch)
      issue.code = "subscription-fetch-denied";
    else
      issue = providerIssue(target->groups, plan, matches);
  }

  bool empty_warning = false;
  if (!issue.code && target->fullConfig()) {
    for (const auto &entry : target->groups.entries()) {
      const auto &match = matches[entry.input_index];
      if (match.sources == SourceMatch::Possible ||
          (match.sources == SourceMatch::NeedsParsedTag && remote_inputs > remote))
        continue;
      // Without a dynamic match, a single builtin or the empty fallback
      // becomes a proxy on Surge/Surfboard. A later rejection takes priority
      // over an earlier group that only needs a warning.
      const bool empty = !match.literals;
      const bool loses_probe = collapsesBuiltinProbe(client.kind, entry.projection) &&
                               (empty || (match.literals == 1 && match.has_builtin));
      if (!empty && !loses_probe)
        continue;
      const bool blocked = (empty && target->compatibility.reject_empty_groups) ||
                           (loses_probe && target->compatibility.reject_approximate);
      if (!issue.code || blocked) {
        issue.code = empty ? "no-source-match" : "probe-loss";
        issue.group_index = entry.input_index;
        empty_warning = !blocked;
      }
      if (blocked)
        break;
    }
  }
  if (issue.code && issue.group_index && *issue.group_index < details.size()) {
    auto &detail = details[*issue.group_index];
    detail["reason"] = issue.code;
    detail["decision"] = decisionName(empty_warning ? Decision::Approximate
                                                    : Decision::Unsupported);
  }
  const char *status = issue.code && !empty_warning ? "blocked" :
      !context.fullConfig() ? "nodes-only" :
      (empty_warning || mapped || skipped || adjusted || omitted_no_resolve ||
       !reason.empty()) ? "warning" : "ready";
  Json row{{"name", client.name}, {"label", client.label},
          {"status", status}, {"reason", issue.code ? issue.code : ""},
          {"parser", nodeParserModeName(client.parserMode())},
          {"delivery", delivery}, {"fallback", reason},
          {"remote_sources", remote}, {"local_sources", local},
          {"groups", {{"native", native}, {"mapped", mapped}, {"skipped", skipped},
                      {"adjusted_probes", adjusted}}},
          {"group_details", std::move(details)},
          {"rule_details", std::move(rule_details)},
          {"rules", {{"inline", literal}, {"client", client_rules}, {"server", server},
                     {"omitted_no_resolve", omitted_no_resolve}}}};
  if (issue.group_index)
    row.emplace("group_index", issue.group_index.value());
  if (issue.rule_index)
    row.emplace("rule_index", issue.rule_index.value());
  return row;
}

std::string failure(const AnalysisError &error, int &status) {
  status = error.status;
  Json result{{"ok", false}, {"error", error.code}};
  if (error.document >= 0)
    result["document"] = error.document;
  return result.dump();
}

std::string analyze(const std::string &body, bool envelope, const Settings &settings,
                    int &status, const RequestContext *context = nullptr) try {
  const auto input = readInput(body, envelope);
  const auto document = compileDocuments(input, settings);
  const auto matches = matchGroupSources(*document, input.sources);
  Json targets = Json::array();
  for (const auto &client : targetDescriptors()) {
    if (context && context->cancellationToken().isCancellationRequested())
      throw AnalysisError{"busy", 503};
    targets.push_back(analyzeTarget(input, document, matches, client, settings));
  }
  status = 200;
  return Json{{"ok", true}, {"schema", "sce/v1"}, {"static_only", true},
              {"group_count", document->groups.size()}, {"rule_count", document->rules.size()},
              {"override_layers", document->override_layers},
              {"prepended_rules", document->prepended_rules},
              {"detail_limit", kDetailLimit}, {"targets", std::move(targets)}}.dump();
} catch (const AnalysisError &error) {
  return failure(error, status);
} catch (const Json::exception &) {
  return failure({"invalid-request"}, status);
} catch (const std::bad_alloc &) {
  return failure({"busy", 503}, status);
} catch (const std::exception &) {
  // Parser exception messages may contain private configuration fragments.
  return failure({"invalid-policy"}, status);
}

} // namespace

std::string analyzePolicy(Request &request, Response &response) {
  response.headers["Cache-Control"] = "private, no-store";
  response.headers["X-Content-Type-Options"] = "nosniff";
  response.headers["X-Robots-Tag"] = "noindex, nofollow";
  const auto content_type = request.headers.find("Content-Type");
  const std::string media = content_type == request.headers.end() ? "" :
      toLower(trim(content_type->second.substr(0, content_type->second.find(';'))));
  if (media != "application/json" && media != "application/yaml" && media != "text/yaml")
    return failure({"unsupported-media-type", 415}, response.status_code);
  if (!request.argument.empty())
    return failure({"invalid-request"}, response.status_code);
  if (request.postdata.size() > kMaxAnalysisBytes)
    return failure({"input-limit", 413}, response.status_code);

  // Bound the combined input of concurrent projections. A small document
  // still needs space for the target matrix, but should not take a full
  // document slot. In force_max also reserve space in the shared ledger.
  constexpr size_t capacity = 2 * kMaxAnalysisBytes;
  const auto charge = std::max<size_t>(128 * 1024, request.postdata.size());
  static std::atomic<size_t> active_bytes{0};
  const auto prior = active_bytes.fetch_add(charge);
  defer(active_bytes.fetch_sub(charge);)
  force_max_memory::Lease working;
  if (prior > capacity - charge || !working.acquire(16 * charge)) {
    response.headers["Retry-After"] = "1";
    return failure({"busy", 503}, response.status_code);
  }
  return analyze(request.postdata, media == "application/json", effectiveSettings(),
                 response.status_code, request.context.get());
}

int analyzePolicyStdin(bool json) {
#ifdef _WIN32
  // Count the bytes as supplied. Text mode folds CRLF and treats Ctrl-Z
  // as EOF, which can hide a malformed suffix from the policy parser.
  if (_setmode(_fileno(stdin), _O_BINARY) == -1)
    return 2;
#endif
  std::string body;
  std::array<char, 8192> chunk;
  while (std::cin.read(chunk.data(), chunk.size()) || std::cin.gcount()) {
    if (static_cast<size_t>(std::cin.gcount()) > kMaxAnalysisBytes - body.size()) {
      std::cout << R"({"ok":false,"error":"input-limit"})" << '\n';
      return 2;
    }
    body.append(chunk.data(), static_cast<size_t>(std::cin.gcount()));
  }
  if (!std::cin.eof())
    return 2;
  int status = 0;
  std::cout << analyze(body, json, global, status) << '\n';
  return status == 200 && std::cout.good() ? 0 : 2;
}

} // namespace subscription
