#include "policy_explain.h"

#include "policy/compatibility.h"
#include "policy/document.h"
#include "policy/group_plan.h"
#include "policy/node_report.h"
#include "policy/outcome.h"
#include "policy/rule_plan.h"
#include "policy/target_plan.h"

namespace subscription {
namespace {

using Writer = rapidjson::Writer<BoundedOutputSink>;

const char *sourceKind(SourceKind kind) {
  switch (kind) {
  case SourceKind::RemoteSubscription: return "subscription";
  case SourceKind::LegacyHttpNode: return "http-proxy";
  case SourceKind::InlineSubscription: return "inline-subscription";
  case SourceKind::Import: return "import";
  case SourceKind::Unknown: return "unknown";
  // Legacy server-side parsing can discover a subscription at execution.
  // The catalog alone does not establish that this is an individual node.
  case SourceKind::Node: return "parser-input";
  }
  return "unknown";
}

const char *membership(const GroupOutcome &result) {
  if (!result.emitted)
    return "inactive";
  if (result.remote_references)
    return result.local_members ? "mixed" : "dynamic";
  return result.local_members ? "local" : "empty";
}

void writeNodeOption(Writer &writer, const char *name, const tribool &value,
                     const NodeOptionOutcome &result) {
  if (value.is_undef())
    return;
  writer.StartObject();
  writer.Key("name");
  writer.String(name);
  writer.Key("value");
  writer.Bool(value.get());
  writer.Key("applied");
  writer.Uint64(result.applied);
  writer.Key("fixed");
  writer.Uint64(result.fixed);
  writer.Key("unsupported");
  writer.Uint64(result.unsupported);
  writer.Key("http_specific");
  writer.Uint64(result.http_specific);
  writer.Key("true_count");
  writer.Uint64(result.true_count);
  writer.Key("false_count");
  writer.Uint64(result.false_count);
  writer.Key("no_boolean");
  writer.Uint64(result.no_boolean);
  writer.Key("provider_overrides");
  writer.Uint64(result.provider_overrides);
  writer.EndObject();
}

void writeDecision(Writer &writer, CapabilityDecision outcome) {
  writer.Key("decision");
  writer.String(decisionName(outcome.decision));
  writer.Key("reason");
  writer.String(outcome.reason);
}

void writeGroup(Writer &writer, size_t index, const PolicyGroup &input,
                const PlannedGroup *planned, const GroupOutcome &result,
                const TargetPlan &target) {
  writer.StartObject();
  writer.Key("index");
  writer.Uint64(index);
  writer.Key("input_type");
  writer.String(proxyGroupTypeName(input.config.Type));
  writer.Key("action");
  if (!target.fullConfig())
    writer.String("inactive");
  else if (!planned)
    writer.String("skipped");
  else
    writer.String(planned->projection.action == GroupAction::Mapped ? "mapped" : "native");
  if (target.fullConfig())
    writeDecision(writer, groupDecision(planned ? &planned->projection : nullptr, &result));
  writer.Key("planned_type");
  if (planned)
    writer.String(planned->projection.type);
  else
    writer.Null();
  writer.Key("emitted_type");
  if (!planned || !result.emitted)
    writer.Null();
  else if (result.form == GroupForm::Builtin)
    writer.String("builtin");
  else if (result.form == GroupForm::Static)
    writer.String("static");
  else
    writer.String(planned->projection.type);
  writer.Key("probe_adjusted");
  writer.Bool(planned && probeSettingsLost(planned->projection, result));
  writer.Key("selectors");
  writer.Uint64(input.members.size());
  writer.Key("local_members");
  writer.Uint64(result.local_members);
  writer.Key("remote_references");
  writer.Uint64(result.remote_references);
  writer.Key("membership");
  writer.String(membership(result));
  writer.Key("fallback");
  switch (result.fallback) {
  case GroupFallback::None: writer.String("none"); break;
  case GroupFallback::Direct: writer.String("direct"); break;
  case GroupFallback::Reject: writer.String("reject"); break;
  case GroupFallback::AllNodes: writer.String("all-nodes"); break;
  }
  writer.EndObject();
}

void writeRule(Writer &writer, size_t index, const PolicyRule &input,
               const PlannedRule *planned, const RuleOutcome &result) {
  writer.StartObject();
  writer.Key("index");
  writer.Uint64(index);
  writer.Key("kind");
  writer.String(ruleKind(input));
  writer.Key("acquisition");
  writer.String(planned ? ruleAcquisition(*planned) : "inactive");
  if (planned)
    writeDecision(writer, ruleDecision(*planned, &result));
  writer.Key("limited");
  writer.Bool(result.limited);
  writer.Key("filtered_count");
  writer.Uint64(result.filtered_count);
  if (result.option_omitted) {
    writer.Key("omitted_options");
    writer.StartArray();
    writer.String("no-resolve");
    writer.EndArray();
  }
  writer.Key("emitted");
  writer.StartArray();
  if (result.inline_rule)
    writer.String("inline");
  if (result.expanded)
    writer.String("expanded");
  if (result.direct)
    writer.String("direct");
  if (result.managed)
    writer.String("managed");
  writer.EndArray();
  writer.EndObject();
}

} // namespace

void writePolicyPlan(Writer &writer, const TargetPlan &target,
                     const PolicyOutcomes &outcomes) {
  const auto &policy = target.policy.spec;
  const auto &document = *policy.document;
  writer.StartObject();
  writer.Key("schema");
  writer.String("sce/v1");
  if (document.override_layers) {
    writer.Key("override_layers");
    writer.Uint64(document.override_layers);
    writer.Key("prepended_rules");
    writer.Uint64(document.prepended_rules);
  }
  writer.Key("sources");
  writer.StartArray();
  for (size_t index = 0; index < outcomes.sources.size(); ++index) {
    const auto &source = outcomes.sources[index];
    writer.StartObject();
    writer.Key("index");
    writer.Uint64(index);
    writer.Key("kind");
    writer.String(sourceKind(source.kind));
    writer.Key("decision");
    writer.String(decisionName(source.action == SourceAction::Client
                                   ? Decision::Native : Decision::ServerSide));
    writer.Key("delivery");
    switch (source.action) {
    case SourceAction::Parse: writer.String("parse"); break;
    case SourceAction::Client: writer.String("client"); break;
    case SourceAction::Import: writer.String("import"); break;
    }
    writer.EndObject();
  }
  writer.EndArray();

  writer.Key("node_count");
  writer.Uint64(outcomes.node_count);
  writer.Key("node_detail_limit");
  writer.Uint64(kNodeDetailLimit);
  writeNodeOutcomes(writer, outcomes.nodes, target.client.kind);
  const auto &nodes = target.transforms.nodes;
  if (target.client.mihomo() &&
      (!nodes.udp.is_undef() || !nodes.skip_cert_verify.is_undef() || !nodes.tfo.is_undef())) {
    writer.Key("node_options");
    writer.StartArray();
    writeNodeOption(writer, "udp", nodes.udp, outcomes.mihomo.udp);
    writeNodeOption(writer, "scv", nodes.skip_cert_verify, outcomes.mihomo.skip_cert_verify);
    writeNodeOption(writer, "tfo", nodes.tfo, outcomes.mihomo.tfo);
    writer.EndArray();
  }

  // A structured plan is an ordered subsequence of the original document.
  // Preserve the original positions even when a target skips a group.
  writer.Key("groups");
  writer.StartArray();
  const auto &entries = target.groups.entries();
  size_t next = 0;
  for (size_t index = 0; index < document.groups.size(); ++index) {
    const auto &input = document.groups[index];
    if (next < entries.size() && entries[next].input_index == index) {
      writeGroup(writer, index, input, &entries[next], outcomes.groups.at(index), target);
      ++next;
    } else {
      writeGroup(writer, index, input, nullptr, {}, target);
    }
  }
  writer.EndArray();

  writer.Key("rules");
  writer.StartArray();
  for (size_t index = 0; index < document.rules.size(); ++index) {
    const auto &input = document.rules[index];
    if (target.rules)
      writeRule(writer, index, input, &target.rules->entries.at(index),
                outcomes.rules.at(index));
    else
      writeRule(writer, index, input, nullptr, {});
  }
  writer.EndArray();
  writer.EndObject();
}

} // namespace subscription
