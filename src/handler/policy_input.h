#ifndef SUBCONVERTER_POLICY_INPUT_H
#define SUBCONVERTER_POLICY_INPUT_H

#include "handler/settings.h"
#include "policy/document.h"

namespace subscription {

struct ParsedSubRequest;
struct EffectiveSubPolicy;
struct PolicyResources;

std::string readLocalPolicy(const std::string &path, FetchContext context);

ExternalConfigLoadResult loadExternalPolicy(const std::string &path, FetchContext context,
                                           const Settings &settings, ExternalConfig &config);

struct PolicyIssue {
  const char *code = nullptr;
  const char *message = "";
  std::optional<size_t> group_index = std::nullopt;
  std::optional<size_t> rule_index = std::nullopt;
};

PolicyIssue applyPolicyDocument(const PolicyDocument &document,
                                const Settings &settings, ParsedSubRequest &request,
                                EffectiveSubPolicy &policy, PolicyResources &resources);

} // namespace subscription

#endif
