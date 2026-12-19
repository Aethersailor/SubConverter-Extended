#ifndef SUBCONVERTER_POLICY_INPUT_H
#define SUBCONVERTER_POLICY_INPUT_H

#include "handler/settings.h"
#include "policy/document.h"

namespace subscription {

struct ParsedSubRequest;
struct EffectiveSubPolicy;
struct PolicyResources;

std::string readLocalPolicy(const std::string &path, FetchContext context);

ExternalConfigLoadResult parseExternalPolicy(const std::string &content,
                                             const Settings &settings,
                                             ExternalConfig &config);

const PolicyTarget *policyTarget(const PolicyDocument &document, TargetKind kind);

std::string applyPolicyDocument(const PolicyDocument &document,
                                const Settings &settings, ParsedSubRequest &request,
                                EffectiveSubPolicy &policy, PolicyResources &resources);

} // namespace subscription

#endif
