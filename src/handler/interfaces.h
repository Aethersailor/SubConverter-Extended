#ifndef INTERFACES_H_INCLUDED
#define INTERFACES_H_INCLUDED

#include <string>
#include <vector>
#include <inja.hpp>

#include "config/ruleset.h"
#include "generator/config/subexport.h"
#include "handler/fetch_context.h"
#include "policy/rule_plan.h"
#include "server/webserver.h"

void refreshRulesets(RulesetConfigs &ruleset_list,
                     std::vector<RulesetContent> &rca,
                     FetchContext context = FetchContext::TrustedConfig,
                     RulesetRefreshMode mode = RulesetRefreshMode::FetchAll,
                     const std::vector<RulesetContent> *reusable_content =
                         nullptr);
bool readConf();
int simpleGenerator();
int simplePolicyGenerator();
std::string convertRuleset(const std::string &content, int type);

std::string getRuleset(RESPONSE_CALLBACK_ARGS);

std::string subconverter(RESPONSE_CALLBACK_ARGS);
std::string subconverterTracked(RESPONSE_CALLBACK_ARGS);
void subconverterAsync(Request request, async_response_completion completion);
void subconverterTrackedAsync(Request request,
                              async_response_completion completion);

std::string template_webGet(inja::Arguments &args);

#endif // INTERFACES_H_INCLUDED
