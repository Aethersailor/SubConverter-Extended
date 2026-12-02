#ifndef INTERFACES_H_INCLUDED
#define INTERFACES_H_INCLUDED

#include <string>
#include <map>
#include <inja.hpp>

#include "config/ruleset.h"
#include "generator/config/subexport.h"
#include "handler/fetch_context.h"
#include "server/webserver.h"

RulesetDelivery rulesetDelivery(RulesetRefreshMode mode, ruleset_type type,
                               const std::string &path, const RulesetOptions &options);
void refreshRulesets(RulesetConfigs &ruleset_list,
                     std::vector<RulesetContent> &rca,
                     FetchContext context = FetchContext::TrustedConfig,
                     RulesetRefreshMode mode = RulesetRefreshMode::FetchAll,
                     const std::vector<RulesetContent> *reusable_content =
                         nullptr);
bool readConf();
int simpleGenerator();
std::string convertRuleset(const std::string &content, int type);

std::string getProfile(RESPONSE_CALLBACK_ARGS);
std::string getRuleset(RESPONSE_CALLBACK_ARGS);

std::string subconverter(RESPONSE_CALLBACK_ARGS);
std::string subconverterTracked(RESPONSE_CALLBACK_ARGS);
void subconverterAsync(Request request, async_response_completion completion);
void subconverterTrackedAsync(Request request,
                              async_response_completion completion);

std::string template_webGet(inja::Arguments &args);

#endif // INTERFACES_H_INCLUDED
