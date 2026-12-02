#ifndef RULESET_OUTPUT_H_INCLUDED
#define RULESET_OUTPUT_H_INCLUDED

#include <string>
#include <vector>

struct RulesetTypeCatalogs {
  const std::vector<std::string> &clash;
  const std::vector<std::string> &surge;
  const std::vector<std::string> &quanx;
};

void appendRulesetOutput(std::string &output, std::string converted_content, int type,
                         const std::string &group, const RulesetTypeCatalogs &catalogs,
                         bool native_domains);
std::string finishRulesetOutput(std::string output, int type);

#endif // RULESET_OUTPUT_H_INCLUDED
