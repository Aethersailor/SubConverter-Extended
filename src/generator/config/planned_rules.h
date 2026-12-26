#ifndef SUBCONVERTER_PLANNED_RULES_H
#define SUBCONVERTER_PLANNED_RULES_H

#include "generator/config/ruleconvert.h"
#include "policy/outcome.h"
#include <iosfwd>

class ForceMaxCooperativeBatch;
bool hasRemainingRule(std::istream &stream, char delimiter,
                      ForceMaxCooperativeBatch &checkpoint);

// Optional diagnostics for the ordered input sources. The caller supplies
// one empty outcome per source. Legacy entry points pass nullptr.
void rulesetToClashPlanned(
    YAML::Node &base_rule, std::vector<RulesetContent> &rulesets,
    bool overwrite_original_rules, bool new_field_name, RuleConversionStats *stats,
    size_t max_output_bytes, subscription::RuleOutcomes *outcomes);

std::string renderClashScriptPlanned(
    YAML::Node &base_rule, std::vector<RulesetContent> &rulesets,
    const std::string &remote_path_prefix, bool script, bool overwrite_original_rules,
    bool clash_classical_ruleset, RuleConversionStats *stats,
    subscription::RuleOutcomes *outcomes);

bool rulesetToStashPlanned(
    YAML::Node &base_rule, const std::vector<RulesetContent> &rulesets,
    bool overwrite_original_rules, StashRuleConversionStats &stash_stats,
    RuleConversionStats *stats, std::string &error, size_t max_output_bytes,
    subscription::RuleOutcomes *outcomes);

void rulesetToSurgePlanned(
    INIReader &base_rule, std::vector<RulesetContent> &rulesets, int surge_ver,
    bool overwrite_original_rules, const std::string &remote_path_prefix,
    RuleConversionStats *stats, size_t max_output_bytes,
    subscription::RuleOutcomes *outcomes);

void rulesetToSingBoxPlanned(
    rapidjson::Document &base_rule, std::vector<RulesetContent> &rulesets,
    bool overwrite_original_rules, RuleConversionStats *stats, size_t max_output_bytes,
    subscription::RuleOutcomes *outcomes);

#endif
