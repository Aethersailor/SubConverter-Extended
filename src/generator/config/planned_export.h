#ifndef SUBCONVERTER_PLANNED_EXPORT_H
#define SUBCONVERTER_PLANNED_EXPORT_H

#include "generator/config/subexport.h"
#include "generator/config/export_plan.h"

// Conversion requests share the group plan used for source selection. The
// public proxyTo* overloads build a plan only for callers passing raw groups.
std::string generateSurgeConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &rulesets,
    const subscription::ExportPlan &group_plan, int surge_ver,
    extra_settings &ext, size_t max_output_bytes);

std::string generateLoonConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &rulesets,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes);

std::string generateMellowConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &rulesets,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes);

std::string generateQuanConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &rulesets,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes);

std::string generateQuanXConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &rulesets,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes);

std::string generateSingBoxConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &rulesets,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes);

std::string generateStashConfig(
    std::vector<Proxy> &nodes, const std::string &base_conf,
    std::vector<RulesetContent> &rulesets,
    const subscription::ExportPlan &group_plan, extra_settings &ext,
    size_t max_output_bytes);

#endif
