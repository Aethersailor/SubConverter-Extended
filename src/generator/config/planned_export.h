#ifndef SUBCONVERTER_PLANNED_EXPORT_H
#define SUBCONVERTER_PLANNED_EXPORT_H

#include "generator/config/subexport.h"
#include "generator/config/export_plan.h"

std::string generateSingle(const std::vector<Proxy> &nodes, SingleLinkTypes types,
                           extra_settings &ext, size_t max_output_bytes,
                           const subscription::ExportPlan &plan);
std::string generateShadowrocket(const std::vector<Proxy> &nodes,
                                 extra_settings &ext, size_t max_output_bytes,
                                 const subscription::ExportPlan &plan);
std::string generateV2RayClient(std::vector<Proxy> &nodes, V2RayClientTarget target,
                                extra_settings &ext, size_t max_output_bytes,
                                const subscription::ExportPlan &plan);
std::string generateSSSub(std::string base_conf, std::vector<Proxy> &nodes,
                          extra_settings &ext, size_t max_output_bytes,
                          const subscription::ExportPlan &plan);
std::string generateSSD(std::vector<Proxy> &nodes, std::string &group,
                        std::string &userinfo, extra_settings &ext,
                        size_t max_output_bytes, const subscription::ExportPlan &plan);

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
