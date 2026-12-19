#ifndef SUBCONVERTER_CLASH_EXPORT_H
#define SUBCONVERTER_CLASH_EXPORT_H

#include "generator/config/subexport.h"

// Per-call settings and output count for structured policy requests. Keep
// the historical proxyToClash entry point and extra_settings layout intact.
struct ClashExport {
  int health_interval = 300;
  bool structured_matches = false;
  size_t emitted_nodes = 0;
};

std::string generateClashConfig(std::vector<Proxy> &nodes,
                                const std::string &base_conf,
                                std::vector<RulesetContent> &rulesets,
                                const ProxyGroupConfigs &groups, bool clashR,
                                extra_settings &ext, size_t max_output_bytes,
                                ClashExport &output);

#endif
