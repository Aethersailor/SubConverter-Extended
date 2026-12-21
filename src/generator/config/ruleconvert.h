#ifndef RULECONVERT_H_INCLUDED
#define RULECONVERT_H_INCLUDED

#include <string>
#include <vector>
#include <future>
#include <cstdint>
#include <cstddef>
#include <memory>
#include <limits>
#include <stdexcept>

#include <yaml-cpp/yaml.h>
#include <rapidjson/document.h>

#include "config/ruleset.h"
#include "utils/ini_reader/ini_reader.h"

enum class RulesetDelivery
{
    ServerFetched,
    NativeStashProvider,
    ClashProvider
};

enum class RulesetRefreshMode
{
    FetchAll,
    PreferNativeStashProviders,
    PreferClashProviders,
    PreferClashClassicalProviders
};

struct RulesetContent
{
    std::string rule_group;
    std::string rule_path;
    std::string rule_path_typed;
    ruleset_type rule_type = RULESET_SURGE;
    std::shared_future<std::string> rule_content;
    int update_interval = 0;
    RulesetOptions options;
    RulesetDelivery delivery = RulesetDelivery::ServerFetched;
    // force_max resolves every dependency before generation. Legacy callers
    // keep rule_content so compat/adaptive retain their established path.
    std::shared_ptr<const std::string> resolved_content;
};

struct RulesetTargetCapabilities
{
    bool domain_regex = true;
    bool ipv6 = true;
    bool native_domains = false;
};

std::string convertRulesetSource(const RulesetContent &source, const std::string &content,
                                 size_t max_output_bytes, RulesetTargetCapabilities target = {});

struct RuleConversionStats
{
    uint64_t rules = 0;
    void add(uint64_t count = 1)
    {
        rules = count > UINT64_MAX - rules ? UINT64_MAX : rules + count;
    }
};

class RulesetConversionError : public std::runtime_error
{
public:
    RulesetConversionError(const RulesetContent &source, const char *reason)
        : std::runtime_error("[" + source.rule_group + "] " + reason) {}
};

struct StashRuleConversionStats
{
    size_t input_sources = 0;
    size_t inline_sources = 0;
    size_t expanded_sources = 0;
    size_t providerized_sources = 0;
    size_t final_provider_count = 0;
    size_t emitted_rules = 0;
    size_t provider_references = 0;
    size_t unsupported_sources = 0;
};

std::string convertRuleset(const std::string &content, int type);
std::string materializeRulesetContent(const RulesetContent &content);
size_t rulesetConversionCacheMaxEntries();
size_t rulesetConversionCacheMaxBytes();
void clearRulesetConversionCache();
void configureRulesetConversionCache(size_t max_entries,
                                     size_t max_bytes);
void setRulesetConversionCacheGrowthFrozen(bool frozen) noexcept;
std::string appendClashRuleTarget(const std::string &rule, const std::string &target, bool no_resolve_only = false);
void rulesetToClash(YAML::Node &base_rule, std::vector<RulesetContent> &ruleset_content_array,
                    bool overwrite_original_rules, bool new_field_name, RuleConversionStats *stats = nullptr,
                    size_t max_output_bytes = std::numeric_limits<size_t>::max());
std::string rulesetToClashStr(YAML::Node &base_rule, std::vector<RulesetContent> &ruleset_content_array,
                              bool overwrite_original_rules, bool new_field_name, RuleConversionStats *stats = nullptr,
                              size_t max_output_bytes = std::numeric_limits<size_t>::max());
bool rulesetToStash(YAML::Node &base_rule,
                    const std::vector<RulesetContent> &ruleset_content_array,
                    bool overwrite_original_rules,
                    StashRuleConversionStats &stash_stats,
                    RuleConversionStats *stats,
                    std::string &error, size_t max_output_bytes = std::numeric_limits<size_t>::max());
void rulesetToSurge(INIReader &base_rule, std::vector<RulesetContent> &ruleset_content_array,
                    int surge_ver, bool overwrite_original_rules, const std::string &remote_path_prefix,
                    RuleConversionStats *stats = nullptr, size_t max_output_bytes = std::numeric_limits<size_t>::max());
void rulesetToSingBox(rapidjson::Document &base_rule, std::vector<RulesetContent> &ruleset_content_array,
                      bool overwrite_original_rules, RuleConversionStats *stats = nullptr,
                      size_t max_output_bytes = std::numeric_limits<size_t>::max());

#endif // RULECONVERT_H_INCLUDED
