#include <algorithm>
#include <charconv>
#include <cctype>
#include <cstdint>
#include <limits>
#include <optional>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>

#include "config/ruleset_comment.h"
#include "generator/config/planned_rules.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "parser/mihomo_bridge.h"
#include "policy/rule_projection.h"
#include "server/socket.h"
#include "utils/base64/base64.h"
#include "utils/bounded_output.h"
#include "utils/logger.h"
#include "utils/concurrent_lru_cache.h"
#include "utils/cooperative_cpu.h"
#include "utils/force_max_cooperation.h"
#include "utils/md5/md5_interface.h"
#include "utils/network.h"
#include "utils/regexp.h"
#include "utils/redact.h"
#include "utils/string.h"
#include "utils/rapidjson_extra.h"
#include "subexport.h"

/// rule type lists
#define basic_types "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "SRC-IP-CIDR", "GEOIP", "MATCH", "FINAL"
// 新增meta路由规则
//string_array ClashRuleTypes = {basic_types, "IP-CIDR6", "SRC-PORT", "DST-PORT", "PROCESS-NAME"};
string_array ClashRuleTypes = {basic_types, "IP-CIDR6", "SRC-PORT", "DST-PORT", "PROCESS-NAME", "DOMAIN-REGEX", "GEOSITE", "IP-SUFFIX", "IP-ASN", "SRC-GEOIP", "SRC-IP-ASN", "SRC-IP-SUFFIX", "IN-PORT", "IN-TYPE", "IN-USER", "IN-NAME", "PROCESS-PATH-REGEX", "PROCESS-PATH", "PROCESS-NAME-REGEX", "UID", "NETWORK", "DSCP", "SUB-RULE", "RULE-SET", "AND", "OR", "NOT"};
string_array Surge2RuleTypes = {basic_types, "IP-CIDR6", "USER-AGENT", "URL-REGEX", "PROCESS-NAME", "IN-PORT", "DEST-PORT", "SRC-IP"};
string_array SurgeRuleTypes = {basic_types, "IP-CIDR6", "USER-AGENT", "URL-REGEX", "AND", "OR", "NOT", "PROCESS-NAME", "IN-PORT", "DEST-PORT", "SRC-IP"};
string_array QuanXRuleTypes = {basic_types, "USER-AGENT", "HOST", "HOST-SUFFIX", "HOST-KEYWORD"};
string_array SurfRuleTypes = {basic_types, "IP-CIDR6", "PROCESS-NAME", "IN-PORT", "DEST-PORT", "SRC-IP"};
string_array SingBoxRuleTypes = {basic_types, "IP-CIDR6", "IP-VERSION", "INBOUND", "PROTOCOL", "NETWORK", "GEOSITE", "SRC-GEOIP", "DOMAIN-REGEX", "PROCESS-NAME", "PROCESS-PATH", "PACKAGE-NAME", "PORT", "PORT-RANGE", "SRC-PORT", "SRC-PORT-RANGE", "USER", "USER-ID"};

static std::string convertRulesetUncached(const std::string &content, int type)
{
    /// Target: Surge type,pattern[,flag]
    /// Source: QuanX type,pattern[,group]
    ///         Clash payload:\n  - 'ipcidr/domain/classic(Surge-like)'

    std::string output, strLine;
    ForceMaxCooperativeBatch checkpoint(
        effectiveSettings().resourceControlEffective == "force_max", 128);

    if(type == RULESET_SURGE)
        return content;

    if(regFind(content, "^payload:\\r?\\n")) /// Clash
    {
        output = regReplace(regReplace(content, "payload:\\r?\\n", "", true), R"(\s?^\s*-\s+('|"?)(.*)\1$)", "\n$2", true);
        if(type == RULESET_CLASH_CLASSICAL) /// classical type
            return output;
        const char delimiter = getLineBreak(output);
        std::istringstream ss(std::move(output));
        output.clear();
        string_size pos, lineSize;
        while(getline(ss, strLine, delimiter))
        {
            strLine = trim(strLine);
            lineSize = strLine.size();
            if(lineSize && strLine[lineSize - 1] == '\r') //remove line break
                strLine.erase(--lineSize);

            stripRulesetComment(strLine, true);

            if(!strLine.empty() && (strLine[0] != ';' && strLine[0] != '#' && !(lineSize >= 2 && strLine[0] == '/' && strLine[1] == '/')))
            {
                pos = strLine.find('/');
                if(pos != std::string::npos) /// ipcidr
                {
                    if(isIPv4(strLine.substr(0, pos)))
                        output += "IP-CIDR,";
                    else
                        output += "IP-CIDR6,";
                }
                else
                {
                    if(strLine[0] == '.' || (lineSize >= 2 && strLine[0] == '+' && strLine[1] == '.')) /// suffix
                    {
                        bool keyword_flag = false;
                        while(endsWith(strLine, ".*"))
                        {
                            keyword_flag = true;
                            strLine.erase(strLine.size() - 2);
                        }
                        output += "DOMAIN-";
                        if(keyword_flag)
                            output += "KEYWORD,";
                        else
                            output += "SUFFIX,";
                        strLine.erase(0, 2 - (strLine[0] == '.'));
                    }
                    else
                        output += "DOMAIN,";
                }
            }
            output += strLine;
            output += '\n';
            checkpoint.complete();
        }
        return output;
    }
    else /// QuanX
    {
        output = regReplace(regReplace(content, "^(?i:host)", "DOMAIN", true), "^(?i:ip6-cidr)", "IP-CIDR6", true); //translate type
        output = regReplace(output, "^((?i:DOMAIN(?:-(?:SUFFIX|KEYWORD))?|IP-CIDR6?|USER-AGENT),)\\s*?(\\S*?)(?:,(?!no-resolve).*?)(,no-resolve)?$", "\\U$1\\E$2${3:-}", true); //remove group
        return output;
    }
}

namespace {

constexpr size_t kRulesetConversionCacheEntries = 256;
constexpr size_t kRulesetConversionCacheBytes = 16 * 1024 * 1024;
ConcurrentLruCache<std::string, std::string> ruleset_conversion_cache(
    kRulesetConversionCacheEntries, kRulesetConversionCacheBytes);

} // namespace

static std::string convertOtherRuleset(const std::string &content, int type)
{
    if(type == RULESET_SURGE)
        return content;

    const std::string key =
        getMD5(content) + ":" + std::to_string(type);
    return ruleset_conversion_cache.getOrCompute(
        key, true, [&] { return convertRulesetUncached(content, type); },
        [](const std::string &value)
            -> ConcurrentLruCache<std::string, std::string>::CacheSize {
            return value.size();
        });
}

size_t rulesetConversionCacheMaxEntries()
{
    return ruleset_conversion_cache.maxEntries();
}

static const std::string &rulesetSourceText(const RulesetContent &content)
{
    if(content.resolved_content)
        return *content.resolved_content;
    return waitWithoutCpuPermit([&]() -> const std::string & { return content.rule_content.get(); });
}

std::string materializeRulesetContent(const RulesetContent &content)
{
    return rulesetSourceText(content);
}

namespace {

void appendClashDomain(BoundedOutputSink &output, std::string_view domain, bool allow_regex)
{
    const bool inclusive_suffix = domain.starts_with("+.");
    const bool subdomains_only = domain.starts_with('.');
    if(inclusive_suffix)
        domain.remove_prefix(2);
    else if(subdomains_only)
        domain.remove_prefix(1);

    constexpr std::string_view plain =
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-.";
    const auto literal = [plain](unsigned char ch) { return ch >= 0x80 || plain.find(ch) != plain.npos; };
    if(!subdomains_only && std::all_of(domain.begin(), domain.end(), literal)) {
        output.append(inclusive_suffix ? "DOMAIN-SUFFIX," : "DOMAIN,");
        output.append(domain);
        return;
    }
    if(!allow_regex)
        throw std::invalid_argument("This target cannot preserve the domain pattern's matching semantics.");

    // Mihomo's '*' matches one label, while a leading dot excludes the apex.
    std::string rule = "DOMAIN-REGEX,(?i)^";
    if(inclusive_suffix)
        rule += R"(([^.]+\.)*)";
    else if(subdomains_only)
        rule += R"(([^.]+\.)+)";
    for(unsigned char ch : domain)
    {
        if(ch == '*')
            rule += "[^.]+";
        else if(ch == '.')
            rule += R"(\.)";
        else if(ch >= 0x80 || plain.find(ch) != plain.npos)
            rule += static_cast<char>(ch);
        else
        {
            // Also escape CSV and YAML delimiters in literal labels.
            constexpr char hex[] = "0123456789abcdef";
            rule += R"(\x)";
            rule += hex[ch >> 4];
            rule += hex[ch & 15];
        }
    }
    rule += '$';
    output.append(rule);
}

bool isMrsSource(const RulesetContent &source, const std::string &content)
{
    const size_t path_end = source.rule_path.find_first_of("?#");
    const std::string_view path = std::string_view(source.rule_path).substr(0, path_end);
    return content.starts_with("\x28\xb5\x2f\xfd") ||
           (path.size() >= 4 && !path.starts_with("data:") &&
            toLower(std::string(path.substr(path.size() - 4))) == ".mrs");
}

bool yamlRulePayload(std::string_view text)
{
    while(!text.empty())
    {
        const auto first = text.find_first_not_of(" \t\r\n");
        if(first == text.npos)
            break;
        text.remove_prefix(first);
        if(!text.starts_with('#') && !text.starts_with(';') && !text.starts_with("//"))
        {
            if(text.starts_with('{') || text.starts_with("---") || text.starts_with("%YAML"))
                return true;
            const auto end = text.find_first_of("\r\n");
            const auto line = text.substr(0, end);
            const auto colon = line.find(':');
            return colon != line.npos && (colon + 1 == line.size() ||
                line[colon + 1] == ' ' || line[colon + 1] == '\t');
        }
        const auto end = text.find_first_of("\r\n");
        if(end == text.npos)
            break;
        text.remove_prefix(end + 1);
    }
    return false;
}

// Most published sets are one literal per line. Leave YAML features such
// as flow collections, escapes, anchors and folded scalars to yaml-cpp.
std::optional<std::vector<std::string_view>> simpleRulePayload(std::string_view text)
{
    std::vector<std::string_view> values;
    bool header = false;
    size_t indent = text.npos;
    while(!text.empty()) {
        const auto end = text.find_first_of("\r\n");
        auto line = text.substr(0, end);
        text = end == text.npos ? std::string_view{} : text.substr(end + 1);
        const auto first = line.find_first_not_of(' ');
        if(first == line.npos || line[first] == '#') continue;
        line = line.substr(first, line.find_last_not_of(" \t") - first + 1);
        if(!header) {
            if(line != "payload:" || first != 0) return std::nullopt;
            header = true;
            continue;
        }
        if(!line.starts_with("- ") || (indent != line.npos && first != indent)) return std::nullopt;
        indent = first;
        const auto start = line.find_first_not_of(' ', 1);
        if(start == line.npos) return std::nullopt;
        auto value = line.substr(start);
        if(value.front() == '\'' || value.front() == '"') {
            const char quote = value.front();
            if(value.size() < 2 || value.back() != quote) return std::nullopt;
            value = value.substr(1, value.size() - 2);
            if(value.find(quote) != value.npos ||
               (quote == '"' && value.find('\\') != value.npos)) return std::nullopt;
        } else {
            if(value == "-" || value.front() == '*' || value.ends_with(':') ||
               value.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-+.*:/") != value.npos ||
               value == "null" || value == "Null" || value == "NULL")
                return std::nullopt;
        }
        values.push_back(value);
    }
    if(!header || values.empty()) return std::nullopt;
    return values;
}

bool validClashDomain(std::string_view domain)
{
    if(domain.starts_with("+.")) domain.remove_prefix(2);
    else if(domain.starts_with('.')) domain.remove_prefix(1);
    if(domain.empty() || domain.front() == '.' || domain.back() == '.' ||
       domain.find("..") != domain.npos || domain.find('+') != domain.npos)
        return false;
    for(auto pos = domain.find('*'); pos != domain.npos; pos = domain.find('*', pos + 1))
        if((pos && domain[pos - 1] != '.') || (pos + 1 < domain.size() && domain[pos + 1] != '.'))
            return false;
    return true;
}

bool validRulePrefix(std::string_view entry, bool ipv6)
{
    const auto slash = entry.find('/');
    if(slash == entry.npos)
        return false;
    unsigned bits = 0;
    const auto end = entry.data() + entry.size();
    const auto parsed = std::from_chars(entry.data() + slash + 1, end, bits);
    unsigned char address[16];
    return parsed.ec == std::errc{} && parsed.ptr == end && bits <= (ipv6 ? 128u : 32u) &&
           inet_pton(ipv6 ? AF_INET6 : AF_INET, std::string(entry.substr(0, slash)).c_str(), address) == 1;
}

std::string convertTypedRuleset(ruleset_type type, const std::string &content, bool mrs,
                                size_t max_output_bytes, RulesetTargetCapabilities target)
{
    const bool ipcidr = type == RULESET_CLASH_IPCIDR;
    ForceMaxCooperativeBatch checkpoint(effectiveSettings().resourceControlEffective == "force_max", 128);
    BoundedOutputSink output(max_output_bytes);
    auto append = [&](std::string_view entry) {
        if(entry.empty() || entry.find_first_of("\r\n\0", 0, 3) != entry.npos)
            throw std::invalid_argument("A rule entry must contain one nonempty value.");
        if(ipcidr)
        {
            const bool ipv6 = entry.find(':') != entry.npos;
            if(!mrs && !validRulePrefix(entry, ipv6))
                throw std::invalid_argument("Invalid clash-ipcidr prefix.");
            if(ipv6 && !target.ipv6)
                throw std::invalid_argument("This target cannot represent an IPv6 prefix.");
            output.append(ipv6 ? "IP-CIDR6," : "IP-CIDR,");
            output.append(entry);
        }
        else
        {
            if(!mrs && !validClashDomain(entry))
                throw std::invalid_argument("Invalid clash-domain pattern.");
            if(target.native_domains)
                output.append(entry);
            else
                appendClashDomain(output, entry, target.domain_regex);
        }
        output.append('\n');
        checkpoint.complete();
    };
    std::string decoded;
    std::string_view text = content;
    if(mrs)
    {
#ifdef USE_MIHOMO_PARSER
        const auto behavior = ipcidr ? mihomo::MrsBehavior::IPCidr : mihomo::MrsBehavior::Domain;
        decoded = mihomo::decodeMrsRuleset(content, behavior, max_output_bytes,
                                           effectiveSettings().mrsWorkspaceBytes);
        text = decoded;
#else
        throw std::invalid_argument("MRS expansion requires the Mihomo bridge.");
#endif
    }
    else
    {
        if(text.starts_with("\xef\xbb\xbf"))
            text.remove_prefix(3);
        if(yamlRulePayload(text))
        {
            if(auto values = simpleRulePayload(text)) {
                for(const auto value : *values) append(value);
                return output.release();
            }
            try {
                const YAML::Node document = YAML::Load(content);
                const auto payload = document["payload"];
                if(!payload.IsSequence())
                    throw std::invalid_argument("Expected a YAML payload sequence.");
                for(const auto &item : payload) {
                    if(!item.IsScalar())
                        throw std::invalid_argument("Expected a scalar rule in the YAML payload.");
                    append(item.Scalar());
                }
            } catch(const YAML::Exception &) {
                throw std::invalid_argument("Invalid YAML ruleset payload.");
            }
            return output.release();
        }
    }
    while(!text.empty())
    {
        const auto end = text.find_first_of("\r\n");
        auto entry = text.substr(0, end);
        text = end == text.npos ? std::string_view{} : text.substr(end + 1);
        if(mrs) {
            if(!entry.empty()) append(entry);
            continue;
        }
        const auto first = entry.find_first_not_of(" \t");
        if(first == entry.npos) continue;
        entry = entry.substr(first, entry.find_last_not_of(" \t") - first + 1);
        if(entry.starts_with('#') || entry.starts_with(';') || entry.starts_with("//")) continue;
        if(entry.find("//") == entry.npos) {
            append(entry);
        } else {
            std::string value(entry);
            stripRulesetComment(value, true);
            if(!value.empty()) append(value);
        }
    }
    return output.release();
}

} // namespace

std::string convertRulesetSource(const RulesetContent &source, const std::string &content,
                                 size_t max_output_bytes, RulesetTargetCapabilities target)
{
    const bool mrs = isMrsSource(source, content);
    if(!mrs && (content.empty() || content.starts_with("[]")))
        return content;
    if(source.rule_type != RULESET_CLASH_IPCIDR && source.rule_type != RULESET_CLASH_DOMAIN) {
        if(mrs)
            throw RulesetConversionError(source, "MRS expansion requires a clash-domain or clash-ipcidr source.");
        return convertOtherRuleset(content, source.rule_type);
    }
    try {
        auto convert = [&] { return convertTypedRuleset(source.rule_type, content, mrs, max_output_bytes, target); };
        if(mrs || max_output_bytes != std::numeric_limits<size_t>::max())
            return convert();
        const auto key = getMD5(content) + ":" + std::to_string(source.rule_type) + ":" +
            std::to_string(target.domain_regex) + std::to_string(target.ipv6) + std::to_string(target.native_domains);
        return ruleset_conversion_cache.getOrCompute(key, true, convert,
            [](const std::string &value) -> ConcurrentLruCache<std::string, std::string>::CacheSize {
                return value.size();
            });
    } catch (const std::invalid_argument &error) {
        throw RulesetConversionError(source, error.what());
    }
}

std::string convertRuleset(const std::string &content, int type)
{
    RulesetContent source;
    source.rule_type = static_cast<ruleset_type>(type);
    return convertRulesetSource(source, content, std::numeric_limits<size_t>::max());
}

static std::string materializeInlineRuleset(const RulesetContent &source, size_t max_output_bytes,
                                           RulesetTargetCapabilities target = {})
{
    return convertRulesetSource(source, rulesetSourceText(source), max_output_bytes, target);
}

static bool prepareRuleLine(std::string &line)
{
    line = trimWhitespace(line, true, true);
    return !line.empty() && !line.starts_with(';') && !line.starts_with('#') && !line.starts_with("//");
}

// A trailing comment or blank line after the last slot is not rule loss.
// Only examine an already materialized stream when recording diagnostics.
bool hasRemainingRule(std::istream &stream, char delimiter,
                      ForceMaxCooperativeBatch &checkpoint)
{
    std::string line;
    while(getline(stream, line, delimiter))
    {
        checkpoint.complete();
        if(prepareRuleLine(line))
            return true;
    }
    return false;
}

size_t rulesetConversionCacheMaxBytes()
{
    return ruleset_conversion_cache.maxBytes();
}

void clearRulesetConversionCache() { ruleset_conversion_cache.clear(); }

void configureRulesetConversionCache(size_t max_entries,
                                     size_t max_bytes)
{
    ruleset_conversion_cache.setLimits(max_entries, max_bytes);
}

void setRulesetConversionCacheGrowthFrozen(bool frozen) noexcept
{
    try {
        ruleset_conversion_cache.setGrowthFrozen(frozen);
    } catch(...) {
    }
}

static bool isClashCommaPayloadRule(const std::string &rule_type)
{
    return rule_type == "AND" || rule_type == "OR" || rule_type == "NOT" ||
           rule_type == "SUB-RULE" || rule_type == "DOMAIN-REGEX" ||
           rule_type == "PROCESS-NAME-REGEX" || rule_type == "PROCESS-PATH-REGEX";
}

std::string appendClashRuleTarget(const std::string &rule, const std::string &target, bool no_resolve_only)
{
    std::string strLine = trimWhitespace(rule, true, true);
    std::string::size_type pos = strLine.find(',');
    std::string rule_type = toUpper(trimWhitespace(pos == std::string::npos ? strLine : strLine.substr(0, pos), true, true));

    if(rule_type == "FINAL" || rule_type == "MATCH")
        return "MATCH," + target;

    if(pos == std::string::npos || isClashCommaPayloadRule(rule_type))
        return strLine + "," + target;

    string_view_array temp;
    split(temp, strLine, ',');
    if(temp.size() < 2)
        return strLine + "," + target;

    std::string output = std::string(temp[0]) + "," + std::string(temp[1]) + "," + target;
    if(temp.size() > 2)
    {
        std::string option = trimWhitespace(std::string(temp[2]), true, true);
        if(!no_resolve_only || option == "no-resolve")
            output += "," + option;
    }
    return output;
}

static std::string transformRuleToCommon(string_view_array &fields, const std::string &input,
                                         const std::string &group, bool quantumult)
{
    if(!quantumult && (input.starts_with("AND") || input.starts_with("OR") || input.starts_with("NOT")))
        return input;
    fields.clear();
    split(fields, input, ',');
    std::string rule(fields.empty() ? std::string_view{} : fields.front());
    if(fields.size() > 1)
    {
        rule += ',';
        rule += fields[1];
    }
    rule += ',';
    rule += group;
    if(fields.size() > 2 && (!quantumult || fields[2] == "no-resolve"))
    {
        rule += ',';
        rule += fields[2];
    }
    return rule;
}

static void warnNoResolveIgnoredForTarget(
    const std::vector<RulesetContent> &ruleset_content_array,
    const std::string &target)
{
    ForceMaxCooperativeBatch checkpoint(
        effectiveSettings().resourceControlEffective == "force_max", 128);
    for(const RulesetContent &ruleset : ruleset_content_array)
    {
        checkpoint.complete();
        if(!ruleset.options.no_resolve)
            continue;
        writeLog(LOG_LEVEL_WARNING,
                 "规则集选项 no-resolve 不支持 " + target +
                     " 输出，已对策略组 '" + ruleset.rule_group +
                     "' 安全忽略。");
    }
}

namespace {

struct StashNativeRulesetContract
{
    std::string behavior;
    std::string format;
    std::string extension;
};

bool inferStashNativeRulesetContract(const RulesetContent &ruleset,
                                     StashNativeRulesetContract &contract)
{
    if(ruleset.delivery != RulesetDelivery::NativeStashProvider ||
       (!startsWith(ruleset.rule_path, "https://") &&
        !startsWith(ruleset.rule_path, "http://")))
        return false;

    const auto behavior = subscription::clashRulesetBehavior(ruleset.rule_type);
    if(!behavior)
        return false;
    contract.behavior = behavior;

    std::string path = ruleset.rule_path;
    const size_t query = path.find_first_of("?#");
    if(query != std::string::npos)
        path.erase(query);
    const std::string explicit_format = ruleset.options.stash_format;
    const size_t slash = path.find_last_of('/');
    const size_t dot = path.find_last_of('.');
    const std::string extension =
        dot == std::string::npos ||
                (slash != std::string::npos && dot < slash + 1)
            ? ""
            : toLower(path.substr(dot));
    if(explicit_format.empty() && extension.empty())
        return false;
    if(explicit_format == "mrs" ||
       (explicit_format.empty() && extension == ".mrs"))
    {
        if(contract.behavior == "classical")
            return false;
        contract.format = "mrs";
        contract.extension = ".mrs";
    }
    else if(explicit_format == "yaml" ||
            (explicit_format.empty() &&
             (extension == ".yaml" || extension == ".yml")))
    {
        contract.format = "yaml";
        contract.extension = ".yaml";
    }
    else if(explicit_format == "text")
    {
        contract.format = "text";
        contract.extension = ".txt";
    }
    else
        return false;
    return true;
}

std::string stashRulesetStem(const std::string &url)
{
    std::string path = url;
    const size_t query = path.find_first_of("?#");
    if(query != std::string::npos)
        path.erase(query);
    const size_t slash = path.find_last_of('/');
    std::string name = path.substr(slash == std::string::npos ? 0 : slash + 1);
    const size_t dot = name.find_last_of('.');
    if(dot != std::string::npos)
        name.erase(dot);

    std::string safe;
    safe.reserve(std::min<size_t>(name.size(), 48));
    bool last_separator = false;
    for(unsigned char ch : name)
    {
        if(safe.size() >= 48)
            break;
        if(std::isalnum(ch) || ch == '-' || ch == '_')
        {
            safe.push_back(static_cast<char>(ch));
            last_separator = false;
        }
        else if(!safe.empty() && !last_separator)
        {
            safe.push_back('_');
            last_separator = true;
        }
    }
    while(!safe.empty() && safe.back() == '_')
        safe.pop_back();
    return safe.empty() ? "SubConverter_Rule" : safe;
}

bool stashRulesetScalarIsSafe(const std::string &value)
{
    if(value.empty() || value != trimWhitespace(value, true, true))
        return false;
    return std::none_of(value.begin(), value.end(), [](unsigned char ch) {
        return ch < 0x20 || ch == 0x7f;
    });
}

bool stashRulesetGroupIsSafe(const std::string &value)
{
    return stashRulesetScalarIsSafe(value) &&
           value.find(',') == std::string::npos;
}

bool normalizeStashRule(const std::string &rule, const std::string &group,
                        const RulesetOptions &options, std::string &output)
{
    string_array fields = split(rule, ",");
    for(std::string &field : fields)
    {
        field = trimWhitespace(field, true, true);
        if(!stashRulesetScalarIsSafe(field))
            return false;
    }
    if(fields.empty())
        return false;
    const std::string type = toUpper(fields[0]);
    static const std::unordered_set<std::string> allowed_types = {
        "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
        "DOMAIN-REGEX", "GEOSITE", "IP-CIDR", "IP-CIDR6", "IP-ASN",
        "GEOIP", "PROCESS-NAME", "PROCESS-PATH", "USER-AGENT",
        "URL-REGEX", "NETWORK", "PROTOCOL", "DST-PORT", "MATCH",
        "FINAL"};
    if(allowed_types.find(type) == allowed_types.end())
        return false;

    const bool terminal_rule = type == "MATCH" || type == "FINAL";
    if((terminal_rule && fields.size() != 1) ||
       (!terminal_rule && (fields.size() < 2 || fields[1].empty())))
        return false;

    const bool supports_no_resolve =
        type == "GEOIP" || type == "IP-CIDR" || type == "IP-CIDR6" ||
        type == "IP-ASN";
    bool no_resolve = options.no_resolve && supports_no_resolve;
    bool explicit_no_resolve = false;
    bool no_track = false;
    for(size_t index = 2; index < fields.size(); ++index)
    {
        const std::string option = toLower(fields[index]);
        if(option == "no-resolve" && supports_no_resolve &&
           !explicit_no_resolve)
        {
            no_resolve = true;
            explicit_no_resolve = true;
        }
        else if(option == "no-track" && !no_track)
            no_track = true;
        else
            return false;
    }

    output = terminal_rule ? "MATCH," + group
                           : type + "," + fields[1] + "," + group;
    if(no_resolve)
        output += ",no-resolve";
    if(no_track)
        output += ",no-track";
    return true;
}

} // namespace

static void recordMaterializedRule(subscription::RuleOutcomes *outcomes, size_t index,
                                   const RulesetContent &source)
{
    if(!outcomes)
        return;
    // A downloaded payload can also start with "[]". Only an input literal
    // has no path, regardless of how the renderer interprets the payload.
    auto &outcome = outcomes->at(index);
    if(source.rule_path.empty())
        outcome.inline_rule = true;
    else
        outcome.expanded = true;
}

bool rulesetToStash(YAML::Node &base_rule,
                    const std::vector<RulesetContent> &ruleset_content_array,
                    bool overwrite_original_rules,
                    StashRuleConversionStats &stash_stats,
                    RuleConversionStats *stats,
                    std::string &error, size_t max_output_bytes)
{
    return rulesetToStashPlanned(base_rule, ruleset_content_array, overwrite_original_rules,
                                 stash_stats, stats, error, max_output_bytes, nullptr);
}

bool rulesetToStashPlanned(
    YAML::Node &base_rule, const std::vector<RulesetContent> &ruleset_content_array,
    bool overwrite_original_rules, StashRuleConversionStats &stash_stats,
    RuleConversionStats *stats, std::string &error, size_t max_output_bytes,
    subscription::RuleOutcomes *outcomes)
{
    stash_stats = StashRuleConversionStats{};
    stash_stats.input_sources = ruleset_content_array.size();
    error.clear();
    const size_t max_allowed_rules = effectiveSettings().maxAllowedRules;
    ForceMaxCooperativeBatch checkpoint(
        effectiveSettings().resourceControlEffective == "force_max", 128);

    auto fail = [&](const std::string &english, const std::string &chinese) {
        stash_stats.unsupported_sources++;
        error = "Invalid request: " + english + ".\n无效请求：" + chinese + "。";
        return false;
    };

    YAML::Node rules(YAML::NodeType::Sequence);
    YAML::Node terminal_rules(YAML::NodeType::Sequence);
    if(!overwrite_original_rules && base_rule["rules"].IsSequence())
    {
        bool terminal_seen = false;
        for(const YAML::Node &entry : base_rule["rules"])
        {
            checkpoint.complete();
            if(!entry.IsScalar())
                return fail("the selected Stash base contains a non-scalar rule",
                            "所选 Stash 基础模板包含非标量规则");
            const std::string value = trimWhitespace(
                entry.as<std::string>(), true, true);
            const size_t separator = value.find(',');
            const std::string type = toUpper(trimWhitespace(
                separator == std::string::npos ? value
                                               : value.substr(0, separator),
                true, true));
            if(type == "MATCH" || type == "FINAL")
                terminal_seen = true;
            (terminal_seen ? terminal_rules : rules).push_back(entry);
        }
    }
    YAML::Node providers = base_rule["rule-providers"].IsMap()
                               ? YAML::Clone(base_rule["rule-providers"])
                               : YAML::Node(YAML::NodeType::Map);
    rules.SetStyle(YAML::EmitterStyle::Block);
    providers.SetStyle(YAML::EmitterStyle::Block);
    if(max_allowed_rules &&
       rules.size() + terminal_rules.size() > max_allowed_rules)
        return fail("the selected Stash base exceeds max_allowed_rules",
                    "所选 Stash 基础模板超过 max_allowed_rules 限制");

    std::unordered_set<std::string> provider_names;
    std::unordered_set<std::string> provider_paths;
    if(base_rule["rule-providers"].IsDefined() &&
       !base_rule["rule-providers"].IsNull() &&
       !base_rule["rule-providers"].IsMap())
        return fail("the selected Stash base has an invalid rule-providers field",
                    "所选 Stash 基础模板的 rule-providers 字段无效");
    for(const auto &entry : providers)
    {
        checkpoint.complete();
        if(!entry.first.IsScalar() || !entry.second.IsMap())
            return fail("the selected Stash base contains an invalid rule-provider",
                        "所选 Stash 基础模板包含无效的 rule-provider");
        const std::string name = entry.first.as<std::string>();
        if(!provider_names.insert(toLower(name)).second)
            return fail("the selected Stash base contains duplicate rule-provider names",
                        "所选 Stash 基础模板包含重复的 rule-provider 名称");
        const YAML::Node path = entry.second["path"];
        if(path.IsDefined() && !path.IsNull())
        {
            if(!path.IsScalar() ||
               !provider_paths.insert(toLower(path.as<std::string>())).second)
                return fail("the selected Stash base contains conflicting rule-provider paths",
                            "所选 Stash 基础模板包含冲突的 rule-provider 路径");
        }
    }

    RuleConversionStats local_stats;
    for(size_t index = 0; index < ruleset_content_array.size(); ++index)
    {
        const auto &source = ruleset_content_array[index];
        checkpoint.complete();
        if(max_allowed_rules &&
           rules.size() + terminal_rules.size() >= max_allowed_rules)
            return fail("the final Stash rule count exceeds max_allowed_rules",
                        "最终 Stash 规则数量超过 max_allowed_rules 限制");

        if(source.delivery == RulesetDelivery::NativeStashProvider)
        {
            StashNativeRulesetContract contract;
            if(!inferStashNativeRulesetContract(source, contract) ||
               !stashRulesetScalarIsSafe(source.rule_path) ||
               !stashRulesetGroupIsSafe(source.rule_group))
                return fail("a Stash rule-provider source has an unsupported format or unsafe value",
                            "Stash rule-provider 来源的格式不受支持或包含不安全值");

            const std::string stem = stashRulesetStem(source.rule_path);
            std::string name = stem;
            size_t suffix = 2;
            while(provider_names.find(toLower(name)) != provider_names.end())
                name = stem + "_" + std::to_string(suffix++);
            const std::string path = "./rules/" + name + contract.extension;
            if(!provider_paths.insert(toLower(path)).second)
                return fail("generated Stash rule-provider paths conflict",
                            "生成的 Stash rule-provider 路径发生冲突");
            provider_names.insert(toLower(name));

            YAML::Node item;
            item.SetStyle(YAML::EmitterStyle::Block);
            item["behavior"] = contract.behavior;
            item["format"] = contract.format;
            item["url"] = source.rule_path;
            item["path"] = path;
            if(source.update_interval > 0)
                item["interval"] = source.update_interval;
            providers[name] = item;
            rules.push_back(buildClashRuleSetReference(
                name, source.rule_group, source.rule_type, source.options));
            stash_stats.providerized_sources++;
            stash_stats.provider_references++;
            stash_stats.emitted_rules++;
            local_stats.add();
            if(outcomes)
                outcomes->at(index).direct = true;
            continue;
        }

        std::string retrieved = materializeInlineRuleset(source, max_output_bytes);
        if(!stashRulesetGroupIsSafe(source.rule_group))
            return fail("a Stash ruleset policy name contains an unsafe value",
                        "Stash 规则集的策略名称包含不安全值");
        if(retrieved.empty())
            return fail("a Stash ruleset could not be fetched or was empty",
                        "Stash 规则集获取失败或内容为空");
        if(source.rule_path.empty())
            stash_stats.inline_sources++;
        else
        {
            stash_stats.expanded_sources++;
        }
        if(startsWith(retrieved, "[]"))
            retrieved.erase(0, 2);

        const char delimiter = getLineBreak(retrieved);
        std::istringstream stream(std::move(retrieved));
        std::string line;
        bool emitted_source_rule = false;
        while(getline(stream, line, delimiter))
        {
            checkpoint.complete();
            if(!prepareRuleLine(line))
                continue;
            std::string normalized;
            if(!normalizeStashRule(line, source.rule_group, source.options,
                                   normalized))
                return fail("a Stash ruleset contains an unsupported or invalid rule",
                            "Stash 规则集包含不受支持或无效的规则");
            if(max_allowed_rules &&
               rules.size() + terminal_rules.size() >= max_allowed_rules)
                return fail("the final Stash rule count exceeds max_allowed_rules",
                            "最终 Stash 规则数量超过 max_allowed_rules 限制");
            rules.push_back(normalized);
            stash_stats.emitted_rules++;
            local_stats.add();
            emitted_source_rule = true;
        }
        if(!emitted_source_rule)
            return fail("a Stash ruleset did not contain any supported rules",
                        "Stash 规则集不包含任何受支持的规则");
        recordMaterializedRule(outcomes, index, source);
    }

    for(const YAML::Node &entry : terminal_rules) {
        rules.push_back(entry);
        checkpoint.complete();
    }
    stash_stats.final_provider_count = providers.size();
    base_rule["rules"] = rules;
    base_rule["rule-providers"] = providers;
    if(stats)
        stats->add(local_stats.rules);
    return true;
}

template <typename Emit>
static RuleConversionStats forEachClashRule(const std::vector<RulesetContent> &sources,
                                            size_t max_output_bytes,
                                            ForceMaxCooperativeBatch &checkpoint,
                                            subscription::RuleOutcomes *outcomes, Emit emit)
{
    RuleConversionStats stats;
    const size_t max_allowed_rules = effectiveSettings().maxAllowedRules;
    for(size_t index = 0; index < sources.size(); ++index)
    {
        const auto &source = sources[index];
        checkpoint.complete();
        if(max_allowed_rules && stats.rules >= max_allowed_rules)
        {
            subscription::markRuleLimit(outcomes, index);
            break;
        }
        std::string content = materializeInlineRuleset(source, max_output_bytes);
        if(content.empty())
        {
            if(outcomes)
                outcomes->at(index).empty_source = true;
            writeLog(LOG_LEVEL_WARNING, "获取规则集失败或规则集为空：" + summarizeUrlForLog(source.rule_path) + "。");
            continue;
        }
        if(content.starts_with("[]"))
        {
            emit(appendClashRuleTarget(content.substr(2), source.rule_group));
            stats.add();
            recordMaterializedRule(outcomes, index, source);
            continue;
        }

        const auto before = stats.rules;
        const char delimiter = getLineBreak(content);
        std::istringstream stream(std::move(content));
        std::string line;
        while((!max_allowed_rules || stats.rules < max_allowed_rules) && getline(stream, line, delimiter))
        {
            checkpoint.complete();
            if(!prepareRuleLine(line))
                continue;
            if(std::none_of(ClashRuleTypes.begin(), ClashRuleTypes.end(),
                            [&](const std::string &type) { return line.starts_with(type); }))
            {
                if(outcomes)
                    ++outcomes->at(index).filtered_count;
                continue;
            }
            stripRulesetComment(line);
            auto rule = appendClashRuleTarget(line, source.rule_group);
            if(source.options.no_resolve)
                rule = appendClashIpCidrNoResolve(rule, source.rule_type, source.options);
            emit(std::move(rule));
            stats.add();
        }
        if(outcomes && max_allowed_rules && stats.rules >= max_allowed_rules &&
           hasRemainingRule(stream, delimiter, checkpoint))
            outcomes->at(index).limited = true;
        if(stats.rules != before)
            recordMaterializedRule(outcomes, index, source);
    }
    return stats;
}

void rulesetToClash(YAML::Node &base_rule, std::vector<RulesetContent> &ruleset_content_array,
                    bool overwrite_original_rules, bool new_field_name, RuleConversionStats *stats,
                    size_t max_output_bytes)
{
    rulesetToClashPlanned(base_rule, ruleset_content_array, overwrite_original_rules,
                          new_field_name, stats, max_output_bytes, nullptr);
}

void rulesetToClashPlanned(
    YAML::Node &base_rule, std::vector<RulesetContent> &ruleset_content_array,
    bool overwrite_original_rules, bool new_field_name, RuleConversionStats *stats,
    size_t max_output_bytes, subscription::RuleOutcomes *outcomes)
{
    ForceMaxCooperativeBatch checkpoint(
        effectiveSettings().resourceControlEffective == "force_max", 128);
    const std::string field_name = new_field_name ? "rules" : "Rule";
    YAML::Node rules;
    if(!overwrite_original_rules && base_rule[field_name].IsDefined())
        rules = base_rule[field_name];

    string_array allRules;
    const auto local_stats = forEachClashRule(ruleset_content_array, max_output_bytes, checkpoint, outcomes,
        [&](std::string rule) { allRules.emplace_back(std::move(rule)); });
    for(const std::string &rule : allRules)
    {
        rules.push_back(rule);
        checkpoint.complete();
    }

    base_rule[field_name] = rules;
    if(stats)
        stats->add(local_stats.rules);
}

std::string rulesetToClashStr(YAML::Node &base_rule, std::vector<RulesetContent> &ruleset_content_array,
                              bool overwrite_original_rules, bool new_field_name, RuleConversionStats *stats,
                              size_t max_output_bytes)
{
    ForceMaxCooperativeBatch checkpoint(
        effectiveSettings().resourceControlEffective == "force_max", 128);
    const std::string field_name = new_field_name ? "rules" : "Rule";
    std::string output_content = "\n" + field_name + ":\n";
    auto append = [&](const std::string &rule) {
        output_content += "  - ";
        output_content += rule;
        output_content += '\n';
    };

    if(!overwrite_original_rules && base_rule[field_name].IsDefined())
    {
        for(size_t i = 0; i < base_rule[field_name].size(); i++) {
            append(safe_as<std::string>(base_rule[field_name][i]));
            checkpoint.complete();
        }
    }
    base_rule.remove(field_name);

    const auto local_stats = forEachClashRule(ruleset_content_array, max_output_bytes, checkpoint, nullptr, append);
    if(stats)
        stats->add(local_stats.rules);
    return output_content;
}

static subscription::IniRulePath resolveIniRulePath(const subscription::IniRuleTarget &target,
                                                    const RulesetContent &source)
{
    using Path = subscription::IniRulePath;
    // Native QuanX links take precedence even when the path names a local file.
    if(target.nativeQuanX(source.rule_type) && isLink(source.rule_path))
        return Path::Link;
    if(fileExist(source.rule_path))
        return Path::Local;
    return isLink(source.rule_path) ? Path::Link : Path::Missing;
}

void rulesetToSurge(INIReader &base_rule, std::vector<RulesetContent> &ruleset_content_array,
                    int surge_ver, bool overwrite_original_rules, const std::string &remote_path_prefix,
                    RuleConversionStats *stats, size_t max_output_bytes)
{
    rulesetToSurgePlanned(base_rule, ruleset_content_array, surge_ver, overwrite_original_rules,
                          remote_path_prefix, stats, max_output_bytes, nullptr);
}

void rulesetToSurgePlanned(
    INIReader &base_rule, std::vector<RulesetContent> &ruleset_content_array, int surge_ver,
    bool overwrite_original_rules, const std::string &remote_path_prefix,
    RuleConversionStats *stats, size_t max_output_bytes, subscription::RuleOutcomes *outcomes)
{
    ForceMaxCooperativeBatch checkpoint(
        effectiveSettings().resourceControlEffective == "force_max", 128);
    RuleConversionStats local_stats;
    warnNoResolveIgnoredForTarget(ruleset_content_array, "非 Clash");
    string_array allRules;
    const size_t max_allowed_rules = effectiveSettings().maxAllowedRules;

    using Action = subscription::IniRuleAction;
    const auto target = subscription::iniRuleTarget(surge_ver);
    base_rule.set_current_section(target.section);
    if(overwrite_original_rules)
    {
        base_rule.erase_section();
        if(target.remote_section)
            base_rule.erase_section(target.remote_section);
    }

    const bool quantumult = target.quantumult();
    const auto &rule_types = quantumult ? QuanXRuleTypes :
                             target.kind == subscription::TargetKind::Surfboard ? SurfRuleTypes :
                             target.surge_rule_sets ? SurgeRuleTypes : Surge2RuleTypes;
    string_view_array temp;
    for(size_t index = 0; index < ruleset_content_array.size(); ++index)
    {
        const auto &x = ruleset_content_array[index];
        checkpoint.complete();
        if(max_allowed_rules && local_stats.rules >= max_allowed_rules)
        {
            subscription::markRuleLimit(outcomes, index);
            break;
        }
        const auto &rule_group = x.rule_group;
        const auto &rule_path = x.rule_path;
        const auto &rule_path_typed = x.rule_path_typed;
        std::string strLine;
        if(rule_path.empty())
        {
            strLine = rulesetSourceText(x).substr(2);
            if(strLine == "MATCH")
                strLine = "FINAL";
            strLine = transformRuleToCommon(temp, strLine, rule_group, quantumult);
            allRules.emplace_back(replaceAllDistinct(std::move(strLine), ",,", ","));
            local_stats.add();
            recordMaterializedRule(outcomes, index, x);
            continue;
        }

        const auto action = target.project(x.rule_type, resolveIniRulePath(target, x),
                                           !remote_path_prefix.empty());
        if(action == Action::Skip)
        {
            if(outcomes)
                outcomes->at(index).unsupported_format = true;
            continue;
        }
        if(action == Action::Direct || action == Action::Managed)
        {
            if(target.kind == subscription::TargetKind::QuanX)
            {
                if(action == Action::Direct)
                    strLine = rule_path + ", tag=" + rule_group + ", force-policy=" + rule_group + ", enabled=true";
                else
                    strLine = remote_path_prefix + "/getruleset?type=2&url=" + urlSafeBase64Encode(rule_path_typed) +
                              "&group=" + urlSafeBase64Encode(rule_group) + ", tag=" + rule_group + ", enabled=true";
            }
            else
            {
                if(target.surge_rule_sets)
                    strLine = "RULE-SET,";
                if(action == Action::Direct)
                    strLine += rule_path;
                else
                    strLine += remote_path_prefix + "/getruleset?type=1&url=" + urlSafeBase64Encode(rule_path_typed);
                strLine += "," + rule_group;
                if(target.surge_rule_sets && x.update_interval)
                    strLine += ",update-interval=" + std::to_string(x.update_interval);
            }
            if(target.remote_section)
                base_rule.set(target.remote_section, "{NONAME}", strLine);
            else
                allRules.emplace_back(std::move(strLine));
            local_stats.add();
            if(outcomes)
            {
                auto &outcome = outcomes->at(index);
                outcome.direct = action == Action::Direct;
                outcome.managed = action == Action::Managed;
            }
            continue;
        }

        std::string content = materializeInlineRuleset(x, max_output_bytes,
            {.domain_regex = false, .ipv6 = target.ipv6()});
        if(content.empty())
        {
            if(outcomes)
                outcomes->at(index).empty_source = true;
            writeLog(LOG_LEVEL_WARNING, "获取规则集失败或规则集为空：" + summarizeUrlForLog(x.rule_path) + "。");
            continue;
        }

        const auto before = local_stats.rules;
        const char delimiter = getLineBreak(content);
        std::istringstream stream(std::move(content));
        while((!max_allowed_rules || local_stats.rules < max_allowed_rules) && getline(stream, strLine, delimiter))
        {
            checkpoint.complete();
            if(!prepareRuleLine(strLine))
                continue;
            if(!target.ipv6() && strLine.starts_with("IP-CIDR6"))
            {
                if(outcomes)
                    ++outcomes->at(index).filtered_count;
                continue;
            }
            stripRulesetComment(strLine);
            if(target.surge_rule_sets && x.rule_type == RULESET_CLASH_CLASSICAL)
            {
                // Classical payloads carry no policy. Match exact types so that
                // DOMAIN-REGEX cannot pass as DOMAIN and lose embedded commas.
                const auto type = std::string_view(strLine).substr(0, strLine.find(','));
                if(std::find(rule_types.begin(), rule_types.end(), type) == rule_types.end())
                {
                    if(outcomes)
                        ++outcomes->at(index).filtered_count;
                    continue;
                }
                if(type == "AND" || type == "OR" || type == "NOT" || type == "URL-REGEX")
                {
                    allRules.emplace_back(strLine + "," + rule_group);
                    local_stats.add();
                    continue;
                }
            }
            else if(std::none_of(rule_types.begin(), rule_types.end(),
                                 [&](const std::string &type) { return strLine.starts_with(type); }))
            {
                if(outcomes)
                    ++outcomes->at(index).filtered_count;
                continue;
            }

            if(quantumult && strLine.starts_with("IP-CIDR6"))
                strLine.replace(0, 8, "IP6-CIDR");
            allRules.emplace_back(transformRuleToCommon(temp, strLine, rule_group, quantumult));
            local_stats.add();
        }
        if(outcomes && max_allowed_rules && local_stats.rules >= max_allowed_rules &&
           hasRemainingRule(stream, delimiter, checkpoint))
            outcomes->at(index).limited = true;
        if(local_stats.rules != before)
            recordMaterializedRule(outcomes, index, x);
    }

    for(std::string &x : allRules)
    {
        base_rule.set("{NONAME}", std::move(x));
        checkpoint.complete();
    }
    if(stats)
        stats->add(local_stats.rules);
}

namespace {

enum class SingBoxRuleValueKind { String, Integer, Boolean };

struct SingBoxRuleBucket {
    std::string field;
    SingBoxRuleValueKind kind = SingBoxRuleValueKind::String;
    bool match_rule_set_source = false;
    std::unordered_set<std::string> values;
    // Rehash preserves element addresses, so emission order needs no string copies.
    std::vector<const std::string *> ordered_values;
};

bool singBoxRuleSetCodeSafe(const std::string &value) {
    return !value.empty() &&
           regMatch(value, R"(^[a-z0-9][a-z0-9._@!+-]*$)");
}

std::string singBoxRuleSetTag(const std::string &family,
                              const std::string &value) {
    return family + "-" + value;
}

bool parseSingBoxRuleInteger(const std::string &value, uint32_t maximum,
                             uint32_t &parsed) {
    if (value.empty())
        return false;
    const char *begin = value.data();
    const char *end = begin + value.size();
    const auto result = std::from_chars(begin, end, parsed);
    return result.ec == std::errc{} && result.ptr == end &&
           parsed <= maximum;
}

bool appendSingBoxRule(std::vector<std::string_view> &args,
                       std::map<std::string, SingBoxRuleBucket> &buckets,
                       std::set<std::string> &geosite_codes,
                       std::set<std::string> &geoip_codes,
                       const std::string &rule, std::string &final,
                       const std::string &rule_group, size_t &generated,
                       size_t index, std::optional<size_t> &final_source) {
    args.clear();
    split(args, rule, ',');
    if (args.empty())
        return false;

    const std::string type = toUpper(trimWhitespace(std::string(args[0])));
    if (type == "MATCH" || type == "FINAL") {
        if (final.empty())
            ++generated;
        final = rule_group;
        final_source = index;
        return true;
    }

    if (args.size() < 2)
        return false;
    if (none_of(SingBoxRuleTypes, [&](const std::string &candidate) {
          return type == candidate;
        }))
        return false;

    std::string value = trimWhitespace(std::string(args[1]));
    if (type != "DOMAIN-REGEX" && type != "INBOUND" &&
        type != "PROCESS-NAME" && type != "PROCESS-PATH" &&
        type != "PACKAGE-NAME" && type != "USER")
        std::transform(value.begin(), value.end(), value.begin(),
                       [](unsigned char ch) { return std::tolower(ch); });
    std::string field;
    SingBoxRuleValueKind kind = SingBoxRuleValueKind::String;
    bool match_rule_set_source = false;
    if (type == "DOMAIN")
        field = "domain";
    else if (type == "DOMAIN-SUFFIX")
        field = "domain_suffix";
    else if (type == "DOMAIN-KEYWORD")
        field = "domain_keyword";
    else if (type == "DOMAIN-REGEX")
        field = "domain_regex";
    else if (type == "IP-CIDR" || type == "IP-CIDR6")
        field = "ip_cidr";
    else if (type == "SRC-IP-CIDR")
        field = "source_ip_cidr";
    else if (type == "IP-VERSION") {
        uint32_t parsed = 0;
        if ((value != "4" && value != "6") ||
            !parseSingBoxRuleInteger(value, 6, parsed) ||
            (parsed != 4 && parsed != 6))
            return false;
        field = "ip_version";
        kind = SingBoxRuleValueKind::Integer;
    } else if (type == "INBOUND")
        field = "inbound";
    else if (type == "PROTOCOL")
        field = "protocol";
    else if (type == "NETWORK")
        field = "network";
    else if (type == "PROCESS-NAME")
        field = "process_name";
    else if (type == "PROCESS-PATH")
        field = "process_path";
    else if (type == "PACKAGE-NAME")
        field = "package_name";
    else if (type == "PORT" || type == "SRC-PORT" || type == "USER-ID") {
        const uint32_t maximum = type == "USER-ID"
            ? std::numeric_limits<uint32_t>::max()
            : 65535U;
        uint32_t parsed = 0;
        if (!parseSingBoxRuleInteger(value, maximum, parsed))
            return false;
        field = type == "PORT" ? "port"
                 : type == "SRC-PORT" ? "source_port"
                                        : "user_id";
        kind = SingBoxRuleValueKind::Integer;
    } else if (type == "PORT-RANGE")
        field = "port_range";
    else if (type == "SRC-PORT-RANGE")
        field = "source_port_range";
    else if (type == "USER")
        field = "auth_user";
    else if (type == "GEOSITE") {
        if (!singBoxRuleSetCodeSafe(value))
            return false;
        field = "rule_set";
        value = singBoxRuleSetTag("geosite", value);
        geosite_codes.emplace(value.substr(std::string("geosite-").size()));
    } else if (type == "GEOIP" || type == "SRC-GEOIP") {
        const bool source = type == "SRC-GEOIP";
        if (value == "private") {
            field = source ? "source_ip_is_private" : "ip_is_private";
            value = "true";
            kind = SingBoxRuleValueKind::Boolean;
        } else {
            if (!singBoxRuleSetCodeSafe(value))
                return false;
            field = "rule_set";
            match_rule_set_source = source;
            value = singBoxRuleSetTag("geoip", value);
            geoip_codes.emplace(value.substr(std::string("geoip-").size()));
        }
    } else {
        return false;
    }

    const std::string bucket_key = field +
        (match_rule_set_source ? ":source" : ":destination");
    auto &bucket = buckets[bucket_key];
    bucket.field = field;
    bucket.kind = kind;
    bucket.match_rule_set_source = match_rule_set_source;
    const auto [entry, inserted] = bucket.values.insert(std::move(value));
    if (inserted) {
        bucket.ordered_values.push_back(&*entry);
        ++generated;
    }
    return true;
}

void emitSingBoxRuleBuckets(
    const std::map<std::string, SingBoxRuleBucket> &buckets,
    const std::string &outbound, rapidjson::Value &rules,
    rapidjson::MemoryPoolAllocator<> &allocator, ForceMaxCooperativeBatch &checkpoint) {
    for (const auto &[key, bucket] : buckets) {
        (void)key;
        rapidjson::Value rule(rapidjson::kObjectType);
        rapidjson::Value field_name(bucket.field.c_str(), allocator);
        if (bucket.kind == SingBoxRuleValueKind::Boolean) {
            rule.AddMember(field_name, true, allocator);
        } else if (bucket.kind == SingBoxRuleValueKind::Integer &&
                   bucket.ordered_values.size() == 1) {
            uint32_t parsed = 0;
            parseSingBoxRuleInteger(*bucket.ordered_values.front(),
                                    std::numeric_limits<uint32_t>::max(),
                                    parsed);
            rule.AddMember(field_name, parsed, allocator);
        } else {
            rapidjson::Value values(rapidjson::kArrayType);
            for (const std::string *value : bucket.ordered_values) {
                checkpoint.complete();
                if (bucket.kind == SingBoxRuleValueKind::Integer) {
                    uint32_t parsed = 0;
                    parseSingBoxRuleInteger(
                        *value, std::numeric_limits<uint32_t>::max(), parsed);
                    values.PushBack(parsed, allocator);
                } else {
                    values.PushBack(rapidjson::Value(value->c_str(), allocator),
                                    allocator);
                }
            }
            rule.AddMember(field_name, values, allocator);
        }
        if (bucket.match_rule_set_source)
            rule.AddMember("rule_set_ip_cidr_match_source", true, allocator);
        rule.AddMember("action", "route", allocator);
        rule.AddMember("outbound",
                       rapidjson::Value(outbound.c_str(), allocator), allocator);
        rules.PushBack(rule, allocator);
    }
}

void appendSingBoxRemoteRuleSet(
    rapidjson::Value &rule_sets, std::set<std::string> &existing_tags,
    const std::string &family, const std::string &code,
    const std::string &http_client,
    rapidjson::MemoryPoolAllocator<> &allocator) {
    const std::string tag = singBoxRuleSetTag(family, code);
    if (!existing_tags.emplace(tag).second)
        return;
    rapidjson::Value rule_set(rapidjson::kObjectType);
    rule_set.AddMember("type", "remote", allocator);
    rule_set.AddMember("tag", rapidjson::Value(tag.c_str(), allocator),
                       allocator);
    rule_set.AddMember("format", "binary", allocator);
    const std::string url =
        "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/"
        "sing/geo/" + family + "/" + code + ".srs";
    rule_set.AddMember("url", rapidjson::Value(url.c_str(), allocator),
                       allocator);
    if (http_client.empty()) {
        rule_set.AddMember("download_detour", "DIRECT", allocator);
    } else {
        rule_set.AddMember("http_client",
                           rapidjson::Value(http_client.c_str(), allocator),
                           allocator);
    }
    rule_sets.PushBack(rule_set, allocator);
}

std::string singBoxRuleSetHttpClient(const rapidjson::Document &base_rule) {
    if (base_rule.HasMember("route") && base_rule["route"].IsObject()) {
        const rapidjson::Value &route = base_rule["route"];
        if (route.HasMember("default_http_client") &&
            route["default_http_client"].IsString())
            return route["default_http_client"].GetString();
    }
    if (base_rule.HasMember("http_clients") &&
        base_rule["http_clients"].IsArray() &&
        !base_rule["http_clients"].Empty()) {
        const rapidjson::Value &client = base_rule["http_clients"][0];
        if (client.IsObject() && client.HasMember("tag") &&
            client["tag"].IsString())
            return client["tag"].GetString();
    }
    return {};
}

bool preserveSingBoxBaseActionRule(const rapidjson::Value &rule) {
    if (!rule.IsObject() || !rule.HasMember("action") ||
        !rule["action"].IsString())
        return false;
    const std::string action = rule["action"].GetString();
    return action == "sniff" || action == "hijack-dns" ||
           action == "resolve" || action == "route-options";
}

} // namespace

void rulesetToSingBox(rapidjson::Document &base_rule, std::vector<RulesetContent> &ruleset_content_array,
                      bool overwrite_original_rules, RuleConversionStats *stats,
                      size_t max_output_bytes)
{
    rulesetToSingBoxPlanned(base_rule, ruleset_content_array, overwrite_original_rules,
                            stats, max_output_bytes, nullptr);
}

void rulesetToSingBoxPlanned(
    rapidjson::Document &base_rule, std::vector<RulesetContent> &ruleset_content_array,
    bool overwrite_original_rules, RuleConversionStats *stats, size_t max_output_bytes,
    subscription::RuleOutcomes *outcomes)
{
    ForceMaxCooperativeBatch checkpoint(
        effectiveSettings().resourceControlEffective == "force_max", 128);
    RuleConversionStats local_stats;
    warnNoResolveIgnoredForTarget(ruleset_content_array, "sing-box");
    using namespace rapidjson_ext;
    std::string final;
    std::optional<size_t> final_source;
    const Settings &settings = effectiveSettings();
    auto &allocator = base_rule.GetAllocator();
    const std::string rule_set_http_client =
        singBoxRuleSetHttpClient(base_rule);

    if (base_rule.HasMember("route") && !base_rule["route"].IsObject())
        base_rule.RemoveMember("route");
    if (!base_rule.HasMember("route"))
        base_rule.AddMember("route", rapidjson::Value(rapidjson::kObjectType),
                            allocator);

    rapidjson::Value rules(rapidjson::kArrayType);
    if (base_rule["route"].HasMember("rules") &&
        base_rule["route"]["rules"].IsArray()) {
        if (!overwrite_original_rules) {
            rules.Swap(base_rule["route"]["rules"]);
        } else {
            for (const rapidjson::Value &base_item :
                 base_rule["route"]["rules"].GetArray()) {
                checkpoint.complete();
                if (!preserveSingBoxBaseActionRule(base_item))
                    continue;
                rapidjson::Value copy(rapidjson::kObjectType);
                copy.CopyFrom(base_item, allocator);
                rules.PushBack(copy, allocator);
            }
        }
    }

    if (settings.singBoxAddClashModes)
    {
        auto global_object = buildObject(allocator, "clash_mode", "Global",
                                         "action", "route", "outbound", "GLOBAL");
        auto direct_object = buildObject(allocator, "clash_mode", "Direct",
                                         "action", "route", "outbound", "DIRECT");
        rules.PushBack(global_object, allocator);
        rules.PushBack(direct_object, allocator);
    }

    string_view_array temp;
    // Statistics count accepted input. Only distinct emitted values use the quota.
    size_t generated = 0;
    std::set<std::string> geosite_codes, geoip_codes;
    for(size_t index = 0; index < ruleset_content_array.size(); ++index)
    {
        const auto &source = ruleset_content_array[index];
        checkpoint.complete();
        if(settings.maxAllowedRules && generated >= settings.maxAllowedRules)
        {
            subscription::markRuleLimit(outcomes, index);
            break;
        }
        std::string content = materializeInlineRuleset(source, max_output_bytes);
        if(content.empty())
        {
            if(outcomes)
                outcomes->at(index).empty_source = true;
            writeLog(LOG_LEVEL_WARNING, "获取规则集失败或规则集为空：" + summarizeUrlForLog(source.rule_path) + "。");
            continue;
        }

        std::map<std::string, SingBoxRuleBucket> buckets;
        auto append = [&](const std::string &rule) {
            if(appendSingBoxRule(temp, buckets, geosite_codes, geoip_codes,
                                 rule, final, source.rule_group, generated, index, final_source))
                local_stats.add();
            else if(outcomes)
                ++outcomes->at(index).filtered_count;
        };
        if(content.starts_with("[]"))
            append(content.substr(2));
        else
        {
            const char delimiter = getLineBreak(content);
            std::istringstream stream(std::move(content));
            std::string line;
            while((!settings.maxAllowedRules || generated < settings.maxAllowedRules) &&
                  getline(stream, line, delimiter))
            {
                checkpoint.complete();
                if(!prepareRuleLine(line))
                    continue;
                stripRulesetComment(line);
                append(line);
            }
            if(outcomes && settings.maxAllowedRules && generated >= settings.maxAllowedRules &&
               hasRemainingRule(stream, delimiter, checkpoint))
                outcomes->at(index).limited = true;
        }
        emitSingBoxRuleBuckets(buckets, source.rule_group, rules, allocator, checkpoint);
        if(!buckets.empty())
            recordMaterializedRule(outcomes, index, source);
    }

    rapidjson::Value rule_sets(rapidjson::kArrayType);
    std::set<std::string> existing_tags;
    if (base_rule["route"].HasMember("rule_set") &&
        base_rule["route"]["rule_set"].IsArray()) {
        rule_sets.Swap(base_rule["route"]["rule_set"]);
        for (rapidjson::Value &rule_set : rule_sets.GetArray()) {
            checkpoint.complete();
            if (rule_set.IsObject() && rule_set.HasMember("tag") &&
                rule_set["tag"].IsString())
                existing_tags.emplace(rule_set["tag"].GetString());
            if (!rule_set_http_client.empty() && rule_set.IsObject() &&
                rule_set.HasMember("type") && rule_set["type"].IsString() &&
                std::string(rule_set["type"].GetString()) == "remote") {
                rule_set.RemoveMember("download_detour");
                rule_set | AddMemberOrReplace(
                    "http_client",
                    rapidjson::Value(rule_set_http_client.c_str(), allocator),
                    allocator);
            }
        }
    }
    for (const std::string &code : geosite_codes) {
        appendSingBoxRemoteRuleSet(rule_sets, existing_tags, "geosite", code,
                                   rule_set_http_client, allocator);
        checkpoint.complete();
    }
    for (const std::string &code : geoip_codes) {
        appendSingBoxRemoteRuleSet(rule_sets, existing_tags, "geoip", code,
                                   rule_set_http_client, allocator);
        checkpoint.complete();
    }

    auto &route = base_rule["route"];
    route | AddMemberOrReplace("rules", rules, allocator)
          | AddMemberOrReplace("rule_set", rule_sets, allocator);
    const auto base_final = route.FindMember("final");
    if(base_final == route.MemberEnd())
        route.AddMember("final", rapidjson::Value(final.c_str(), allocator), allocator);
    else if(overwrite_original_rules || !final.empty() || !base_final->value.IsString())
        base_final->value.SetString(final.c_str(), allocator);
    // Multiple inputs may set route.final. Only the last one survives.
    if(final_source)
        recordMaterializedRule(outcomes, *final_source, ruleset_content_array[*final_source]);
    if(stats)
        stats->add(local_stats.rules);
}
