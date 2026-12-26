#include <string>
#include <algorithm>
#include <map>
#include <sstream>
#include <streambuf>
#include <stdexcept>
#include <filesystem>
#include <unordered_set>
#include <inja.hpp>
#include <nlohmann/json.hpp>

#include "generator/config/planned_rules.h"
#include "handler/interfaces.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "handler/webget.h"
#include "policy/rule_projection.h"
#include "utils/file.h"
#include "server/request_context.h"
#include "utils/base64/base64.h"
#include "utils/logger.h"
#include "utils/cooperative_cpu.h"
#include "utils/force_max_cooperation.h"
#include "utils/network.h"
#include "utils/redact.h"
#include "utils/regexp.h"
#include "utils/string_hash.h"
#include "utils/time_compat.h"
#include "utils/urlencode.h"
#include "utils/yamlcpp_extra.h"
#include "templates.h"

static thread_local FetchContext current_template_fetch_context =
    FetchContext::TrustedConfig;
static thread_local bool *current_template_fetch_failed = nullptr;
static thread_local const string_map *current_template_resolved_fetches =
    nullptr;
static thread_local string_array *current_template_missing_fetches = nullptr;

struct TemplateFetchSuspended final
{
};

static constexpr std::size_t rule_provider_file_name_max_length = 64;
static constexpr std::size_t rule_provider_url_hash_hex_length = 16;

static std::string ruleProviderUrlFingerprint(const std::string &source_url)
{
    static constexpr char hex[] = "0123456789abcdef";
    hash_t value = hash_(source_url);
    std::string result(rule_provider_url_hash_hex_length, '0');
    for(std::size_t index = result.size(); index > 0; --index)
    {
        result[index - 1] = hex[value & 0x0f];
        value >>= 4;
    }
    return result;
}

static bool hasExtension(const std::string &path_or_url,
                         const std::string &extension)
{
    size_t path_end = path_or_url.find_first_of("?#");
    std::string path = path_or_url.substr(0, path_end);
    size_t slash = path.rfind('/');
    size_t dot = path.rfind('.');
    return dot != std::string::npos &&
           (slash == std::string::npos || dot > slash) &&
           toLower(path.substr(dot)) == extension;
}

static bool isRuleProviderFileNameCharacter(unsigned char c)
{
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '.' || c == '_' || c == '-';
}

static std::string sanitizeRuleProviderFileName(const std::string &name)
{
    std::string result;
    result.reserve(std::min(name.size(), rule_provider_file_name_max_length));
    bool pending_separator = false;
    for(unsigned char c : name)
    {
        if(isRuleProviderFileNameCharacter(c))
        {
            if(pending_separator && !result.empty())
                result += '_';
            result += static_cast<char>(c);
            pending_separator = false;
        }
        else
            pending_separator = true;
    }

    const std::string trim_characters = "._-";
    const std::size_t first = result.find_first_not_of(trim_characters);
    if(first == std::string::npos)
        return "provider";
    result.erase(0, first);
    const std::size_t last = result.find_last_not_of(trim_characters);
    result.erase(last + 1);
    if(result.size() > rule_provider_file_name_max_length)
    {
        result.resize(rule_provider_file_name_max_length);
        const std::size_t truncated_last =
            result.find_last_not_of(trim_characters);
        if(truncated_last == std::string::npos)
            return "provider";
        result.erase(truncated_last + 1);
    }
    return result.empty() ? "provider" : result;
}

std::string normalizeClashProviderPath(std::string path)
{
    std::replace(path.begin(), path.end(), '\\', '/');
    while(startsWith(path, "./"))
        path.erase(0, 2);
    for(char &c : path)
    {
        if(c >= 'A' && c <= 'Z')
            c = static_cast<char>(c - 'A' + 'a');
    }
    return path;
}

static std::unordered_set<std::string>
collectRuleProviderPaths(const YAML::Node &base_rule)
{
    std::unordered_set<std::string> paths;
    YAML::Node providers;
    if(base_rule.IsMap())
    {
        for(const auto &entry : base_rule)
        {
            if(entry.first.IsScalar() &&
               entry.first.as<std::string>() == "rule-providers")
            {
                providers = entry.second;
                break;
            }
        }
    }
    if(!providers.IsMap())
        return paths;
    for(const auto &provider : providers)
    {
        if(!provider.second.IsMap())
            continue;
        const YAML::Node path = provider.second["path"];
        if(path.IsScalar())
            paths.emplace(normalizeClashProviderPath(path.as<std::string>()));
    }
    return paths;
}

static std::string reserveRuleProviderPath(
    const std::string &provider_name, const std::string &behavior,
    const std::string &source_url, const std::string &extension,
    std::unordered_set<std::string> &used_paths)
{
    const std::string safe_name =
        sanitizeRuleProviderFileName(provider_name);
    const std::string url_hash =
        ruleProviderUrlFingerprint(source_url);
    for(std::size_t index = 1;; ++index)
    {
        std::string unique_name = safe_name;
        if(index > 1)
            unique_name += "-" + std::to_string(index);
        const std::string path =
            "./providers/" + unique_name + "-" + behavior + "-" +
            url_hash + "." + extension;
        if(used_paths.emplace(normalizeClashProviderPath(path)).second)
            return path;
    }
}

namespace inja
{
    void convert_dot_to_json_pointer(std::string_view dot, std::string& out)
    {
        out = DataNode::convert_dot_to_ptr(dot);
    }
}

static inline void parse_json_pointer(nlohmann::json &json, const std::string &path, const std::string &value)
{
    std::string pointer;
    inja::convert_dot_to_json_pointer(path, pointer);
    try
    {
        json[nlohmann::json::json_pointer(pointer)] = value;
    }
    catch (std::exception&)
    {
        //ignore broken pointer
    }
}

static std::string python_string_escape(const std::string &value)
{
    static const char hex[] = "0123456789abcdef";
    std::string escaped;
    escaped.reserve(value.size());
    for(unsigned char c : value)
    {
        switch(c)
        {
        case '\\':
            escaped += "\\\\";
            break;
        case '"':
            escaped += "\\\"";
            break;
        case '\'':
            escaped += "\\'";
            break;
        case '\n':
            escaped += "\\n";
            break;
        case '\r':
            escaped += "\\r";
            break;
        case '\t':
            escaped += "\\t";
            break;
        default:
            if(c < 0x20)
            {
                escaped += "\\x";
                escaped += hex[c >> 4];
                escaped += hex[c & 0x0f];
            }
            else
                escaped += static_cast<char>(c);
        }
    }
    return escaped;
}

static std::string python_string_literal(const std::string &value)
{
    return "\"" + python_string_escape(value) + "\"";
}

#ifndef NO_WEBGET
std::string template_webGet(inja::Arguments &args)
{
    std::string data = args.at(0)->get<std::string>();
    if(current_template_resolved_fetches)
    {
        const auto found = current_template_resolved_fetches->find(data);
        if(found != current_template_resolved_fetches->end())
        {
            if(found->second.empty() && current_template_fetch_failed)
                *current_template_fetch_failed = true;
            return found->second;
        }
        if(current_template_missing_fetches &&
           std::find(current_template_missing_fetches->begin(),
                     current_template_missing_fetches->end(), data) ==
               current_template_missing_fetches->end())
            current_template_missing_fetches->push_back(data);
        throw TemplateFetchSuspended{};
    }
    const Settings &settings = effectiveSettings();
    ProxyPolicy proxy = parseProxy(settings.proxyConfig, settings.proxyBypass);
    writeLog(LOG_LEVEL_INFO, "模板调用 fetch：" + summarizeUrlForLog(data) + "。");
    std::string content =
        webGet(data, proxy, settings.cacheConfig, nullptr, nullptr,
               current_template_fetch_context);
    if(content.empty() && current_template_fetch_failed)
        *current_template_fetch_failed = true;
    return content;
}
#endif // NO_WEBGET

int render_template_resolved(
    const std::string &content, const template_args &vars,
    std::string &output, const std::string &include_scope,
    FetchContext context, const string_map &resolved_fetches,
    string_array &missing_fetches, bool *fetch_failed,
    uint64_t max_output_bytes)
{
    struct ResolvedFetchGuard
    {
        const string_map *previous_resolved;
        string_array *previous_missing;
        ResolvedFetchGuard(const string_map &resolved,
                           string_array &missing)
            : previous_resolved(current_template_resolved_fetches),
              previous_missing(current_template_missing_fetches)
        {
            current_template_resolved_fetches = &resolved;
            current_template_missing_fetches = &missing;
        }
        ~ResolvedFetchGuard()
        {
            current_template_resolved_fetches = previous_resolved;
            current_template_missing_fetches = previous_missing;
        }
    } guard(resolved_fetches, missing_fetches);
    return render_template(content, vars, output, include_scope, context,
                           fetch_failed, max_output_bytes);
}

int render_template(const std::string &content, const template_args &vars,
                     std::string &output, const std::string &include_scope,
                     FetchContext context, bool *fetch_failed,
                     uint64_t max_output_bytes)
{
    RequestStageTimer template_timer(RequestStage::Template);
    struct TemplateFetchContextGuard
    {
        FetchContext previous;
        bool *previous_fetch_failed;
        TemplateFetchContextGuard(FetchContext context, bool *fetch_failed)
            : previous(current_template_fetch_context),
              previous_fetch_failed(current_template_fetch_failed)
        {
            current_template_fetch_context = context;
            current_template_fetch_failed = fetch_failed;
        }
        ~TemplateFetchContextGuard()
        {
            current_template_fetch_context = previous;
            current_template_fetch_failed = previous_fetch_failed;
        }
    } guard(context, fetch_failed);

    if(fetch_failed)
        *fetch_failed = false;

    std::string absolute_scope;
    try
    {
        if(!include_scope.empty())
            absolute_scope = std::filesystem::canonical(include_scope).string();
    }
    catch(std::exception &e)
    {
        writeLog(LOG_LEVEL_ERROR,
                 "TEMPLATE_SCOPE_RESOLUTION_FAILED detail=" +
                     summarizeSensitiveTextForLog(e.what()));
    }
    nlohmann::json data;
    for(auto &x : vars.global_vars)
        parse_json_pointer(data["global"], x.first, x.second);
    std::string all_args;
    for(auto &x : vars.request_params)
    {
        all_args += x.first;
        if(!x.second.empty())
        {
            parse_json_pointer(data["request"], x.first, x.second);
            all_args += "=" + x.second;
        }
        all_args += "&";
    }
    if(!all_args.empty())
        all_args.pop_back();
    parse_json_pointer(data["request"], "_args", all_args);
    for(auto &x : vars.local_vars)
        parse_json_pointer(data["local"], x.first, x.second);

    inja::Environment env;

    env.set_trim_blocks(true);
    env.set_lstrip_blocks(true);
    env.set_line_statement("#~#");
    env.add_callback("UrlEncode", 1, [](inja::Arguments &args)
    {
        std::string data = args.at(0)->get<std::string>();
        return urlEncode(data);
    });
    env.add_callback("UrlDecode", 1, [](inja::Arguments &args)
    {
        std::string data = args.at(0)->get<std::string>();
        return urlDecode(data);
    });
    env.add_callback("trim_of", 2, [](inja::Arguments &args)
    {
        std::string data = args.at(0)->get<std::string>(), target = args.at(1)->get<std::string>();
        if(target.empty())
            return data;
        return trimOf(data, target[0]);
    });
    env.add_callback("trim", 1, [](inja::Arguments &args)
    {
        std::string data = args.at(0)->get<std::string>();
        return trim(data);
    });
    env.add_callback("find", 2, [](inja::Arguments &args)
    {
        std::string src = args.at(0)->get<std::string>(), target = args.at(1)->get<std::string>();
        return regFind(src, target);
    });
    env.add_callback("replace", 3, [](inja::Arguments &args)
    {
        std::string src = args.at(0)->get<std::string>(), target = args.at(1)->get<std::string>(), rep = args.at(2)->get<std::string>();
        if(target.empty() || src.empty())
            return src;
        return regReplace(src, target, rep);
    });
    env.add_callback("set", 2, [&data](inja::Arguments &args)
    {
        std::string key = args.at(0)->get<std::string>(), value = args.at(1)->get<std::string>();
        parse_json_pointer(data, key, value);
        return "";
    });
    env.add_callback("split", 3, [&data](inja::Arguments &args)
    {
        std::string content = args.at(0)->get<std::string>(), delim = args.at(1)->get<std::string>(), dest = args.at(2)->get<std::string>();
        string_array vArray = split(content, delim);
        for(size_t index = 0; index < vArray.size(); index++)
            parse_json_pointer(data, dest + "." + std::to_string(index), vArray[index]);
        return "";
    });
    env.add_callback("append", 2, [&data](inja::Arguments &args)
    {
        std::string path = args.at(0)->get<std::string>(), value = args.at(1)->get<std::string>(), pointer, output_content;
        inja::convert_dot_to_json_pointer(path, pointer);
        try
        {
            output_content = data[nlohmann::json::json_pointer(pointer)].get<std::string>();
        }
        catch (std::exception &e)
        {
            // non-exist path, ignore
        }
        output_content.append(value);
        data[nlohmann::json::json_pointer(pointer)] = output_content;
        return "";
    });
    env.add_callback("getLink", 1, [](inja::Arguments &args)
    {
        return effectiveSettings().managedConfigPrefix +
               args.at(0)->get<std::string>();
    });
    env.add_callback("startsWith", 2, [](inja::Arguments &args)
    {
        return startsWith(args.at(0)->get<std::string>(), args.at(1)->get<std::string>());
    });
    env.add_callback("endsWith", 2, [](inja::Arguments &args)
    {
        return endsWith(args.at(0)->get<std::string>(), args.at(1)->get<std::string>());
    });
    env.add_callback("or", -1, [](inja::Arguments &args)
    {
        for(auto iter = args.begin(); iter != args.end(); iter++)
            if((*iter)->get<int>())
                return true;
        return false;
    });
    env.add_callback("and", -1, [](inja::Arguments &args)
    {
        for(auto iter = args.begin(); iter != args.end(); iter++)
            if(!(*iter)->get<int>())
                return false;
        return true;
    });
    env.add_callback("bool", 1, [](inja::Arguments &args)
    {
        std::string value = args.at(0)->get<std::string>();
        std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) { return std::tolower(c); });
        switch(hash_(value))
        {
        case "true"_hash:
        case "1"_hash:
            return 1;
        default:
            return 0;
        }
    });
    env.add_callback("string", 1, [](inja::Arguments &args)
    {
        return std::to_string(args.at(0)->get<int>());
    });
#ifndef NO_WEBGET
    env.add_callback("fetch", 1, template_webGet);
#endif // NO_WEBGET

    env.set_include_callback([&](const std::filesystem::path &path, const std::string &template_name)
    {
        // Inja passes the current directory separately from the include name.
        // Relative includes are rooted in the explicitly configured scope.
        std::filesystem::path include_path = path / template_name;
        if(include_path.is_relative() && !absolute_scope.empty())
            include_path = std::filesystem::path(absolute_scope) / include_path;
        std::string absolute_path;
        try
        {
            std::error_code error;
            absolute_path = std::filesystem::canonical(include_path, error).string();
            // Newly shipped portable templates have a logical path in the
            // user's tree but no physical file there. Authorize that path
            // below before asking the file provider to read the include.
            if(error == std::errc::no_such_file_or_directory)
                absolute_path = std::filesystem::absolute(include_path).string();
            else if(error)
                throw std::filesystem::filesystem_error("include", include_path, error);
        }
        catch(std::exception &e)
        {
            throw inja::FileError(e.what());
        }
#ifdef NO_WEBGET
        // The standalone library has no server policy or file provider.
        // Keep include rejection at parse time without linking those services.
        constexpr bool allowed = false;
#else
        const bool in_scope = absolute_scope.empty()
            ? isInScope(absolute_path)
            : isPathInScope(absolute_path, absolute_scope);
        const bool allowed = in_scope &&
            (!isPublicFetchRestricted(context) || isTrustedLocalResourcePath(absolute_path));
#endif
        if(!allowed || !fileExist(absolute_path, false))
            throw inja::FileError("access denied when trying to include '" + template_name + "': out of scope");
        return env.parse(fileGet(absolute_path, absolute_scope.empty()));
    });
    env.set_search_included_templates_in_files(false);

    try
    {
        class BoundedStringBuffer final : public std::streambuf
        {
        public:
            explicit BoundedStringBuffer(uint64_t limit) : limit_(limit) {}
            std::string release() { return std::move(output_); }
            bool exceeded() const noexcept { return exceeded_; }

        protected:
            std::streamsize xsputn(const char *data,
                                   std::streamsize count) override
            {
                if(count < 0)
                    throw std::length_error("negative template output");
                const uint64_t bytes = static_cast<uint64_t>(count);
                if(limit_ != 0 &&
                   (bytes > limit_ || output_.size() > limit_ - bytes))
                {
                    exceeded_ = true;
                    return count;
                }
                output_.append(data, static_cast<size_t>(count));
                return count;
            }

            int overflow(int value) override
            {
                if(value == traits_type::eof())
                    return traits_type::not_eof(value);
                const char byte = static_cast<char>(value);
                xsputn(&byte, 1);
                return value;
            }

        private:
            uint64_t limit_ = 0;
            std::string output_;
            bool exceeded_ = false;
        } buffer(max_output_bytes);
        std::ostream out(&buffer);
        env.render_to(out, env.parse(content), data);
        if(buffer.exceeded())
        {
            output.clear();
            return -3;
        }
        output = buffer.release();
        return 0;
    }
    catch (const TemplateFetchSuspended &)
    {
        output.clear();
        return -4;
    }
    catch (const std::length_error &e)
    {
        output.clear();
        writeLog(LOG_LEVEL_WARNING,
                 "TEMPLATE_OUTPUT_LIMIT_EXCEEDED detail=" +
                     summarizeSensitiveTextForLog(e.what()));
        return -3;
    }
    catch (std::exception &e)
    {
        output = "Invalid template: rendering failed.\n"
                 "无效模板：模板渲染失败。\n"
                 "Please check the template syntax and configured resources.\n"
                 "请检查模板语法和已配置资源。";
        writeLog(LOG_LEVEL_ERROR,
                 "TEMPLATE_RENDER_FAILED detail=" +
                     summarizeSensitiveTextForLog(e.what()));
        return -1;
    }
    return -2;
}

const std::string clash_script_template = R"(def main(ctx, md):
  host = md["host"]
{% for rule in rules %}
{% if existsIn(rule, "exact_domain") %}  if host.lower() == "{{ rule.exact_domain }}":
    return "{{ rule.group }}"{% else %}{% include "group_template" %}{% endif %}
{% endfor %}

{% if exists("geoips") %}  geoips = { {{ geoips }} }
  ip = md["dst_ip"]
  if ip == "":
    ip = ctx.resolve_ip(host)
    if ip == "":
      ctx.log('[Script] dns lookup error use {{ match_group }}')
      return "{{ match_group }}"
  for key in geoips:
    if ctx.geoip(ip) == key:
      return geoips[key]{% endif %}
  return "{{ match_group }}")";

const std::string clash_script_group_template = R"({% if existsIn(rule, "name") %}  if ctx.rule_providers["{{ rule.name }}"].match(md):
    ctx.log('[Script] matched {{ rule.group }} rule')
    return "{{ rule.group }}"{% else %}{% if existsIn(rule, "domain") %}  if ctx.rule_providers["{{ rule.domain }}"].match(md):
    ctx.log('[Script] matched {{ rule.group }} DOMAIN rule')
    return "{{ rule.group }}"{% endif %}
{% if rule.keyword != "" %}{% include "keyword_template" %}{% endif %}
{% if existsIn(rule, "ipcidr") %}  if ctx.rule_providers["{{ rule.ipcidr }}"].match(md):
    ctx.log('[Script] matched {{ rule.group }} IP rule')
    return "{{ rule.group }}"{% endif %}{% endif %})";

const std::string clash_script_keyword_template = R"(  keywords = [{{ rule.keyword }}]
  for keyword in keywords:
    if keyword in host:
      ctx.log('[Script] matched {{ rule.group }} DOMAIN-KEYWORD rule')
      return "{{ rule.group }}")";

std::string findFileName(const std::string &path)
{
    string_size pos = path.rfind('/');
    if(pos == std::string::npos)
    {
        pos = path.rfind('\\');
        if(pos == std::string::npos)
            pos = 0;
    }
    string_size pos2 = path.rfind('.');
    if(pos2 < pos || pos2 == std::string::npos)
        pos2 = path.size();
    return path.substr(pos + 1, pos2 - pos - 1);
}

std::string renderClashScript(YAML::Node &base_rule, std::vector<RulesetContent> &ruleset_content_array, const std::string &remote_path_prefix, bool script, bool overwrite_original_rules, bool clash_classical_ruleset, RuleConversionStats *stats)
{
    return renderClashScriptPlanned(base_rule, ruleset_content_array, remote_path_prefix, script,
                                    overwrite_original_rules, clash_classical_ruleset, stats, nullptr);
}

std::string renderClashScriptPlanned(
    YAML::Node &base_rule, std::vector<RulesetContent> &ruleset_content_array,
    const std::string &remote_path_prefix, bool script, bool overwrite_original_rules,
    bool clash_classical_ruleset, RuleConversionStats *stats,
    subscription::RuleOutcomes *outcomes)
{
    RequestStageTimer rules_timer(RequestStage::Rules);
    const auto &settings = effectiveSettings();
    ForceMaxCooperativeBatch checkpoint(settings.resourceControlEffective == "force_max", 128);
    RuleConversionStats local_stats;
    nlohmann::json data;
    if(script)
        data["rules"] = nlohmann::json::array();
    std::string match_group, geoips;
    std::unordered_set<std::string> names;
    // Distinct YAML names can map to the same sanitized filename.
    // Reserve cache paths independently, including those in the base config.
    auto used_provider_paths = collectRuleProviderPaths(base_rule);
    string_array rules;
    auto limitReached = [&] {
        return settings.maxAllowedRules && local_stats.rules >= settings.maxAllowedRules;
    };

    if(!script && !overwrite_original_rules && base_rule["rules"].IsDefined())
        rules = safe_as<string_array>(base_rule["rules"]);

    for(size_t index = 0; index < ruleset_content_array.size(); ++index)
    {
        const auto &x = ruleset_content_array[index];
        checkpoint.complete();
        if(!script && limitReached())
        {
            subscription::markRuleLimit(outcomes, index);
            break;
        }
        const auto &rule_group = x.rule_group;
        const auto &rule_path = x.rule_path;
        std::string strLine;
        if(rule_path.empty())
        {
            strLine = materializeRulesetContent(x).substr(2);
            if(script)
            {
                if(x.delivery == RulesetDelivery::StructuredInline && strLine.starts_with("DOMAIN,"))
                {
                    if(limitReached())
                    {
                        if(outcomes)
                            outcomes->at(index).limited = true;
                        continue;
                    }
                    const auto domain = toLower(strLine.substr(std::string_view("DOMAIN,").size()));
                    data["rules"].push_back({{"exact_domain", python_string_escape(domain)},
                                             {"group", python_string_escape(rule_group)}});
                    local_stats.add();
                }
                else if(startsWith(strLine, "MATCH") || startsWith(strLine, "FINAL"))
                    match_group = rule_group;
                else if(startsWith(strLine, "GEOIP"))
                {
                    const auto vArray = split(strLine, ",");
                    if(vArray.size() < 2)
                        continue;
                    geoips += python_string_literal(vArray[1]) + ": " +
                              python_string_literal(rule_group) + ",";
                }
                else
                    continue;
                if(outcomes)
                    outcomes->at(index).inline_rule = true;
                continue;
            }
            if(startsWith(strLine, "FINAL"))
                strLine = "MATCH";
            rules.emplace_back(appendClashRuleTarget(strLine, rule_group));
            local_stats.add();
            if(outcomes)
                outcomes->at(index).inline_rule = true;
            continue;
        }

        // After provider groups or typed domains use the quota, still read inline GEOIP and MATCH.
        if(script && limitReached())
        {
            if(outcomes)
                outcomes->at(index).limited = true;
            continue;
        }
        const bool native = subscription::isClashRuleset(x.rule_type);
        if(!native && remote_path_prefix.empty())
            return "Clash script mode requires a managed_config_prefix for converted rulesets.\n"
                   "Clash 脚本模式需要配置 managed_config_prefix 才能引用转换后的规则集。";
        if(!native && !fileExist(rule_path, true) && !isLink(rule_path))
            continue;

        const auto stem = urlDecode(findFileName(rule_path));
        std::string rule_name = stem;
        for(int suffix = 2; names.contains(rule_name); ++suffix)
            rule_name = stem + " " + std::to_string(suffix);
        bool domain = x.rule_type == RULESET_CLASH_DOMAIN;
        bool ipcidr = x.rule_type == RULESET_CLASH_IPCIDR;
        std::string keyword;
        if(native || clash_classical_ruleset)
        {
            if(script && ipcidr && x.options.no_resolve)
            {
                if(outcomes)
                    outcomes->at(index).option_omitted = true;
                writeLog(LOG_LEVEL_WARNING,
                         "Clash Script 模式不支持规则集选项 "
                         "no-resolve，已对策略组 '" +
                             rule_group + "' 安全忽略。");
            }
            if(!script)
            {
                rules.emplace_back(buildClashRuleSetReference(
                    rule_name, rule_group, x.rule_type, x.options));
                local_stats.add();
            }
        }
        else
        {
            std::string content = materializeRulesetContent(x);
            if(content.empty())
            {
                if(outcomes)
                    outcomes->at(index).empty_source = true;
                writeLog(LOG_LEVEL_WARNING, "获取规则集失败或规则集为空：" +
                                summarizeUrlForLog(x.rule_path) + "。");
                continue;
            }

            content = convertRuleset(content, x.rule_type);
            const char delimiter = getLineBreak(content);
            std::istringstream stream(std::move(content));
            bool has_no_resolve = false;
            while(!limitReached() && getline(stream, strLine, delimiter))
            {
                checkpoint.complete();
                if(strLine.ends_with('\r'))
                    strLine.pop_back();
                if(strLine.empty() || strLine.starts_with(';') || strLine.starts_with('#') || strLine.starts_with("//"))
                    continue;

                // A domain provider cannot represent substring matches.
                // Keep these inline in the rule list or the generated script.
                if(strLine.starts_with("DOMAIN-KEYWORD,"))
                {
                    const auto fields = split(strLine, ",");
                    if(script)
                    {
                        if(fields.size() < 2)
                            continue;
                        if(!keyword.empty())
                            keyword += ',';
                        keyword += python_string_literal(trim(fields[1]));
                    }
                    else
                    {
                        if(fields.size() < 2)
                            strLine = fields[0] + "," + rule_group;
                        else
                        {
                            strLine = fields[0] + "," + trim(fields[1]) + "," + rule_group;
                            if(fields.size() > 2)
                                strLine += "," + fields[2];
                        }
                        rules.emplace_back(std::move(strLine));
                        local_stats.add();
                        if(outcomes)
                            outcomes->at(index).expanded = true;
                    }
                }
                else if(!domain && (strLine.starts_with("DOMAIN,") || strLine.starts_with("DOMAIN-SUFFIX,")))
                    domain = true;
                else if(!ipcidr && (strLine.starts_with("IP-CIDR,") || strLine.starts_with("IP-CIDR6,")))
                {
                    ipcidr = true;
                    has_no_resolve = strLine.find(",no-resolve") != std::string::npos;
                }
            }
            if(limitReached())
            {
                if(outcomes && (domain || ipcidr || hasRemainingRule(stream, delimiter, checkpoint)))
                    outcomes->at(index).limited = true;
                subscription::markRuleLimit(outcomes, index + 1);
                break;
            }
            if(domain && !script)
            {
                rules.emplace_back("RULE-SET," + rule_name + " (Domain)," + rule_group);
                local_stats.add();
                // Domain and IP references count separately. If the domain
                // rule used the last slot, omit the IP provider as well.
                if(ipcidr && limitReached())
                {
                    if(outcomes)
                        outcomes->at(index).limited = true;
                    ipcidr = false;
                }
            }
            if(ipcidr && !script)
            {
                if(has_no_resolve)
                    rules.emplace_back("RULE-SET," + rule_name + " (IP-CIDR)," + rule_group + ",no-resolve");
                else
                    rules.emplace_back("RULE-SET," + rule_name + " (IP-CIDR)," + rule_group);
                local_stats.add();
            }
            if(!domain && !ipcidr && !script)
            {
                rules.emplace_back("RULE-SET," + rule_name + "," + rule_group);
                local_stats.add();
            }
        }

        names.insert(rule_name);
        const std::string &direct_url = rule_path;
        bool direct_mrs =
            native && hasExtension(direct_url, ".mrs");
        bool direct_txt =
            native && hasExtension(direct_url, ".txt");
        bool direct_yaml =
            native &&
            (hasExtension(direct_url, ".yaml") ||
             hasExtension(direct_url, ".yml"));
        std::string provider_format =
            direct_mrs ? "mrs" :
            direct_txt ? "text" :
            (!native || direct_yaml) ? "yaml" : "";
        const std::string provider_extension =
            direct_mrs ? "mrs" : direct_txt ? "txt" : "yaml";

        nlohmann::json script_rule;
        auto emit_provider = [&](const std::string &yaml_key,
                                 const std::string &behavior,
                                 int conversion_type)
        {
            YAML::Node provider = base_rule["rule-providers"][yaml_key];
            provider["type"] = "http";
            provider["behavior"] = behavior;
            if(native)
                provider["url"] = direct_url;
            else
                provider["url"] =
                    remote_path_prefix + "/getruleset?type=" +
                    std::to_string(conversion_type) + "&url=" +
                    urlSafeBase64Encode(x.rule_path_typed);
            provider["path"] = reserveRuleProviderPath(
                rule_name, behavior, rule_path, provider_extension,
                used_provider_paths);
            if(!provider_format.empty())
                provider["format"] = provider_format;
            if(x.update_interval)
                provider["interval"] = x.update_interval;
            if(script)
                script_rule[yaml_key == rule_name ? "name" : behavior] = python_string_escape(yaml_key);
            if(outcomes)
            {
                auto &outcome = outcomes->at(index);
                outcome.direct = native;
                outcome.managed = !native;
            }
        };

        if(domain)
        {
            std::string yaml_key = rule_name;
            if(x.rule_type != RULESET_CLASH_DOMAIN)
                yaml_key += " (Domain)";
            emit_provider(yaml_key, "domain", 3);
        }
        if(ipcidr)
        {
            std::string yaml_key = rule_name;
            if(x.rule_type != RULESET_CLASH_IPCIDR)
                yaml_key += " (IP-CIDR)";
            emit_provider(yaml_key, "ipcidr", 4);
        }
        if(!domain && !ipcidr)
        {
            emit_provider(rule_name, "classical", 6);
        }
        if(script)
        {
            // The named provider branch of group_template omits keyword tests.
            if(outcomes && !keyword.empty() && !script_rule.contains("name"))
                outcomes->at(index).expanded = true;
            script_rule["group"] = python_string_escape(rule_group);
            script_rule["keyword"] = std::move(keyword);
            data["rules"].push_back(std::move(script_rule));
            local_stats.add();
        }
    }
    if(script)
    {
        if(!geoips.empty())
        {
            geoips.pop_back();
            data["geoips"] = std::move(geoips);
        }
        data["match_group"] = python_string_escape(match_group);

        inja::Environment env;
        env.include_template("keyword_template", env.parse(clash_script_keyword_template));
        env.include_template("group_template", env.parse(clash_script_group_template));
        inja::Template tmpl = env.parse(clash_script_template);

        try
        {
            std::string output_content = env.render(tmpl, data);
            base_rule["script"]["code"] = output_content;
        }
        catch (std::exception &e)
        {
            writeLog(LOG_LEVEL_ERROR,
                     "CLASH_SCRIPT_RENDER_FAILED detail=" +
                         summarizeSensitiveTextForLog(e.what()));
            if(stats)
                stats->add(local_stats.rules);
            return "Clash script rendering failed.\nClash 脚本生成失败。";
        }
    }
    else
        base_rule["rules"] = rules;
    if(stats)
        stats->add(local_stats.rules);
    return {};
}
