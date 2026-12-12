#include "preference_editor.h"
#include "utils/string.h"

#include <toml.hpp>
#include <yaml-cpp/yaml.h>

#include <algorithm>
#include <cctype>
#include <iomanip>
#include <sstream>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace preference_editor {
namespace {

enum class Type { String, Integer, Boolean };

struct Field {
    const char *name;
    const char *section;
    const char *key;
    const char *fallback;
    Type type;
    const char *subsection = nullptr;

    std::string path(bool ini = false) const {
        if (subsection && !ini)
            return std::string(section) + "." + subsection;
        return section;
    }

    const char *iniKey() const { return subsection ? name : key; }
};

constexpr Field fields[] = {
    {"listen_address", "server", "listen", "127.0.0.1", Type::String},
    {"listen_port", "server", "port", "25500", Type::Integer},
    {"security_profile", "security", "profile", "lan", Type::String},
    {"allow_public_upload", "security", "allow_public_upload", "0", Type::Boolean},
    {"resource_control", "advanced", "resource_control", "compat", Type::String},
    {"log_level", "advanced", "log_level", "info", Type::String},
    {"print_debug_info", "advanced", "print_debug_info", "0", Type::Boolean},
    {"default_external_config", "common", "default_external_config", "", Type::String},
    {"fallback_to_default_external_config", "common", "fallback_to_default_external_config", "0", Type::Boolean},
    {"skip_failed_links", "advanced", "skip_failed_links", "0", Type::Boolean},
    {"managed_config_prefix", "managed_config", "managed_config_prefix", "", Type::String},
    {"proxy_config", "common", "proxy_config", "", Type::String},
    {"proxy_ruleset", "common", "proxy_ruleset", "", Type::String},
    {"proxy_subscription", "common", "proxy_subscription", "", Type::String},
    {"proxy_bypass", "common", "proxy_bypass", "PRIVATE", Type::String},
    {"enable_cache", "advanced", "enable_cache", "1", Type::Boolean},
    {"cache_subscription", "advanced", "cache_subscription", "60", Type::Integer},
    {"cache_config", "advanced", "cache_config", "300", Type::Integer},
    {"cache_ruleset", "advanced", "cache_ruleset", "21600", Type::Integer},
    {"serve_cache_on_fetch_fail", "advanced", "serve_cache_on_fetch_fail", "0", Type::Boolean},
    {"request_deadline_ms", "advanced", "request_deadline_ms", "15000", Type::Integer},
    {"max_allowed_download_size", "advanced", "max_allowed_download_size", "1048576", Type::Integer},
    {"max_allowed_rulesets", "advanced", "max_allowed_rulesets", "256", Type::Integer},
    {"async_fetch_ruleset", "advanced", "async_fetch_ruleset", "0", Type::Boolean},
    {"enable_request_coalescing", "advanced", "enable_request_coalescing", "1", Type::Boolean},
    {"statistics_enabled", "statistics", "enabled", "0", Type::Boolean},
    {"statistics_flush_interval", "statistics", "flush_interval", "5", Type::Integer},
    {"dashboard_auth_enabled", "statistics", "enabled", "0", Type::Boolean, "dashboard_auth"},
    {"dashboard_auth_username", "statistics", "username", "", Type::String, "dashboard_auth"},
    {"dashboard_auth_password", "statistics", "password", "", Type::String, "dashboard_auth"},
};

struct Span {
    size_t start;
    size_t length;
};

struct Section {
    size_t start;
    std::string prefix;
    bool inline_map = false;
    bool empty = false;
};

struct Layout {
    Document document;
    std::map<std::string, Span> spans;
    std::map<std::string, Section> sections;

    void record(const Field &field, std::string value, Span span) {
        if (!spans.emplace(field.name, span).second)
            throw std::runtime_error("Duplicate preference key");
        document.values[field.name] = std::move(value);
    }
};

constexpr auto npos = std::string::npos;

size_t lineEnd(const std::string &text, size_t start) {
    return std::min(text.size(), text.find_first_of("\r\n", start));
}

size_t bomSize(const std::string &text) {
    return text.starts_with("\xef\xbb\xbf") ? 3 : 0;
}

void parseToml(const std::string &text, Layout &layout) {
    std::istringstream input(text);
    const auto root = toml::parse(input, "pref.toml");
    if (!toml::find_or<int>(root, "version", 0))
        throw std::runtime_error("Missing preference version");
    // readTOMLConf unconditionally loads these sections before starting the listener.
    for (const auto *section : {"common", "advanced", "node_pref", "managed_config",
                                "surge_external_proxy", "emojis", "ruleset", "template", "server"})
        if (!root.contains(section) || !root.at(section).is_table())
            throw std::runtime_error("Missing TOML preference section");

    std::vector<size_t> lines{0};
    for (size_t i = 0; i < text.size(); ++i)
        if (text[i] == '\n')
            lines.push_back(i + 1);
    auto offset = [&](const toml::source_location &loc) {
        return lines.at(loc.first_line_number() - 1) + loc.first_column_number() - 1;
    };

    for (const auto &field : fields) {
        if (!root.contains(field.section))
            continue;
        const auto &parent = root.at(field.section);
        if (field.subsection && !parent.contains(field.subsection))
            continue;
        const auto &table = field.subsection ? parent.at(field.subsection) : parent;
        const auto path = field.path();
        const auto format = table.as_table_fmt().fmt;
        const size_t header = offset(table.location());
        if (format == toml::table_format::multiline)
            layout.sections[path] = {lineEnd(text, header), ""};
        else if (format == toml::table_format::dotted) {
            if (field.subsection) {
                auto section = layout.sections.at(field.section);
                section.prefix += std::string(field.subsection) + ".";
                layout.sections[path] = section;
            } else {
                layout.sections[path] = {lineEnd(text, header), path + "."};
            }
        } else if (format == toml::table_format::oneline)
            layout.sections[path] = {header + 1, "", true, table.size() == 0};
        else if (format != toml::table_format::implicit)
            layout.sections[path] = {npos, ""};

        if (!table.contains(field.key))
            continue;
        const auto &node = table.at(field.key);
        const auto loc = node.location();
        std::string value;
        if (field.type == Type::Boolean)
            value = node.as_boolean() ? "1" : "0";
        else if (field.type == Type::Integer)
            value = std::to_string(node.as_integer());
        else
            value = node.as_string();
        layout.record(field, value, {offset(loc), loc.length()});
    }
}

YAML::Node yamlMember(const YAML::Node &map, const char *key, YAML::Mark *mark = nullptr) {
    YAML::Node found(YAML::NodeType::Undefined);
    for (const auto &item : map) {
        if (item.first.Scalar() != key)
            continue;
        if (found.IsDefined())
            throw std::runtime_error("Duplicate YAML preference key");
        if (mark)
            *mark = item.first.Mark();
        found.reset(item.second);
    }
    return found;
}

// yaml-cpp reports only a start mark. Quoted scalars can be longer than
// their decoded values, and a missing value points at the next token.
Span yamlSpan(const std::string &text, const YAML::Node &node, YAML::Mark key) {
    if (node.IsNull()) {
        const size_t start = bomSize(text) + key.pos;
        const size_t colon = text.find(':', start);
        const size_t end = lineEnd(text, start);
        if (colon < end) {
            const size_t pos = text.find_first_not_of(" \t", colon + 1);
            if (pos >= end || text[pos] == '#' || text[pos] == ',' || text[pos] == '}')
                return {colon + 1, 0};
            if (pos == bomSize(text) + node.Mark().pos) {
                if (text[pos] == '~')
                    return {pos, 1};
                if (text.compare(pos, 4, "null") == 0 || text.compare(pos, 4, "Null") == 0 ||
                    text.compare(pos, 4, "NULL") == 0)
                    return {pos, 4};
            }
        }
        return {npos, 0};
    }
    const size_t pos = bomSize(text) + node.Mark().pos;
    const auto &value = node.Scalar();
    const char quote = text.at(pos);
    if (quote == '"' || quote == '\'') {
        const size_t end = lineEnd(text, pos);
        for (size_t i = pos + 1; i < end; ++i) {
            if (quote == '"' && text[i] == '\\')
                ++i;
            else if (quote == '\'' && text[i] == '\'' && text[i + 1] == '\'')
                ++i;
            else if (text[i] == quote)
                return {pos, i - pos + 1};
        }
    } else if (quote != '&' && quote != '!' && quote != '|' && quote != '>' &&
               !value.empty() && text.compare(pos, value.size(), value) == 0) {
        return {pos, value.size()};
    }
    return {npos, 0};
}

void parseYaml(const std::string &text, Layout &layout) {
    const auto documents = YAML::LoadAll(text);
    if (documents.size() != 1 || !documents.front().IsMap() ||
        !yamlMember(documents.front(), "common"))
        throw std::runtime_error("Invalid YAML preferences");
    const auto &root = documents.front();
    for (const auto &field : fields) {
        YAML::Mark key;
        auto section = yamlMember(root, field.section, &key);
        if (section && field.subsection)
            section.reset(yamlMember(section, field.subsection, &key));
        if (!section)
            continue;
        const auto path = field.path();
        const auto header = lineEnd(text, bomSize(text) + key.pos);
        if (section.IsNull()) {
            layout.sections[path] = {header, std::string(key.column + 2, ' ')};
            continue;
        }
        if (!section.IsMap())
            throw std::runtime_error("Expected YAML preference mapping");
        const size_t start = bomSize(text) + section.Mark().pos;
        if (text.at(start) == '&' || text.at(start) == '!')
            throw std::runtime_error("Anchored or tagged YAML preference section");
        if (section.Style() == YAML::EmitterStyle::Flow) {
            layout.sections[path] = {start + 1, "", true, section.size() == 0};
        } else {
            layout.sections[path] = {header, std::string(section.Mark().column, ' ')};
        }
        const auto node = yamlMember(section, field.key, &key);
        if (!node)
            continue;
        if (node.IsNull()) {
            if (std::string_view(field.name) == "enable_cache")
                layout.document.values[field.name] = "0";
            layout.spans[field.name] = yamlSpan(text, node, key);
            continue;
        }
        std::string value;
        if (field.type == Type::Boolean)
            value = node.as<bool>() ? "1" : "0";
        else if (field.type == Type::Integer)
            value = std::to_string(node.as<long long>());
        else
            value = node.as<std::string>();
        layout.record(field, value, yamlSpan(text, node, key));
    }
}

std::string_view trim(std::string_view text, std::string_view spaces) {
    const auto first = text.find_first_not_of(spaces);
    if (first == npos)
        return {};
    return text.substr(first, text.find_last_not_of(spaces) - first + 1);
}

void parseIni(const std::string &text, Layout &layout) {
    // INIReader trims trailing whitespace only and recognizes whole-line
    // comments. Duplicate sections are merged, but a repeated key is ambiguous.
    std::string section;
    const char delimiter = text.find('\n') == npos ? '\r' : '\n';
    for (size_t start = bomSize(text); start < text.size();) {
        const size_t end = std::min(text.size(), text.find(delimiter, start));
        std::string_view line(text.data() + start, end - start);
        const size_t offset = start;
        start = end + 1;
        line = line.substr(0, line.find_last_not_of(" \t\r\f\v") + 1);
        if (line.empty() || line.starts_with(';') || line.starts_with('#') ||
            line.starts_with("//"))
            continue;
        if (line.starts_with('[') && line.ends_with(']')) {
            section = line.substr(1, line.size() - 2);
            layout.sections[section] = {lineEnd(text, offset), ""};
            continue;
        }
        const size_t equal = line.find('=');
        if (equal == npos)
            continue;
        if (section.empty())
            throw std::runtime_error("INI preference outside section");
        const auto key = trim(line.substr(0, equal), " ");
        for (const auto &field : fields) {
            if (field.section != section || field.iniKey() != key)
                continue;
            const size_t pos = std::min(line.size(), line.find_first_not_of(' ', equal + 1));
            std::string value(line.substr(pos));
            Span span{offset + pos, value.size()};
            processEscapeChar(value);
            if (field.type != Type::String &&
                (value.find_first_of(";#") != npos || value.find("//") != npos))
                span.start = npos;
            if (field.type == Type::Boolean) {
                if (value.empty() && key != "enable_cache")
                    value = field.fallback;
                else
                    value = value == "true" ? "1" : "0";
            } else if (field.type == Type::Integer) {
                if (key == "max_allowed_download_size")
                    value = std::to_string(to_number<long>(value, std::stol(field.fallback)));
                else if (key == "max_allowed_rulesets")
                    value = std::to_string(to_number<size_t>(value, std::stoul(field.fallback)));
                else
                    value = std::to_string(to_number<int>(value, std::stoi(field.fallback)));
            }
            layout.record(field, value, span);
        }
    }
    if (layout.sections.empty())
        throw std::runtime_error("Missing INI preference sections");
}

Layout parse(const std::string &text, const std::string &extension) {
    Layout layout;
    auto &values = layout.document.values;
    for (const auto &field : fields)
        values[field.name] = field.fallback;
    if (extension == ".toml")
        parseToml(text, layout);
    else if (extension == ".yml" || extension == ".yaml")
        parseYaml(text, layout);
    else if (extension == ".ini")
        parseIni(text, layout);
    else
        throw std::runtime_error("Unsupported preference format");

    for (const auto key : {"security_profile", "resource_control", "log_level"}) {
        auto &value = values[key];
        value = trim(value, " \t\r\n\f\v");
        std::transform(value.begin(), value.end(), value.begin(),
                       [](unsigned char c) { return std::tolower(c); });
    }
    auto &profile = values["security_profile"];
    if (profile != "public" && profile != "strict")
        profile = "lan";
    auto &level = values["log_level"];
    if (level != "fatal" && level != "error" && level != "warn" &&
        level != "debug" && level != "verbose")
        level = "info";
    layout.document.debug_forced = values.extract("print_debug_info").mapped() == "1";
    if (layout.document.debug_forced)
        level = "verbose";
    return layout;
}

std::string render(const Field &field, const std::string &value,
                   const std::string &extension, char original) {
    if (field.type == Type::Boolean)
        return value == "1" ? "true" : "false";
    if (field.type == Type::Integer || extension == ".ini")
        return value;
    if (original == '\'' && value.find('\'') == npos)
        return "'" + value + "'";
    std::ostringstream quoted;
    quoted << std::quoted(value);
    return quoted.str();
}

struct Edit {
    size_t length = 0;
    std::string replacement;
};

} // namespace

Document read(const std::string &content, const std::string &extension) {
    return parse(content, extension).document;
}

std::string patch(const std::string &content, const std::string &extension,
                  const Values &changes) {
    const auto layout = parse(content, extension);
    const bool yaml = extension == ".yml" || extension == ".yaml";
    const bool ini = extension == ".ini";
    const std::string separator = yaml ? ": " : ini ? "=" : " = ";
    std::string newline = content.find("\r\n") != npos ? "\r\n" : "\n";
    if (content.find('\n') == npos && content.find('\r') != npos)
        newline = "\r";
    std::map<size_t, Edit, std::greater<>> edits;
    std::map<std::string, std::string> additions;
    auto insertEntry = [&](const std::string &path, const std::string &entry) {
        if (!layout.sections.contains(path)) {
            additions[path] += newline + (yaml ? "  " : "") + entry;
            return;
        }
        const auto &section = layout.sections.at(path);
        if (section.start == npos)
            throw std::runtime_error("Unsupported preference section");
        auto &insert = edits[section.start].replacement;
        if (section.inline_map) {
            if (!insert.empty() && section.empty)
                insert += ", ";
            insert += section.prefix + entry + (section.empty ? "" : ", ");
        } else {
            insert += newline + section.prefix + entry;
        }
    };

    std::vector<std::string> authEntries;
    Values requested = changes;
    if (changes.contains("log_level") && layout.document.debug_forced)
        requested["print_debug_info"] = "0";
    // INI and YAML only load cache options when enable_cache is present.
    if ((ini || yaml) && !layout.spans.contains("enable_cache") &&
        (changes.contains("cache_subscription") || changes.contains("cache_config") ||
         changes.contains("cache_ruleset") || changes.contains("serve_cache_on_fetch_fail")))
        requested.try_emplace("enable_cache", "1");

    for (const auto &field : fields) {
        if (!requested.contains(field.name))
            continue;
        const auto &value = requested.at(field.name);
        if (layout.spans.contains(field.name)) {
            const auto span = layout.spans.at(field.name);
            if (span.start == npos)
                throw std::runtime_error("Ambiguous preference value");
            auto replacement = render(field, value, extension, content[span.start]);
            if (yaml && span.length == 0)
                replacement.insert(0, " ");
            edits[span.start] = {span.length, std::move(replacement)};
            continue;
        }

        const auto entry = (ini ? field.iniKey() : field.key) + separator +
                           render(field, value, extension, 0);
        const auto path = field.path(ini);
        if (field.subsection && !ini && !layout.sections.contains(path)) {
            if (yaml)
                authEntries.push_back(entry);
            else if (layout.sections.contains(field.section))
                insertEntry(field.section, std::string(field.subsection) + "." + entry);
            else
                insertEntry(path, entry);
        } else {
            insertEntry(path, entry);
        }
    }
    if (!authEntries.empty()) {
        const auto stats = layout.sections.find("statistics");
        const bool flow = stats != layout.sections.end() && stats->second.inline_map;
        const std::string indent = stats == layout.sections.end() ? "  " : stats->second.prefix;
        const std::string prefix = newline + indent + "  ";
        insertEntry("statistics", flow ? "dashboard_auth: {" + join(authEntries, ", ") + "}"
                                       : "dashboard_auth:" + prefix + join(authEntries, prefix));
    }
    std::string result = content;
    // Apply from the end so earlier offsets still refer to the input.
    for (const auto &[pos, edit] : edits)
        result.replace(pos, edit.length, edit.replacement);
    for (const auto &[section, entries] : additions) {
        if (!result.ends_with(newline))
            result += newline;
        result += (yaml ? section + ":" : "[" + section + "]") + entries;
    }
    if (!additions.empty() && content.ends_with(newline))
        result += newline;

    auto expected = layout.document.values;
    for (const auto &[key, value] : changes)
        expected.at(key) = value;
    const auto verified = read(result, extension);
    if (verified.values != expected || (changes.contains("log_level") && verified.debug_forced))
        throw std::runtime_error("Preference edit verification failed");
    return result;
}

} // namespace preference_editor
