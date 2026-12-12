#include "config/preference_editor.h"
#include "handler/proxy_policy.h"
#include "utils/file.h"
#include "utils/md5/md5_interface.h"
#include "utils/string.h"

#include <arpa/inet.h>
#include <curl/curl.h>
#include <algorithm>
#include <cctype>
#include <charconv>
#include <climits>
#include <cstdint>
#include <filesystem>
#include <iostream>
#include <nlohmann/json.hpp>
#include <string_view>
#include <sys/stat.h>
#include <unistd.h>

namespace {
namespace fs = std::filesystem;
using json = nlohmann::json;
using preference_editor::Values;

// LuCI numbers must survive a round trip through JavaScript and the target ABI.
constexpr uint64_t maxDownload = std::min<uint64_t>(LONG_MAX, 9007199254740991ULL);
constexpr uint64_t maxRulesets = std::min<uint64_t>(SIZE_MAX, 9007199254740991ULL);

json error(const char *code) {
    return {{"ok", false}, {"error_code", code}};
}

bool number(std::string &value, uint64_t min, uint64_t max) {
    uint64_t n;
    const auto end = value.data() + value.size();
    const auto parsed = std::from_chars(value.data(), end, n);
    if (parsed.ec != std::errc{} || parsed.ptr != end || n < min || n > max)
        return false;
    value = std::to_string(n);
    return true;
}

bool httpUrl(std::string &url, bool prefix) {
    const auto end = url.find("://");
    const auto scheme = toLower(url.substr(0, end));
    if (end == std::string::npos || (scheme != "http" && scheme != "https") ||
        url.size() == end + 3 || url[end + 3] == '/')
        return false;
    url.replace(0, end, scheme);
    if (prefix && url.find_first_of("?#") != std::string::npos)
        return false;
    CURLU *handle = curl_url();
    if (!handle)
        return false;
    const bool valid = curl_url_set(handle, CURLUPART_URL, url.c_str(),
                                    prefix ? CURLU_DISALLOW_USER : 0) == CURLUE_OK;
    curl_url_cleanup(handle);
    return valid;
}

bool proxyField(const std::string &key) {
    return key == "proxy_config" || key == "proxy_ruleset" || key == "proxy_subscription";
}

bool validChange(const std::string &key, std::string &value) {
    if (std::any_of(value.begin(), value.end(), [](unsigned char c) { return std::iscntrl(c); }))
        return false;
    if (key == "dashboard_auth_username")
        return value.find(':') == std::string::npos;
    if (key == "dashboard_auth_password")
        return true;
    if (key == "default_external_config")
        return value.find("://") == std::string::npos
                   ? value.find(':') == std::string::npos
                   : httpUrl(value, false);
    if (key == "managed_config_prefix")
        return value.empty() || httpUrl(value, true);
    if (key == "proxy_bypass")
        return ProxyBypassPolicy::parse(value).valid;
    if (proxyField(key))
        return value.find(' ') == std::string::npos && ProxyPolicy::parse(value).valid;
    if (key == "request_deadline_ms")
        return number(value, 100, 300000);
    if (key == "max_allowed_download_size")
        return number(value, 0, maxDownload);
    if (key == "max_allowed_rulesets")
        return number(value, 0, maxRulesets);
    if (key == "statistics_flush_interval")
        return number(value, 1, INT_MAX);
    if (key == "cache_subscription" || key == "cache_config" || key == "cache_ruleset")
        return number(value, 0, INT_MAX);
    if (key == "listen_address") {
        in6_addr address{};
        return value == "localhost" ||
               inet_pton(AF_INET, value.c_str(), &address) == 1 ||
               inet_pton(AF_INET6, value.c_str(), &address) == 1;
    }
    if (key == "listen_port")
        return number(value, 1, 65535);
    value = toLower(value);
    if (key == "security_profile")
        return value == "lan" || value == "public" || value == "strict";
    if (key == "resource_control")
        return value == "compat" || value == "adaptive" || value == "force_max";
    if (key == "log_level")
        return value == "info" || value == "warn" || value == "error" ||
               value == "fatal" || value == "verbose" || value == "debug";
    if (key == "statistics_enabled" || key == "allow_public_upload" ||
        key == "fallback_to_default_external_config" || key == "skip_failed_links" ||
        key == "enable_cache" || key == "serve_cache_on_fetch_fail" ||
        key == "async_fetch_ruleset" || key == "enable_request_coalescing" ||
        key == "dashboard_auth_enabled") {
        if (value == "true" || value == "on" || value == "yes")
            value = "1";
        if (value == "false" || value == "off" || value == "no")
            value = "0";
        return value == "0" || value == "1";
    }
    return false;
}

bool sensitive(const std::string &key, const std::string &value) {
    if (key == "dashboard_auth_password")
        return true;
    if (proxyField(key))
        return value.find_first_of("@?#") != std::string::npos ||
               startsWith(toLower(trimWhitespace(value, true, true)), "cors:");
    if (key != "default_external_config" && key != "managed_config_prefix")
        return false;
    // An @ in a jsDelivr path identifies a revision, not URL credentials.
    const size_t scheme = value.find("://");
    return value.find_first_of("?#") != std::string::npos ||
           startsWith(toLower(trimWhitespace(value, true, true)), "data:") ||
           (scheme != std::string::npos && value.find('@', scheme + 3) < value.find('/', scheme + 3));
}

// fileWrite preserves permissions. Older operator-created files can be world-readable.
bool makePrivate(const fs::path &file) {
    struct stat st{};
    if (lstat(file.c_str(), &st) || !S_ISREG(st.st_mode) ||
        st.st_uid != geteuid() || st.st_nlink != 1)
        return false;
    return !(st.st_mode & 0077) || chmod(file.c_str(), 0600) == 0;
}

bool backup(const std::string &path, const std::string &data) {
    if (data.empty() || fs::is_symlink(path))
        return false;
    if (fs::exists(path)) {
        if (!fs::is_regular_file(path))
            return false;
        if (fileGet(path) == data)
            return true;
        // An older package may have reintroduced overrides after a rollback.
        const auto copy = path + "." + getMD5(data);
        if (fs::is_symlink(copy))
            return false;
        return fs::exists(copy) ? fs::is_regular_file(copy) && fileGet(copy) == data
                                : fileWrite(copy, data, true) == 0;
    }
    return fileWrite(path, data, true) == 0;
}

json preferences(const std::string &action, const fs::path &file,
                 const std::string &expected, const std::string &input) {
    const std::string ext = file.extension();
    if (file.parent_path() != "/etc/subconverter" || fs::is_symlink(file) ||
        (ext != ".toml" && ext != ".ini" && ext != ".yml" && ext != ".yaml"))
        return error("unsupported_path");

    const bool missing = !fs::exists(file);
    const auto example = "/opt/subconverter-extended/base/pref.example" +
                         (ext == ".yaml" ? std::string(".yml") : ext);
    const fs::path source = missing ? fs::path(example) : file;
    if (!fs::is_regular_file(source))
        return error("read_failed");
    const auto text = fileGet(source.string());
    if (text.empty())
        return error("invalid_preferences");

    // This is a change token, not an authentication credential.
    auto revision = (missing ? "template-" : "") + getMD5(text);
    const bool migrate = action == "migrate";
    if (action == "save" && expected != revision)
        return error("preferences_changed");

    Values changes;
    if (migrate || action == "save") {
        const auto request = json::parse(input);
        if (!request.is_object())
            return error("invalid_setting");
        for (const auto &[name, item] : request.items()) {
            if (!item.is_string())
                return error("invalid_setting");
            auto value = item.get<std::string>();
            if (name == "dashboard_auth_password" && value.empty())
                continue;
            if (!validChange(name, value)) {
                if (proxyField(name))
                    return error("invalid_proxy");
                if (name == "proxy_bypass")
                    return error("invalid_proxy_bypass");
                if (name == "managed_config_prefix")
                    return error("invalid_managed_prefix");
                return error("invalid_setting");
            }
            changes.emplace(name, value);
        }
    }

    const auto updated = changes.empty() ? text : preference_editor::patch(text, ext, changes);
    auto document = preference_editor::read(updated, ext);
    auto &values = document.values;
    if (action != "read" && !validChange("resource_control", values.at("resource_control")))
        return error("invalid_setting");
    if (action == "save" && values.at("statistics_enabled") == "1" &&
        values.at("dashboard_auth_enabled") == "1") {
        const auto &user = values.at("dashboard_auth_username");
        const auto &password = values.at("dashboard_auth_password");
        if (user.empty() || password.empty())
            return error("dashboard_credentials_required");
        // The dashboard accepts at most 1024 bytes including "Basic " and Base64 padding.
        if (user.find(':') != std::string::npos || user.size() + password.size() + 1 > 762)
            return error("invalid_dashboard_credentials");
    }
    const bool write = action != "read" && (missing || updated != text);
    if (migrate && (!backup(file.string() + ".uci-v1.bak", fileGet("/etc/config/subconverter-extended")) ||
                    (!missing && !backup(file.string() + ".pre-luci.bak", text))))
        return error("backup_failed");

    json redacted = json::array();
    for (auto &[key, value] : values) {
        if (!value.empty() && sensitive(key, value)) {
            redacted.push_back(key);
            value.clear();
        }
    }
    if (write) {
        if (!missing && !redacted.empty() && !makePrivate(file))
            return error("private_file_required");
        if (fileWrite(file.string(), updated, true) != 0)
            return error("write_failed");
        revision = getMD5(updated);
    }
    return {{"ok", true}, {"revision", revision}, {"missing", missing && !write},
            {"values", values}, {"debug_forced", document.debug_forced}, {"redacted", redacted},
            {"max_download_bytes", maxDownload}, {"max_rulesets", maxRulesets}};
}
} // namespace

int main(int argc, char **argv) {
    umask(0077);
    json result = error("invalid_request");
    try {
        if (argc == 3 && std::string_view(argv[1]) == "read")
            result = preferences("read", argv[2], "", "");
        else if (argc == 4 && std::string_view(argv[1]) == "save") {
            std::string changes;
            std::getline(std::cin, changes);
            result = preferences("save", argv[2], argv[3], changes);
        }
        else if (argc == 4 && std::string_view(argv[1]) == "migrate")
            result = preferences("migrate", argv[2], "", argv[3]);
        std::cout << result.dump() << '\n';
    } catch (const std::exception &) {
        // Parser diagnostics may contain credentials or entire source lines.
        std::cout << error("invalid_preferences").dump() << '\n';
        return 1;
    }
    return result.at("ok") ? 0 : 1;
}
