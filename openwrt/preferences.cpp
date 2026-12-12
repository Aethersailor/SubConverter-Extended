#include "config/preference_editor.h"
#include "utils/file.h"
#include "utils/md5/md5_interface.h"

#include <arpa/inet.h>
#include <cctype>
#include <charconv>
#include <filesystem>
#include <iostream>
#include <nlohmann/json.hpp>
#include <string_view>

namespace {
namespace fs = std::filesystem;
using json = nlohmann::json;
using preference_editor::Values;

json error(const char *code) {
    return {{"ok", false}, {"error_code", code}};
}

bool validChange(const std::string &key, std::string &value) {
    if (key == "listen_address") {
        in6_addr address{};
        return value == "localhost" ||
               inet_pton(AF_INET, value.c_str(), &address) == 1 ||
               inet_pton(AF_INET6, value.c_str(), &address) == 1;
    }
    if (key == "listen_port") {
        unsigned port;
        const auto end = value.data() + value.size();
        const auto parsed = std::from_chars(value.data(), end, port);
        if (parsed.ec != std::errc{} || parsed.ptr != end || !port || port > 65535)
            return false;
        value = std::to_string(port);
        return true;
    }
    for (char &c : value)
        c = std::tolower(static_cast<unsigned char>(c));
    if (key == "security_profile")
        return value == "lan" || value == "public" || value == "strict";
    if (key == "resource_control")
        return value == "compat" || value == "adaptive" || value == "force_max";
    if (key == "log_level")
        return value == "info" || value == "warn" || value == "error" ||
               value == "fatal" || value == "verbose" || value == "debug";
    if (key == "statistics_enabled" || key == "allow_public_upload") {
        if (value == "true" || value == "on" || value == "yes")
            value = "1";
        if (value == "false" || value == "off" || value == "no")
            value = "0";
        return value == "0" || value == "1";
    }
    return false;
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
            if (value.find('\0') != std::string::npos || !validChange(name, value))
                return error("invalid_setting");
            changes.emplace(name, value);
        }
    }

    const auto updated = changes.empty() ? text : preference_editor::patch(text, ext, changes);
    auto document = preference_editor::read(updated, ext);
    if (action != "read" &&
        !validChange("resource_control", document.values.at("resource_control")))
        return error("invalid_setting");
    const bool write = action != "read" && (missing || updated != text);
    if (migrate && (!backup(file.string() + ".uci-v1.bak", fileGet("/etc/config/subconverter-extended")) ||
                    (!missing && !backup(file.string() + ".pre-luci.bak", text))))
        return error("backup_failed");

    if (write) {
        if (fileWrite(file.string(), updated, true) != 0)
            return error("write_failed");
        revision = getMD5(updated);
    }
    return {{"ok", true}, {"revision", revision}, {"missing", missing && !write},
            {"values", document.values}, {"debug_forced", document.debug_forced}};
}
} // namespace

int main(int argc, char **argv) {
    umask(0077);
    json result = error("invalid_request");
    try {
        if (argc == 3 && std::string_view(argv[1]) == "read")
            result = preferences("read", argv[2], "", "");
        else if (argc == 5 && std::string_view(argv[1]) == "save")
            result = preferences("save", argv[2], argv[3], argv[4]);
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
