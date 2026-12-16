#include "cache_storage.h"

#include <cerrno>
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <mutex>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "handler/settings.h"
#include "handler/settings_view.h"
#include "utils/file.h"

std::shared_mutex cache_files_mutex;

namespace {

constexpr const char *cache_directory = "cache";

// Writers serialize inventories and count new bytes conservatively between
// scans. Readers only synchronize with publication or removal of a file group.
class CacheSpace {
    using Clock = std::chrono::steady_clock;
    struct Entry {
        std::array<uintmax_t, 3> sizes{};
        std::array<bool, 3> present{};
        std::filesystem::file_time_type modified = std::filesystem::file_time_type::min();
    };
    uintmax_t limit_ = 0, remaining_ = 0;
    Clock::time_point next_inventory_{};

public:
    bool reserve(const std::string &body_path, uintmax_t bytes) {
        const auto now = Clock::now();
        if (now >= next_inventory_ || (bytes <= limit_ && bytes > remaining_))
            return inventory(body_path, bytes, now);
        if (bytes > remaining_) return false;
        remaining_ -= bytes;
        return true;
    }

private:
    bool inventory(const std::string &body_path, uintmax_t bytes, Clock::time_point now) {
        namespace fs = std::filesystem;
        static constexpr std::array suffixes{"", "_header", "_header_invalid"};
        std::error_code ec;
        const auto space = fs::space(cache_directory, ec);
        if (ec) return false;
        limit_ = std::min<uintmax_t>(256ULL << 20, space.capacity / 8);
        std::unordered_map<std::string, Entry> entries;
        fs::directory_iterator it(cache_directory, ec), end;
        uintmax_t total = 0;
        for (; !ec && it != end; it.increment(ec)) {
            const auto filename = it->path().filename().u8string();
            std::string name(filename.begin(), filename.end());
            const auto prefix = name.starts_with(public_cache_prefix) ? sizeof(public_cache_prefix) - 1 : 0;
            const auto key_size = prefix + 32;
            if (name.size() < key_size || name.find_first_not_of("0123456789abcdef", prefix) < key_size)
                continue;
            const auto suffix = std::find(suffixes.begin(), suffixes.end(), std::string_view(name).substr(key_size));
            if (suffix == suffixes.end() || !fs::is_regular_file(it->symlink_status(ec))) continue;
            const auto size = it->file_size(ec);
            if (ec) break;
            const auto modified = it->last_write_time(ec);
            if (ec) break;
            auto &entry = entries[name.substr(0, key_size)];
            const auto part = suffix - suffixes.begin();
            entry.present[part] = true;
            entry.sizes[part] = size;
            if (!part || !entry.present[0]) entry.modified = modified;
            total += size;
        }
        if (ec) return false;
        const auto &settings = effectiveSettings();
        const auto max_age = std::chrono::seconds(std::max({settings.cacheRuleset,
            settings.cacheConfig, settings.cacheSubscription, 1}));
        const auto cutoff = fs::file_time_type::clock::now() - max_age;
        const auto current = fs::path(body_path).filename().string();
        auto existing = entries.find(current);
        const uintmax_t incoming = bytes <= limit_ ? bytes : 0;
        const uintmax_t replaced = bytes > limit_ || existing == entries.end() ? 0 :
            existing->second.sizes[0] + existing->second.sizes[1];
        const auto fits = [&] { return total - replaced <= limit_ - incoming; };
        const bool pressure = !fits();
        std::vector<decltype(entries)::const_iterator> oldest;
        auto remove_group = [&](auto entry) {
            std::unique_lock lock(cache_files_mutex);
            for (size_t i = 0; i < suffixes.size(); ++i) {
                if (!entry->second.present[i]) continue;
                if (fs::remove(fs::path(cache_directory) / (entry->first + suffixes[i]), ec))
                    total -= entry->second.sizes[i];
                else if (ec) break;
            }
        };
        for (auto entry = entries.cbegin(); entry != entries.cend(); ++entry) {
            if (entry->first == current && bytes <= limit_) continue;
            const Entry &group = entry->second;
            const bool expired = group.modified < cutoff &&
                (!settings.serveCacheOnFetchFail || !group.present[0]);
            if (expired || group.sizes[0] + group.sizes[1] + group.sizes[2] > limit_)
                remove_group(entry);
            else if (pressure)
                oldest.push_back(entry);
        }
        if (!fits()) {
            std::sort(oldest.begin(), oldest.end(), [](auto a, auto b) {
                return a->second.modified < b->second.modified;
            });
            const auto target = std::max(limit_ - limit_ / 4, incoming) - incoming;
            for (const auto entry : oldest) {
                if (total - replaced <= target) break;
                remove_group(entry);
            }
        }
        next_inventory_ = now + std::chrono::minutes(5);
        // Also cover the original size if a replacement fails partway.
        remaining_ = limit_ - std::min(limit_, total + (incoming > replaced ? incoming - replaced : 0));
        return bytes <= limit_ && fits();
    }
};

std::string invalidationPath(const std::string &header_path) {
    return header_path + "_invalid";
}

bool removeInvalidation(const std::string &path) {
    errno = 0;
    return std::remove(path.c_str()) == 0 || errno == ENOENT;
}

bool invalidationPresent(const std::string &path) {
    std::error_code error;
    const bool exists = std::filesystem::exists(path, error);
    // A marker that cannot be inspected must fail closed: cached headers are
    // optional metadata, so omitting them is safer than pairing stale values.
    return exists || static_cast<bool>(error);
}

} // namespace

std::string readCacheFile(const std::string &path) {
    return fileGetWithin(path, cache_directory);
}

CacheUpdateResult updateCacheFiles(const std::string &body_path,
                                   const std::string &header_path,
                                   const std::string &body,
                                   const std::string &headers) {
    const std::string invalidation_path = invalidationPath(header_path);
    if(!isPathInScope(body_path, cache_directory) ||
       !isPathInScope(header_path, cache_directory) ||
       !isPathInScope(invalidation_path, cache_directory))
        return CacheUpdateResult::Unchanged;
    static std::mutex writers;
    static CacheSpace space;
    std::lock_guard writer(writers);
    if (!space.reserve(body_path, body.size() + headers.size()))
        return CacheUpdateResult::NotStored;
    std::unique_lock lock(cache_files_mutex);
    const bool invalidation_was_present =
        invalidationPresent(invalidation_path);
    const FileCommitResult invalidation_result = static_cast<FileCommitResult>(
        fileWrite(invalidation_path, "invalid\n", true));
    if(invalidation_result != FileCommitResult::Durable)
        return invalidationPresent(invalidation_path)
                   ? CacheUpdateResult::UnchangedHeadersInvalidated
                   : CacheUpdateResult::Unchanged;

    const FileCommitResult body_result =
        static_cast<FileCommitResult>(fileWrite(body_path, body, true));
    if(fileCommitFailed(body_result)) {
        if(invalidation_was_present)
            return CacheUpdateResult::UnchangedHeadersInvalidated;
        return removeInvalidation(invalidation_path)
                   ? CacheUpdateResult::Unchanged
                   : CacheUpdateResult::UnchangedHeadersInvalidated;
    }
    if(body_result == FileCommitResult::CommittedUnsynced)
        return CacheUpdateResult::BodyCommittedUnsynced;

    const FileCommitResult header_result =
        static_cast<FileCommitResult>(fileWrite(header_path, headers, true));
    if(header_result != FileCommitResult::Durable)
        return CacheUpdateResult::HeadersInvalidated;

    return removeInvalidation(invalidation_path)
               ? CacheUpdateResult::Complete
               : CacheUpdateResult::HeadersInvalidated;
}

std::string readCachedResponseHeaders(const std::string &header_path) {
    if(invalidationPresent(invalidationPath(header_path)))
        return "";
    return readCacheFile(header_path);
}
