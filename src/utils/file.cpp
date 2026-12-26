#include <algorithm>
#include <atomic>
#include <array>
#include <cerrno>
#include <climits>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <cstdio>
#include <cwctype>
#include <cwchar>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <string_view>
#include <sys/stat.h>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <fcntl.h>
#include <io.h>
#include <process.h>
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#ifdef __linux__
#include <sys/xattr.h>
#endif
#endif

#include "utils/file.h"
#include "utils/bounded_output.h"

#ifdef USE_MIHOMO_PARSER
#include <fstream>
#include <unordered_map>
#include <unordered_set>
#include <nlohmann/json.hpp>
#include "parser/mihomo_bridge.h"
#ifdef __linux__
#include <sys/auxv.h>
#endif
#endif

namespace {

#ifndef S_ISREG
#if defined(S_IFMT) && defined(S_IFREG)
#define S_ISREG(m) (((m) & S_IFMT) == S_IFREG)
#elif defined(_S_IFMT) && defined(_S_IFREG)
#define S_ISREG(m) (((m) & _S_IFMT) == _S_IFREG)
#else
#define S_ISREG(m) (((m) & 0170000) == 0100000)
#endif
#endif

bool pathComponentEqual(const std::filesystem::path &left,
                        const std::filesystem::path &right) {
    // Windows paths have already been resolved to their stored names. Keep
    // distinct names distinct on case-sensitive Windows directories as well.
    return left == right;
}

std::filesystem::path canonicalScopePath(const std::filesystem::path &path,
                                          std::error_code &error) {
#ifdef _WIN32
    // MinGW's weakly_canonical does not resolve Windows directory junctions.
    // Resolve the existing ancestor through a handle, retaining missing suffixes
    // for callers which check a cache path before creating its files.
    std::filesystem::path existing = path;
    // MinGW's absolute() also misparses the native extended-path prefix.
    if(path.native().compare(0, 4, L"\\\\?\\") != 0)
        existing = std::filesystem::absolute(path, error);
    if(error)
        return {};
    std::vector<std::filesystem::path> suffix;
    for(;;) {
        HANDLE raw_handle = CreateFileW(
            existing.c_str(), 0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, nullptr);
        if(raw_handle == INVALID_HANDLE_VALUE) {
            const DWORD failure = GetLastError();
            const DWORD attributes = GetFileAttributesW(existing.c_str());
            const std::filesystem::path parent = existing.parent_path();
            if((failure != ERROR_FILE_NOT_FOUND &&
                failure != ERROR_PATH_NOT_FOUND) ||
               (attributes != INVALID_FILE_ATTRIBUTES &&
                (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0) ||
               parent.empty() || parent == existing) {
                error = std::error_code(failure, std::system_category());
                return {};
            }
            if(!existing.filename().empty())
                suffix.push_back(existing.filename());
            existing = parent;
            continue;
        }
        const std::unique_ptr<void, decltype(&CloseHandle)> handle(raw_handle,
                                                                 CloseHandle);
        const DWORD flags = FILE_NAME_NORMALIZED | VOLUME_NAME_DOS;
        const DWORD required =
            GetFinalPathNameByHandleW(handle.get(), nullptr, 0, flags);
        if(required == 0) {
            error = std::error_code(GetLastError(), std::system_category());
            return {};
        }
        std::wstring resolved(required, L'\0');
        const DWORD length = GetFinalPathNameByHandleW(
            handle.get(), resolved.data(), required, flags);
        if(length == 0 || length >= required) {
            error = std::error_code(length == 0 ? GetLastError()
                                                : ERROR_INSUFFICIENT_BUFFER,
                                    std::system_category());
            return {};
        }
        resolved.resize(length);
        std::filesystem::path result(resolved);
        for(auto component = suffix.rbegin(); component != suffix.rend();
            ++component)
            result /= *component;
        error.clear();
        return result.lexically_normal();
    }
#else
    const std::filesystem::path absolute =
        std::filesystem::absolute(path, error);
    if(error)
        return {};
    return std::filesystem::weakly_canonical(absolute, error);
#endif
}

std::atomic<std::uint64_t> temporary_file_counter {0};
constexpr std::size_t file_lock_stripe_count = 64;
std::array<std::mutex, file_lock_stripe_count> file_write_mutexes;

bool removeTemporaryFile(const std::filesystem::path &path) {
    std::error_code error;
    if(std::filesystem::remove(path, error) && !error)
        return true;
    if(error)
        return false;
    return !std::filesystem::exists(path, error) && !error;
}

void reportTemporaryFileRemaining(bool committed) {
    std::fputs(committed
                   ? "FILE_ATOMIC_COMMIT_TEMPORARY_REMAINING "
                     "new_file_visible=true durability=unconfirmed\n"
                   : "FILE_ATOMIC_WRITE_FAILED "
                     "temporary_file_remaining=true new_file_visible=false\n",
               stderr);
}

struct TargetState {
    bool exists = false;
#ifdef _WIN32
    DWORD volume_serial = 0;
    DWORD file_index_high = 0;
    DWORD file_index_low = 0;
    DWORD file_size_high = 0;
    DWORD file_size_low = 0;
    FILETIME last_write_time {};
#else
    dev_t device = 0;
    ino_t inode = 0;
    mode_t mode = 0;
    uid_t owner = 0;
    gid_t group = 0;
    off_t size = 0;
    timespec modified {};
    timespec changed {};
#endif
};

std::size_t fileLockStripe(const std::filesystem::path &path) {
#ifdef _WIN32
    std::wstring key = path.native();
    for(wchar_t &character : key)
        character = static_cast<wchar_t>(std::towlower(character));
    return std::hash<std::wstring>{}(key) % file_lock_stripe_count;
#else
    return std::hash<std::string>{}(path.native()) % file_lock_stripe_count;
#endif
}

#ifndef _WIN32
timespec modifiedTime(const struct stat &status) {
#ifdef __APPLE__
    return status.st_mtimespec;
#else
    return status.st_mtim;
#endif
}

timespec changedTime(const struct stat &status) {
#ifdef __APPLE__
    return status.st_ctimespec;
#else
    return status.st_ctim;
#endif
}

bool sameTime(const timespec &left, const timespec &right) {
    return left.tv_sec == right.tv_sec && left.tv_nsec == right.tv_nsec;
}
#endif

class TemporaryFileGuard {
  public:
    explicit TemporaryFileGuard(std::filesystem::path path)
        : path_(std::move(path)) {}

    ~TemporaryFileGuard() {
        if(!active_)
            return;
        removeNow(false);
    }

    void dismiss() { active_ = false; }
    bool removeNow(bool committed) {
        if(!active_)
            return true;
        const bool removed = removeTemporaryFile(path_);
        active_ = false;
        if(!removed)
            reportTemporaryFileRemaining(committed);
        return removed;
    }

  private:
    std::filesystem::path path_;
    bool active_ = true;
};

std::filesystem::path fileSystemPath(const std::string &path,
                                     std::error_code &error) {
    error.clear();
    if(path.empty() || path.find('\0') != std::string::npos) {
        error = std::make_error_code(std::errc::invalid_argument);
        return {};
    }
    try {
        return std::filesystem::path(path);
    } catch(const std::filesystem::filesystem_error &exception) {
        error = exception.code();
        return {};
    }
}

std::FILE *openNativeFile(const std::filesystem::path &native_path) {
#ifdef _WIN32
    // Use the same path interpretation as canonical containment and writes.
    // Passing the original bytes to fopen would reinterpret UTF-8 as CP_ACP.
    return _wfopen(native_path.c_str(), L"rb");
#else
    return std::fopen(native_path.c_str(), "rb");
#endif
}

std::size_t writeFile(const void *data, std::size_t size, std::size_t count,
                      std::FILE *file) {
    return std::fwrite(data, size, count, file);
}

int flushFile(std::FILE *file) {
    return std::fflush(file);
}

int closeFile(std::FILE *file) {
    return std::fclose(file);
}

int syncFile(std::FILE *file) {
#ifdef _WIN32
    return _commit(_fileno(file));
#else
    return ::fsync(fileno(file));
#endif
}

int syncParentDirectory(const std::filesystem::path &target) {
#ifdef _WIN32
    // ReplaceFileW and first-create MoveFileExW use write-through semantics.
    // Windows does not expose a portable directory fsync equivalent.
    (void)target;
    return 0;
#else
    int flags = O_RDONLY | O_CLOEXEC;
#ifdef O_DIRECTORY
    flags |= O_DIRECTORY;
#endif
    const int descriptor = ::open(target.parent_path().c_str(), flags);
    if(descriptor < 0)
        return -1;
    const int sync_result = ::fsync(descriptor);
    const int close_result = ::close(descriptor);
    return sync_result == 0 && close_result == 0 ? 0 : -1;
#endif
}

std::filesystem::path resolvedWriteTarget(const std::string &path,
                                          std::error_code &error) {
    const std::filesystem::path native_path = fileSystemPath(path, error);
    if(error)
        return {};
    std::filesystem::path absolute = std::filesystem::absolute(native_path, error);
    if(error)
        return {};
    const std::filesystem::file_status link_status =
        std::filesystem::symlink_status(absolute, error);
    if(error && error != std::errc::no_such_file_or_directory)
        return {};
    error.clear();
    if(std::filesystem::is_symlink(link_status)) {
        std::filesystem::path link_target =
            std::filesystem::read_symlink(absolute, error);
        if(error)
            return {};
        if(link_target.is_relative())
            link_target = absolute.parent_path() / link_target;
        return std::filesystem::weakly_canonical(link_target, error);
    }
    return std::filesystem::weakly_canonical(absolute, error);
}

#ifdef _WIN32
bool windowsFileIdentity(const std::filesystem::path &path,
                         BY_HANDLE_FILE_INFORMATION &information) {
    HANDLE handle = CreateFileW(
        path.c_str(), FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if(handle == INVALID_HANDLE_VALUE)
        return false;
    const BOOL result = GetFileInformationByHandle(handle, &information);
    CloseHandle(handle);
    return result != FALSE;
}
#endif

bool inspectTarget(const std::filesystem::path &path, TargetState &state,
                   bool for_write = true) {
#ifdef _WIN32
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if(attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = GetLastError();
        if(error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            state = TargetState{};
            return true;
        }
        return false;
    }
    if((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
        return false;
    if(for_write && _waccess(path.c_str(), 2) != 0)
        return false;
    BY_HANDLE_FILE_INFORMATION information {};
    if(!windowsFileIdentity(path, information) || information.nNumberOfLinks > 1)
        return false;
    state.exists = true;
    state.volume_serial = information.dwVolumeSerialNumber;
    state.file_index_high = information.nFileIndexHigh;
    state.file_index_low = information.nFileIndexLow;
    state.file_size_high = information.nFileSizeHigh;
    state.file_size_low = information.nFileSizeLow;
    state.last_write_time = information.ftLastWriteTime;
    return true;
#else
    struct stat information {};
    if(::stat(path.c_str(), &information) != 0) {
        if(errno == ENOENT) {
            state = TargetState{};
            return true;
        }
        return false;
    }
    if(!S_ISREG(information.st_mode) || information.st_nlink > 1 ||
       (for_write && ::access(path.c_str(), W_OK) != 0))
        return false;
    state.exists = true;
    state.device = information.st_dev;
    state.inode = information.st_ino;
    state.mode = information.st_mode;
    state.owner = information.st_uid;
    state.group = information.st_gid;
    state.size = information.st_size;
    state.modified = modifiedTime(information);
    state.changed = changedTime(information);
    return true;
#endif
}

bool targetUnchanged(const std::filesystem::path &path,
                     const TargetState &expected) {
    if(!expected.exists) {
        std::error_code error;
        return !std::filesystem::exists(path, error) && !error;
    }
#ifdef _WIN32
    BY_HANDLE_FILE_INFORMATION information {};
    return windowsFileIdentity(path, information) &&
           information.nNumberOfLinks == 1 &&
           information.dwVolumeSerialNumber == expected.volume_serial &&
           information.nFileIndexHigh == expected.file_index_high &&
           information.nFileIndexLow == expected.file_index_low &&
           information.nFileSizeHigh == expected.file_size_high &&
           information.nFileSizeLow == expected.file_size_low &&
           CompareFileTime(&information.ftLastWriteTime,
                           &expected.last_write_time) == 0;
#else
    struct stat information {};
    return ::stat(path.c_str(), &information) == 0 &&
           information.st_nlink == 1 && information.st_dev == expected.device &&
           information.st_ino == expected.inode &&
           information.st_size == expected.size &&
           sameTime(modifiedTime(information), expected.modified) &&
           sameTime(changedTime(information), expected.changed);
#endif
}

#ifdef USE_MIHOMO_PARSER
namespace fs = std::filesystem;

struct FactoryResource {
    fs::path source;
    fs::path canonical_source;
    std::string original_digest;
    bool legacy = false;
    std::mutex mutex;
    TargetState checked;
    bool original = false;
};

// Only paths added or changed since the original installation need a lookup.
// This index is built from package metadata, never by walking the data tree.
std::unordered_map<fs::path, FactoryResource> factory_resources;
std::unordered_set<fs::path> factory_names;

fs::path factoryName(const fs::path &path) {
#ifdef _WIN32
    auto name = path.filename().native();
    for(auto &c : name)
        c = static_cast<wchar_t>(std::towlower(c));
    return name;
#else
    return path.filename();
#endif
}

FactoryResource *factoryResource(const fs::path &path) {
    if(factory_names.empty() || !factory_names.contains(factoryName(path)))
        return nullptr;
    std::error_code error;
    const auto resolved = canonicalScopePath(path, error);
    if(error)
        return nullptr;
    auto item = factory_resources.find(resolved);
    if(item == factory_resources.end())
        return nullptr;
    auto &resource = item->second;
    // A package entry must not redirect a scoped read through a symlink or
    // Windows junction. Only ever open a path derived from the package index.
    if(canonicalScopePath(resource.source, error) != resource.canonical_source || error ||
       !fs::is_regular_file(resource.source, error))
        return nullptr;
    return &resource;
}

bool missingNewResource(const fs::path &path, const FactoryResource &resource) {
    std::error_code error;
    return resource.original_digest.empty() &&
           fs::symlink_status(path, error).type() == fs::file_type::not_found;
}

// A local override can be arbitrarily large. Only small, ordinary files can
// be the factory copies shipped to date. Larger files use normal local reads.
constexpr std::size_t maxFactoryComparison = 1 << 20;

std::FILE *openFactoryResource(const fs::path &path, FactoryResource &resource,
                               std::size_t max_bytes) {
    if(resource.original_digest.empty())
        return openNativeFile(missingNewResource(path, resource) ? resource.source : path);

    std::lock_guard lock(resource.mutex);
    const bool cached = resource.checked.exists && targetUnchanged(path, resource.checked);
    TargetState identity;
    if(!cached && (!inspectTarget(path, identity, false) || !identity.exists))
        return openNativeFile(path);
    // Always check access to the original, including after ACL changes.
    std::unique_ptr<std::FILE, decltype(&closeFile)> local(openNativeFile(path), closeFile);
    if(!local)
        return nullptr;
    if(!cached) {
        if(std::fseek(local.get(), 0, SEEK_END) != 0)
            return nullptr;
        const long size = std::ftell(local.get());
        if(size < 0 || std::fseek(local.get(), 0, SEEK_SET) != 0)
            return nullptr;
        if(static_cast<std::size_t>(size) > max_bytes)
            throw BoundedOutputExceeded();
        bool matched = false;
        if(static_cast<std::size_t>(size) <= maxFactoryComparison) {
            if(max_bytes != SIZE_MAX)
                reserveBoundedOutputBytes(static_cast<std::size_t>(size) + 1);
            std::string content(static_cast<std::size_t>(size), '\0');
            if(std::fread(content.data(), 1, content.size(), local.get()) != content.size() ||
               std::fseek(local.get(), 0, SEEK_SET) != 0)
                return nullptr;
            matched = mihomo::matchesFactoryCopy(content, resource.original_digest, resource.legacy);
        }
        if(!targetUnchanged(path, identity))
            return local.release();
        resource.checked = identity;
        resource.original = matched;
    }
    if(resource.original) {
        if(auto *factory = openNativeFile(resource.source))
            return factory;
    }
    return local.release();
}
#endif

std::FILE *openReadFile(const std::string &path,
                        [[maybe_unused]] std::size_t max_bytes = SIZE_MAX) {
    std::error_code error;
    const auto native = fileSystemPath(path, error);
    if(error)
        return nullptr;
#ifdef USE_MIHOMO_PARSER
    if(auto *resource = factoryResource(native))
        return openFactoryResource(native, *resource, max_bytes);
#endif
    return openNativeFile(native);
}

std::uint64_t processId() {
#ifdef _WIN32
    return static_cast<std::uint64_t>(_getpid());
#else
    return static_cast<std::uint64_t>(::getpid());
#endif
}

std::FILE *openUniqueTemporaryFile(const std::filesystem::path &target,
                                   std::filesystem::path &temporary_path,
                                   bool &temporary_cleanup_failed) {
    temporary_cleanup_failed = false;
    const std::filesystem::path parent = target.parent_path();
    for(unsigned int attempt = 0; attempt < 128; ++attempt) {
        const std::uint64_t counter = temporary_file_counter.fetch_add(1);
#ifdef _WIN32
        const std::wstring name = L"." + target.filename().wstring() +
                                  L".subconverter-tmp-" +
                                  std::to_wstring(processId()) + L"-" +
                                  std::to_wstring(counter);
#else
        const std::string name = "." + target.filename().string() +
                                 ".subconverter-tmp-" +
                                 std::to_string(processId()) + "-" +
                                 std::to_string(counter);
#endif
        temporary_path = parent / name;
#ifdef _WIN32
        const int descriptor = _wopen(
            temporary_path.c_str(),
            _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY | _O_NOINHERIT,
            _S_IREAD | _S_IWRITE);
        if(descriptor >= 0) {
            std::FILE *file = _fdopen(descriptor, "wb");
            if(file)
                return file;
            _close(descriptor);
            if(!removeTemporaryFile(temporary_path)) {
                temporary_cleanup_failed = true;
                reportTemporaryFileRemaining(false);
            }
            return nullptr;
        }
        if(errno != EEXIST)
            return nullptr;
#else
        const int descriptor = ::open(
            temporary_path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC,
            S_IRUSR | S_IWUSR | S_IRGRP | S_IROTH);
        if(descriptor >= 0) {
            std::FILE *file = fdopen(descriptor, "wb");
            if(file)
                return file;
            ::close(descriptor);
            if(!removeTemporaryFile(temporary_path)) {
                temporary_cleanup_failed = true;
                reportTemporaryFileRemaining(false);
            }
            return nullptr;
        }
        if(errno != EEXIST)
            return nullptr;
#endif
    }
    return nullptr;
}

bool copyFileToStream(const std::filesystem::path &source, std::FILE *output) {
    std::FILE *input =
#ifdef _WIN32
        _wfopen(source.c_str(), L"rb");
#else
        std::fopen(source.c_str(), "rb");
#endif
    if(!input)
        return false;
    char buffer[64 * 1024];
    bool success = true;
    while(true) {
        const std::size_t count = std::fread(buffer, 1, sizeof(buffer), input);
        std::size_t offset = 0;
        while(offset < count) {
            const std::size_t written =
                writeFile(buffer + offset, 1, count - offset, output);
            if(written == 0) {
                success = false;
                break;
            }
            offset += written;
        }
        if(!success || count < sizeof(buffer)) {
            if(std::ferror(input))
                success = false;
            break;
        }
    }
    if(std::fclose(input) != 0)
        success = false;
    return success;
}

bool writeStringToStream(const std::string &content, std::FILE *output) {
    std::size_t offset = 0;
    while(offset < content.size()) {
        const std::size_t written =
            writeFile(content.data() + offset, 1, content.size() - offset,
                      output);
        if(written == 0)
            return false;
        offset += written;
    }
    return true;
}

bool preserveTargetMetadata(std::FILE *file,
                            const std::filesystem::path &target_path,
                            const TargetState &target) {
    if(!target.exists)
        return true;
#ifdef _WIN32
    // ReplaceFileW preserves the target file's ACL and other replaceable
    // metadata. No pre-replacement mutation is required here.
    (void)file;
    (void)target_path;
    return true;
#else
    const int descriptor = fileno(file);
    struct stat temporary {};
    if(::fstat(descriptor, &temporary) != 0)
        return false;
    if((temporary.st_uid != target.owner || temporary.st_gid != target.group) &&
       ::fchown(descriptor, target.owner, target.group) != 0)
        return false;
    if(::fchmod(descriptor, target.mode & 07777) != 0)
        return false;
#ifdef __linux__
    const ssize_t names_size = ::listxattr(target_path.c_str(), nullptr, 0);
    if(names_size < 0)
        return errno == ENOTSUP || errno == EOPNOTSUPP;
    if(names_size > 0) {
        std::vector<char> names(static_cast<std::size_t>(names_size));
        if(::listxattr(target_path.c_str(), names.data(), names.size()) !=
           names_size)
            return false;
        std::size_t offset = 0;
        while(offset < names.size()) {
            const char *name = names.data() + offset;
            const std::size_t length = std::strlen(name);
            if(length == 0)
                break;
            const ssize_t value_size =
                ::getxattr(target_path.c_str(), name, nullptr, 0);
            if(value_size < 0)
                return false;
            std::vector<char> value(static_cast<std::size_t>(value_size));
            if(value_size > 0 &&
               ::getxattr(target_path.c_str(), name, value.data(), value.size()) !=
                   value_size)
                return false;
            const ssize_t existing_size =
                ::fgetxattr(descriptor, name, nullptr, 0);
            bool already_equal = existing_size == value_size;
            if(already_equal && value_size > 0) {
                std::vector<char> existing(
                    static_cast<std::size_t>(existing_size));
                already_equal =
                    ::fgetxattr(descriptor, name, existing.data(),
                                existing.size()) == existing_size &&
                    existing == value;
            }
            if(!already_equal &&
               ::fsetxattr(descriptor, name,
                           value_size > 0 ? value.data() : nullptr,
                           static_cast<std::size_t>(value_size), 0) != 0)
                return false;
            offset += length + 1;
        }
    }
#endif
    return true;
#endif
}

enum class ReplaceResult {
    NotCommitted,
    Committed,
    CommittedTemporaryLinkRemaining,
};

ReplaceResult replaceTarget(const std::filesystem::path &temporary,
                            const std::filesystem::path &target,
                            const TargetState &state) {
    if(!targetUnchanged(target, state))
        return ReplaceResult::NotCommitted;
#ifdef _WIN32
    if(state.exists) {
        for(unsigned int attempt = 0; attempt < 20; ++attempt) {
            if(ReplaceFileW(target.c_str(), temporary.c_str(), nullptr, 0,
                            nullptr, nullptr) != FALSE)
                return ReplaceResult::Committed;
            const DWORD error = GetLastError();
            // Antivirus/indexing readers can briefly hold the old inode
            // without delete sharing. These errors guarantee that both files
            // retain their original names, so a bounded retry is safe. Do not
            // retry ambiguous partial-replacement errors.
            if(error != ERROR_SHARING_VIOLATION && error != ERROR_ACCESS_DENIED &&
                error != ERROR_UNABLE_TO_REMOVE_REPLACED)
                return ReplaceResult::NotCommitted;
            if(!targetUnchanged(target, state))
                return ReplaceResult::NotCommitted;
            Sleep(5);
        }
        return ReplaceResult::NotCommitted;
    }
    return MoveFileExW(temporary.c_str(), target.c_str(),
                       MOVEFILE_WRITE_THROUGH) != FALSE
               ? ReplaceResult::Committed
               : ReplaceResult::NotCommitted;
#else
    if(!state.exists) {
        if(::link(temporary.c_str(), target.c_str()) != 0)
            return ReplaceResult::NotCommitted;
        if(::unlink(temporary.c_str()) != 0) {
            // The target is already a complete, durable inode. Leaving the
            // target in place is safer than rolling back a successful create.
            return ReplaceResult::CommittedTemporaryLinkRemaining;
        }
        return ReplaceResult::Committed;
    }
    return ::rename(temporary.c_str(), target.c_str()) == 0
               ? ReplaceResult::Committed
               : ReplaceResult::NotCommitted;
#endif
}

FileCommitResult atomicWriteLocked(const std::filesystem::path &target,
                                   const std::filesystem::path *prefix_source,
                                   const std::string &content) {
    TargetState target_state;
    if(!inspectTarget(target, target_state))
        return FileCommitResult::Failed;

    std::filesystem::path temporary_path;
    bool open_cleanup_failed = false;
    std::FILE *file = openUniqueTemporaryFile(
        target, temporary_path, open_cleanup_failed);
    if(!file)
        return open_cleanup_failed
                   ? FileCommitResult::FailedTemporaryRemaining
                   : FileCommitResult::Failed;
    TemporaryFileGuard cleanup(temporary_path);

    bool success = true;
    if(prefix_source)
        success = copyFileToStream(*prefix_source, file);
    if(success)
        success = writeStringToStream(content, file);
    if(success && std::ferror(file))
        success = false;
    if(success && !preserveTargetMetadata(file, target, target_state))
        success = false;
    if(success && flushFile(file) != 0)
        success = false;
    if(success && syncFile(file) != 0)
        success = false;
    if(closeFile(file) != 0)
        success = false;
    if(!success)
        return cleanup.removeNow(false)
                   ? FileCommitResult::Failed
                   : FileCommitResult::FailedTemporaryRemaining;

    const ReplaceResult replace_result =
        replaceTarget(temporary_path, target, target_state);
    if(replace_result == ReplaceResult::NotCommitted)
        return cleanup.removeNow(false)
                   ? FileCommitResult::Failed
                   : FileCommitResult::FailedTemporaryRemaining;

    bool temporary_removed =
        replace_result != ReplaceResult::CommittedTemporaryLinkRemaining;
    if(temporary_removed)
        cleanup.dismiss();
    else
        temporary_removed = cleanup.removeNow(true);

    const bool directory_synced = syncParentDirectory(target) == 0;
    return temporary_removed && directory_synced
               ? FileCommitResult::Durable
               : FileCommitResult::CommittedUnsynced;
}

#ifdef USE_MIHOMO_PARSER
nlohmann::json readInventory(const fs::path &path) {
    std::error_code error;
    if(!fs::is_regular_file(fs::symlink_status(path, error)) ||
       fs::file_size(path, error) > maxFactoryComparison || error)
        return {};
    std::ifstream input(path, std::ios::binary);
    return input ? nlohmann::json::parse(input, nullptr, false) : nlohmann::json{};
}

bool loadFactoryResources(const fs::path &data, const fs::path &program, bool validation) {
    // MinGW may normalize the Win32 extended-length prefix in the comparison
    // keys. Keep the launcher-supplied native paths for actual file I/O.
    std::error_code error;
    const auto data_root = canonicalScopePath(data, error);
    if(error)
        return false;
    const auto program_root = canonicalScopePath(program, error);
    if(error)
        return false;
    if(data_root == program_root)
        return true;
    const auto current = readInventory(program / "BASE-RESOURCES.json");
    if(!current.is_object())
        return false;
    bool legacy = false;
    auto installed = nlohmann::json::object();
    if(!validation) {
        installed = readInventory(data / "BASE-RESOURCES.json");
        if(!installed.is_object()) {
            const auto build = readInventory(data / "BUILD-INFO.json");
            if(!build.contains("version") || build["version"] != "v1.16.1" ||
               !build.contains("revision") ||
               build["revision"] != "cc86ec5413c78220c5fc42ed395f056519cb66cf")
                return true; // Unknown baseline: trust only existing local files.
            installed = readInventory(program / "BASE-V1.16.1.json");
            if(!installed.is_object())
                return false;
            legacy = true;
        }
    }
    for(const auto &[name, digest] : current.items()) {
        // Only plain relative package names, including on Windows (no drive
        // prefixes, alternate streams, native separators or embedded NULs).
        fs::path relative(std::u8string(name.begin(), name.end()));
        relative.make_preferred();
        if(name.empty() || name.find('\0') != name.npos || name.find_first_of(":\\") != name.npos ||
           relative.has_root_path() || relative.lexically_normal() != relative ||
           *relative.begin() == ".." || relative == "." ||
           !digest.is_string() || digest.get_ref<const std::string &>().size() != 64)
            return false;
        const auto old = installed.find(name);
        if(old != installed.end() &&
           (*old == digest || !old->is_string() || old->get_ref<const std::string &>().size() != 64))
            continue;
        factory_names.insert(factoryName(relative));
        auto &entry = factory_resources[data_root / "base" / relative];
        entry.source = program / "base" / relative;
        entry.canonical_source = program_root / "base" / relative;
        if(old != installed.end())
            entry.original_digest = old->get<std::string>();
        entry.legacy = legacy;
    }
    return true;
}
#endif

} // namespace

PortableRuntime preparePortableRuntime(bool validation) {
#ifdef USE_MIHOMO_PARSER
    // The launcher selects a mode, never an inventory path. In particular,
    // a custom glibc loader makes /proc/self/exe point at ld-linux. AT_EXECFN
    // identifies the program the loader actually opened.
    if(!std::getenv("SUBCONVERTER_PORTABLE_RUNTIME") &&
       !(std::getenv("SUBCONVERTER_PORTABLE_DATA_ROOT") &&
         std::getenv("SUBCONVERTER_PORTABLE_PROGRAM_ROOT")))
        return PortableRuntime::Disabled;
    fs::path executable;
#ifdef _WIN32
    std::wstring module(32768, L'\0');
    const auto count = GetModuleFileNameW(nullptr, module.data(), static_cast<DWORD>(module.size()));
    if(!count || count >= module.size())
        return PortableRuntime::Invalid;
    module.resize(count);
    executable = module;
#elif defined(__linux__)
    const auto *name = reinterpret_cast<const char *>(getauxval(AT_EXECFN));
    if(name)
        executable = name;
#else
    return PortableRuntime::Disabled;
#endif
    std::error_code error;
    const auto data = fs::current_path(error);
    if(error || !executable.is_absolute() ||
       !loadFactoryResources(data, executable.parent_path(), validation))
        return PortableRuntime::Invalid;
    return PortableRuntime::Ready;
#else
    (void)validation;
    return PortableRuntime::Disabled;
#endif
}

bool isPathInScope(const std::string &path, const std::string &root)
{
    if(path.empty() || root.empty())
        return false;

    std::error_code error;
    const std::filesystem::path native_candidate = fileSystemPath(path, error);
    if(error)
        return false;
    const std::filesystem::path native_root = fileSystemPath(root, error);
    if(error)
        return false;
    std::filesystem::path candidate =
        canonicalScopePath(native_candidate, error);
    if(error)
        return false;
    std::filesystem::path canonical_root =
        canonicalScopePath(native_root, error);
    if(error)
        return false;

    auto candidate_component = candidate.begin();
    for(auto root_component = canonical_root.begin();
        root_component != canonical_root.end();
        ++root_component, ++candidate_component)
    {
        if(candidate_component == candidate.end() ||
           !pathComponentEqual(*candidate_component, *root_component))
            return false;
    }
    return true;
}

bool isInScope(const std::string &path)
{
    std::error_code error;
    const std::filesystem::path root = std::filesystem::current_path(error);
    return !error && isPathInScope(path, root.string());
}

namespace {
std::string readAndCloseFile(std::FILE *fp, std::size_t bytes)
{
    std::unique_ptr<std::FILE, decltype(&closeFile)> stream(fp, closeFile);
    std::string content(bytes, '\0');
    std::size_t offset = 0;
    while(offset < content.size())
    {
        const std::size_t count =
            std::fread(&content[offset], 1, content.size() - offset, fp);
        if(count == 0)
        {
            content.clear();
            break;
        }
        offset += count;
    }
    const bool read_failed = std::ferror(fp) != 0;
    const int close_result = closeFile(stream.release());
    if(read_failed || close_result != 0)
        content.clear();
    return content;
}
} // namespace

// TODO: Add preprocessor option to disable (open web service safety)
std::string fileGet(const std::string &path, bool scope_limit)
{
    if(scope_limit && !isInScope(path))
        return "";

    // An unrestricted read is an intentional local-operator API used for
    // preference files and configured scripts. Request-controlled callers set
    // scope_limit=true and must pass the canonical working-tree containment
    // check above before this sink is reached.
    std::FILE *fp = openReadFile(path);
    if(!fp)
        return "";
    if(std::fseek(fp, 0, SEEK_END) != 0)
    {
        closeFile(fp);
        return "";
    }
    const long total = std::ftell(fp);
    if(total < 0 || std::fseek(fp, 0, SEEK_SET) != 0)
    {
        closeFile(fp);
        return "";
    }
    return readAndCloseFile(fp, static_cast<std::size_t>(total));
}

std::string fileGetWithin(const std::string &path, const std::string &root)
{
    if(root.empty() || path.find('\0') != path.npos || root.find('\0') != root.npos) return {};
    // Opening a regular leaf without following it proves containment in the
    // supplied directory, including when the directory itself is a symlink.
    std::string_view name(path);
    if(name.starts_with(root) && name.size() > root.size() && name[root.size()] == '/') {
        name.remove_prefix(root.size() + 1);
#ifdef _WIN32
        // Plain relative components exclude drive-relative paths, alternate
        // streams and Win32 name normalization. Other forms use the canonical check.
        constexpr std::string_view plain = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-";
        if(!name.empty() && root.find_first_not_of(plain) == root.npos && name.find_first_not_of(plain) == name.npos) {
            const std::wstring native(path.begin(), path.end());
            HANDLE handle = CreateFileW(native.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                        nullptr, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
            if(handle != INVALID_HANDLE_VALUE) {
                BY_HANDLE_FILE_INFORMATION info{};
                if(GetFileType(handle) == FILE_TYPE_DISK && GetFileInformationByHandle(handle, &info) &&
                   !(info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) {
                    const auto size = (uint64_t(info.nFileSizeHigh) << 32) | info.nFileSizeLow;
                    if(size <= LONG_MAX && size <= std::string().max_size()) {
                        const int fd = _open_osfhandle(reinterpret_cast<intptr_t>(handle), _O_RDONLY | _O_BINARY);
                        if(fd >= 0) {
                            if(auto *fp = _fdopen(fd, "rb")) return readAndCloseFile(fp, static_cast<std::size_t>(size));
                            _close(fd);
                            return {};
                        }
                    }
                    CloseHandle(handle);
                    return {};
                }
                CloseHandle(handle);
            }
        }
#elif defined(O_NOFOLLOW)
        if(!name.empty() && name != "." && name != ".." && name.find('/') == name.npos) {
            const int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
            if(fd >= 0) {
                struct stat info{};
                if(fstat(fd, &info) == 0 && S_ISREG(info.st_mode) && info.st_size >= 0 &&
                   static_cast<uintmax_t>(info.st_size) <= std::min<uintmax_t>(LONG_MAX, std::string().max_size())) {
                    if(auto *fp = fdopen(fd, "rb"))
                        return readAndCloseFile(fp, static_cast<std::size_t>(info.st_size));
                }
                close(fd);
                return {};
            }
            if(errno != ELOOP) return {};
        }
#endif
    }
    return isPathInScope(path, root) ? fileGet(path) : std::string{};
}


std::string fileGetBounded(const std::string &path, std::size_t max_bytes,
                           bool scope_limit)
{
    if(scope_limit && !isInScope(path))
        return "";
    std::FILE *fp = openReadFile(path, max_bytes);
    if(!fp)
        return "";
    if(std::fseek(fp, 0, SEEK_END) != 0)
    {
        closeFile(fp);
        return "";
    }
    const long measured = std::ftell(fp);
    if(measured < 0 || static_cast<uint64_t>(measured) > max_bytes ||
       std::fseek(fp, 0, SEEK_SET) != 0)
    {
        closeFile(fp);
        if(measured >= 0 && static_cast<uint64_t>(measured) > max_bytes)
            throw BoundedOutputExceeded();
        return "";
    }
    try {
        reserveBoundedOutputBytes(static_cast<uint64_t>(measured) + 1);
    } catch (...) { closeFile(fp); throw; }
    std::string content(static_cast<std::size_t>(measured), '\0');
    if(content.capacity() > max_bytes)
    {
        closeFile(fp);
        throw BoundedOutputExceeded();
    }
    std::size_t offset = 0;
    while(offset < content.size())
    {
        const std::size_t count =
            std::fread(&content[offset], 1, content.size() - offset, fp);
        if(count == 0)
            break;
        offset += count;
    }
    const int extra = offset == content.size() ? std::fgetc(fp) : EOF;
    const bool read_failed = offset != content.size() || std::ferror(fp);
    const int close_result = closeFile(fp);
    if(extra != EOF)
        throw BoundedOutputExceeded();
    if(read_failed || close_result != 0)
        return "";
    return content;
}

bool fileExist(const std::string &path, bool scope_limit)
{
    if(scope_limit && !isInScope(path))
        return false;
    std::error_code error;
    const std::filesystem::path native_path = fileSystemPath(path, error);
    if(error)
        return false;
#ifdef _WIN32
    if(std::filesystem::is_regular_file(native_path, error) && !error)
        return true;
#else
    struct stat st;
    if(stat(native_path.c_str(), &st) == 0 && S_ISREG(st.st_mode))
        return true;
#endif
#ifdef USE_MIHOMO_PARSER
    if(auto *resource = factoryResource(native_path))
        return missingNewResource(native_path, *resource);
#endif
    return false;
}

bool fileReadable(const std::string &path, bool scope_limit)
{
    if(scope_limit && !isInScope(path))
        return false;
    std::FILE *file = openReadFile(path);
    return file && closeFile(file) == 0;
}

FileCommitResult fileCopyDetailed(const std::string &source,
                                  const std::string &dest)
{
    std::error_code source_error, destination_error;
    const std::filesystem::path source_path =
        resolvedWriteTarget(source, source_error);
    const std::filesystem::path destination_path =
        resolvedWriteTarget(dest, destination_error);
    if(source_error || destination_error || source_path.empty() ||
       destination_path.empty())
        return FileCommitResult::Failed;

    auto copy_resolved = [&]() {
        std::error_code source_status_error;
        if(!std::filesystem::is_regular_file(source_path, source_status_error) ||
           source_status_error)
            return FileCommitResult::Failed;
        return atomicWriteLocked(destination_path, &source_path, "");
    };

    const std::size_t source_stripe = fileLockStripe(source_path);
    const std::size_t destination_stripe = fileLockStripe(destination_path);
    if(source_stripe == destination_stripe) {
        std::lock_guard<std::mutex> lock(file_write_mutexes[source_stripe]);
        return copy_resolved();
    }
    std::scoped_lock lock(file_write_mutexes[source_stripe],
                          file_write_mutexes[destination_stripe]);
    return copy_resolved();
}

int fileWrite(const std::string &path, const std::string &content, bool overwrite)
{
    std::error_code error;
    const std::filesystem::path target = resolvedWriteTarget(path, error);
    if(error || target.empty())
        return static_cast<int>(FileCommitResult::Failed);
    std::lock_guard<std::mutex> lock(
        file_write_mutexes[fileLockStripe(target)]);
    if(!overwrite && content.empty()) {
        std::error_code status_error;
        const std::filesystem::file_status status =
            std::filesystem::status(target, status_error);
        if(status_error && status_error != std::errc::no_such_file_or_directory)
            return static_cast<int>(FileCommitResult::Failed);
        if(!status_error && std::filesystem::exists(status)) {
            if(!std::filesystem::is_regular_file(status))
                return static_cast<int>(FileCommitResult::Failed);
#ifdef _WIN32
            return _waccess(target.c_str(), 2) == 0
                       ? static_cast<int>(FileCommitResult::Durable)
                       : static_cast<int>(FileCommitResult::Failed);
#else
            return ::access(target.c_str(), W_OK) == 0
                       ? static_cast<int>(FileCommitResult::Durable)
                       : static_cast<int>(FileCommitResult::Failed);
#endif
        }
    }
    const std::filesystem::path *prefix_source = nullptr;
    std::error_code existence_error;
    if(!overwrite && std::filesystem::exists(target, existence_error) &&
       !existence_error)
        prefix_source = &target;
    else if(existence_error)
        return static_cast<int>(FileCommitResult::Failed);
    return static_cast<int>(
        atomicWriteLocked(target, prefix_source, content));
}
