#ifndef SUBCONVERTER_PORTABLE_MIGRATION_H
#define SUBCONVERTER_PORTABLE_MIGRATION_H

#ifdef _WIN32
#include <cstdlib>
#include <filesystem>
#include <process.h>
#include <string_view>

#include "server/socket.h"
#endif

// The v1 Windows updater validates the new executable directly, bypassing
// start.ps1 and start.bat. Linux performs this step in start.sh.
inline bool preparePortableMigration() {
#ifdef _WIN32
  const auto validation = _wgetenv(L"SUBCONVERTER_UPDATE_VALIDATION");
  const auto state = _wgetenv(L"SUBCONVERTER_RUNTIME_STATE_FILE");
  if (!validation || std::wstring_view(validation) != L"1" || !state || !*state)
    return true;

  namespace fs = std::filesystem;
  wchar_t path[32768];
  const DWORD length = GetModuleFileNameW(nullptr, path, 32768);
  if (!length || length >= 32768)
    return false;
  const auto root = fs::path(path).parent_path();
  auto update = root;
  update += L".update";
  // The pre-install probe uses a temporary root. Only the post-exchange
  // probe has a runtime state file in this installation's update directory.
  if (fs::path(state).parent_path() != update)
    return true;
  std::error_code error;
  if (!fs::exists(update / L"pending.json", error))
    return !error;

  const auto worker = root / L"subconverter-update.exe";
  const DWORD flags = GetFileAttributesW(worker.c_str());
  if (flags == INVALID_FILE_ATTRIBUTES ||
      (flags & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY)))
    return false;
  return _wspawnl(_P_WAIT, worker.c_str(), L"subconverter-update.exe",
                  L"migrate-resources", static_cast<const wchar_t *>(nullptr)) == 0;
#else
  return true;
#endif
}

#endif
