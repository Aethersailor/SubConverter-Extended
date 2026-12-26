#include <cerrno>
#include <climits>
#include <csignal>
#include <cstdio>
#include <cstdint>
#include <fcntl.h>
#include <filesystem>
#include <iostream>
#include <rapidjson/stringbuffer.h>
#include <string>
#include <string_view>
#include <unistd.h>

#include <dirent.h>
#include <sys/types.h>

#include "config/preference_file.h"
#include "config/ruleset.h"
#include "handler/curl_handle_pool.h"
#include "handler/subscription_route.h"
#include "handler/dashboard_auth.h"
#include "handler/conversion_service.h"
#include "handler/dashboard_page.h"
#include "handler/inspect_page.h"
#include "handler/policy_analysis.h"
#include "handler/interfaces.h"
#include "handler/multithread.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "handler/statistics.h"
#include "handler/version_page.h"
#include "handler/webget.h"
#include "runtime/runtime_coordinator.h"
#include "script/cron.h"
#include "server/socket.h"
#include "server/webserver.h"
#include "utils/defer.h"
#include "utils/file.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/rapidjson_extra.h"
#include "utils/resource_control.h"
#include "utils/system.h"
#include "version.h"


WebServer webServer;
static volatile std::sig_atomic_t pendingShutdownSignal = 0;

#ifndef _WIN32
void SetConsoleTitle(const std::string &title) {
  if (!isatty(STDOUT_FILENO))
    return;
  std::cout << "\033]0;" << title << '\007' << std::flush;
}
#endif // _WIN32

void setcd(std::string &file) {
#ifdef _WIN32
  // argv paths use the native ANSI code page. Normalize only these paths;
  // configuration and request paths already follow std::filesystem's encoding.
  if (file.empty() || file.size() > INT_MAX)
    return;
  const int size = MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, file.data(),
                                     static_cast<int>(file.size()), nullptr, 0);
  if (size == 0)
    return;
  std::wstring native_file(static_cast<std::size_t>(size), L'\0');
  if (MultiByteToWideChar(CP_ACP, MB_ERR_INVALID_CHARS, file.data(),
                          static_cast<int>(file.size()), native_file.data(),
                          size) == 0)
    return;
  std::error_code error;
  const std::filesystem::path absolute =
      std::filesystem::absolute(std::filesystem::path(native_file), error);
  if (error)
    return;
  std::filesystem::current_path(absolute.parent_path(), error);
  file = error ? absolute.string() : absolute.filename().string();
#else
  char szTemp[4096] = {}, filename[256] = {};
  std::string path;
  if (realpath(file.data(), szTemp) == nullptr)
    return;
  strcpy(filename, strrchr(szTemp, '/') + 1);
  strrchr(szTemp, '/')[1] = '\0';
  file.assign(filename);
  path.assign(szTemp);
  chdir(path.data());
#endif // _WIN32
}

struct LogRedirectResult {
  bool success = false;
  const char *stage = "open";
  int error_number = 0;
};

LogRedirectResult redirectStderrToAppendFile(const char *path) {
  std::fflush(stderr);
  int flags = O_WRONLY | O_CREAT | O_APPEND;
#ifdef _WIN32
  // Preserve the text-mode line endings of the previous freopen("a") path.
  flags |= O_TEXT;
#endif
  const int file_descriptor = open(path, flags, 0644);
  if (file_descriptor < 0)
    return {false, "open", errno};
  if (file_descriptor != STDERR_FILENO &&
      dup2(file_descriptor, STDERR_FILENO) < 0) {
    const int error_number = errno;
    close(file_descriptor);
    return {false, "dup2", error_number};
  }
  if (file_descriptor != STDERR_FILENO)
    close(file_descriptor);
  clearerr(stderr);
  std::cerr.clear();
  return {true, "none", 0};
}

// Legacy invocation accepts unknown switches. For policy generation, reject
// ambiguous selections before creating preferences, opening logs or writing files.
static bool validPolicyArguments(int argc, char *argv[]) {
  bool mode = false, file = false, log = false, artifact = false, offline = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view key(argv[i]);
    if (key == "--gen-policy" && !mode) {
      mode = true;
      continue;
    }
    if (key == "--offline" && !offline) {
      offline = true;
      continue;
    }
    if ((key == "-f" || key == "--file") && !file)
      file = true;
    else if ((key == "-l" || key == "--log") && !log)
      log = true;
    else if (key == "--artifact" && !artifact)
      artifact = true;
    else
      return false;
    if (++i == argc || argv[i][0] == '-' || trimWhitespace(argv[i], true, true).empty())
      return false;
    if (key == "--artifact") {
      std::string_view names(argv[i]);
      for (;;) {
        const auto end = names.find(',');
        if (names.substr(0, end).find_first_not_of(" \t\n\r\f\v") == std::string_view::npos)
          return false;
        if (end == std::string_view::npos)
          break;
        names.remove_prefix(end + 1);
      }
    }
  }
  return mode;
}

void chkArg(int argc, char *argv[]) {
  for (int i = 1; i < argc; i++) {
    if (strcmp(argv[i], "-cfw") == 0) {
      global.CFWChildProcess = true;
      global.updateRulesetOnRequest = true;
    } else if (strcmp(argv[i], "-f") == 0 || strcmp(argv[i], "--file") == 0) {
      if (i < argc - 1)
        global.prefPath.assign(argv[++i]);
    } else if (strcmp(argv[i], "-g") == 0 || strcmp(argv[i], "--gen") == 0 ||
               strcmp(argv[i], "--gen-policy") == 0) {
      global.generatorMode = true;
    } else if (strcmp(argv[i], "--offline") == 0) {
      offline_generation::enable();
    } else if (strcmp(argv[i], "--artifact") == 0) {
      if (i < argc - 1)
        global.generateProfiles.assign(argv[++i]);
    } else if (strcmp(argv[i], "-l") == 0 || strcmp(argv[i], "--log") == 0) {
      if (i < argc - 1) {
        const char *log_path = argv[++i];
        // --log is an explicit local-operator destination, not a path derived
        // from an HTTP request. Arbitrary absolute paths are part of the CLI
        // contract and are opened without invoking a shell.
        const LogRedirectResult result = redirectStderrToAppendFile(log_path);
        if (result.success) {
          writeLog(LOG_LEVEL_INFO,
                   "LOG_REDIRECT_ACTIVE mode=append rotation=external");
        } else {
          writeLog(LOG_LEVEL_ERROR,
                   "LOG_REDIRECT_FAILED stage=" + std::string(result.stage) +
                       " errno=" + std::to_string(result.error_number) +
                       " action=continue-with-stderr");
        }
      } else {
        writeLog(LOG_LEVEL_ERROR,
                 "LOG_REDIRECT_FAILED reason=missing-path "
                 "action=continue-with-stderr");
      }
    }
  }
}

const char *shutdownSignalName(std::sig_atomic_t signal) {
  switch (signal) {
#ifndef _WIN32
  case SIGHUP:
    return "SIGHUP";
  case SIGQUIT:
    return "SIGQUIT";
#endif
  case SIGTERM:
    return "SIGTERM";
  case SIGINT:
    return "SIGINT";
  default:
    return "UNKNOWN";
  }
}

void signal_handler(int sig) {
  switch (sig) {
#ifndef _WIN32
  case SIGHUP:
  case SIGQUIT:
#endif // _WIN32
  case SIGTERM:
  case SIGINT:
    pendingShutdownSignal = sig;
    break;
  }
}

// Portable validation starts a short-lived copy with isolated preferences.
// It must not run scheduled jobs or count as a real service startup.
static bool validatingPortableUpdate() {
  static const bool validating = getEnv("SUBCONVERTER_UPDATE_VALIDATION") == "1";
  return validating;
}

void cron_tick_caller() {
  const std::sig_atomic_t signal = pendingShutdownSignal;
  if (signal != 0) {
    pendingShutdownSignal = 0;
    writeLog(LOG_LEVEL_INFO,
             "SHUTDOWN_REQUESTED signal=" +
                 std::string(shutdownSignalName(signal)) +
                 " signal_code=" + std::to_string(signal) +
                 " action=graceful-stop");
    webServer.stop_web_server();
    return;
  }
  if (!validatingPortableUpdate())
    cron_tick();
}

void begin_runtime_shutdown();
void drain_runtime_shutdown();

void shutdown_runtime() {
  begin_runtime_shutdown();
  drain_runtime_shutdown();
  statistics::shutdown();
  shutdownGlobalCurlHandlePool();
  completeRuntimeCoordinatorShutdown();
}

void begin_runtime_shutdown() {
  requestRuntimeCoordinatorShutdown();
}

void drain_runtime_shutdown() {
  (void)joinRuntimeCoordinator();
}

std::string publishRuntimeState() {
  const std::string path = getEnv("SUBCONVERTER_RUNTIME_STATE_FILE");
  if (path.empty())
    return "";

  rapidjson::StringBuffer buffer;
  rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
  writer.StartObject();
  writer.Key("schema");
  writer.Int(1);
  writer.Key("pid");
  writer.Int64(static_cast<int64_t>(getpid()));
  writer.Key("listen_address");
  writer.String(global.listenAddress.c_str());
  writer.Key("listen_port");
  writer.Int(global.listenPort);
  writer.Key("statistics_enabled");
  writer.Bool(global.statisticsEnabled);
  writer.Key("version");
  writer.String(VERSION);
  writer.Key("build_id");
  writer.String(BUILD_ID);
  writer.EndObject();

  const int result = fileWrite(path, buffer.GetString(), true);
  if (fileCommitFailed(result)) {
    writeLog(LOG_LEVEL_WARNING,
             "RUNTIME_STATE_WRITE_FAILED action=continue-without-state");
    return "";
  }
  return path;
}

int main(int argc, char *argv[]) {
  bool policy_generator = false;
  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    // Match chkArg's arity. A v1 profile name or filename can itself be
    // "--offline" or another new switch. Policy mode still validates the
    // original argument sequence, including missing and ambiguous values.
    if (arg == "-f" || arg == "--file" || arg == "-l" || arg == "--log" ||
        arg == "--artifact") {
      if (i + 1 < argc)
        ++i;
      continue;
    }
    if (arg == "--gen-policy" || arg.starts_with("--gen-policy=") ||
        arg == "--offline" || arg.starts_with("--offline="))
      policy_generator = true;
    if ((arg == "--analyze-policy" && i != 1) || arg.starts_with("--analyze-policy=")) {
      std::cerr << "Usage: subconverter --analyze-policy [--json] < input\n";
      return 2;
    }
  }
  if (policy_generator && !validPolicyArguments(argc, argv)) {
    std::cerr << "Usage: subconverter --gen-policy [--offline] [-f PREF] [--artifact NAME[,NAME]] [-l LOG]\n";
    return 2;
  }
  // Analyze stdin without changing directories, writing preferences,
  // initializing network workers or loading the operator's subscriptions.
  if (argc >= 2 && strcmp(argv[1], "--analyze-policy") == 0) {
    if (argc == 2 || (argc == 3 && strcmp(argv[2], "--json") == 0))
      return subscription::analyzePolicyStdin(argc == 3);
    std::cerr << "Usage: subconverter --analyze-policy [--json] < input\n";
    return 2;
  }
#ifdef _WIN32
  const UINT original_console_output_code_page = GetConsoleOutputCP();
  const bool console_output_code_page_changed =
      original_console_output_code_page != 0 &&
      original_console_output_code_page != CP_UTF8 &&
      SetConsoleOutputCP(CP_UTF8) != 0;
  defer(if (console_output_code_page_changed)
            SetConsoleOutputCP(original_console_output_code_page);)
#endif
  const auto portable = preparePortableRuntime(validatingPortableUpdate());
  if (portable == PortableRuntime::Invalid) {
    std::cerr << "Invalid portable runtime directories or factory inventory.\n";
    return 1;
  }
#ifndef _DEBUG
  if (portable == PortableRuntime::Disabled) {
    std::string prgpath = argv[0];
    setcd(prgpath);
  }
#endif
  const PreferenceFileSelection default_preference =
      prepareDefaultPreferenceFile();
  global.prefPath = default_preference.path;
  chkArg(argc, argv);
  if (default_preference.status ==
      PreferenceFileStatus::CopyCommittedUnsynced) {
    writeLog(LOG_LEVEL_WARNING,
             "DEFAULT_PREFERENCE_COPY_VISIBLE source=" +
                 default_preference.source +
                 " destination=" + default_preference.path +
                 " new_file_visible=true durability=unconfirmed "
                 "action=continue");
  }
  if (defaultPreferenceRequiresExit(default_preference, global.prefPath)) {
    const bool temporary_remaining =
        default_preference.status ==
        PreferenceFileStatus::CopyFailedTemporaryRemaining;
    writeLog(LOG_LEVEL_FATAL,
             std::string("DEFAULT_PREFERENCE_COPY_FAILED") +
                 " source=" + default_preference.source +
                 " destination=" + default_preference.path +
                 " new_file_visible=false" +
                 (temporary_remaining
                      ? " temporary_file_remaining=true"
                      : " temporary_file_remaining=false") +
                 " action=exit");
    return 1;
  }
  setcd(global.prefPath); // then switch to pref directory
  writeLog(LOG_LEVEL_INFO, "SubConverter-Extended " VERSION " 正在启动...");
#ifdef _WIN32
  WSADATA wsaData;
  if (WSAStartup(MAKEWORD(1, 1), &wsaData) != 0) {
    writeLog(LOG_LEVEL_FATAL, "WSAStartup 初始化失败。");
    return 1;
  }
  defer(WSACleanup();)
#else
  signal(SIGPIPE, SIG_IGN);
  signal(SIGABRT, SIG_IGN);
  signal(SIGHUP, signal_handler);
  signal(SIGQUIT, signal_handler);
#endif // _WIN32
  signal(SIGTERM, signal_handler);
  signal(SIGINT, signal_handler);

  SetConsoleTitle("SubConverter-Extended " VERSION);
  if (!readConf())
    return 1;
  if (offline_generation::blocked()) {
    writeLog(LOG_LEVEL_ERROR, "离线生成不允许偏好配置请求网络资源。");
    return 1;
  }
  writeLog(LOG_LEVEL_INFO,
      "并发运行参数：HTTP handler threads=" +
          std::to_string(global.maxConcurThreads) +
          ", ruleset executor workers/queue=" +
          std::to_string(rulesetExecutorWorkerCount()) + "/" +
          std::to_string(rulesetExecutorQueueCapacity()) +
          ", curl pool cap=" +
          std::to_string(curlHandlePoolCapacity(
              static_cast<size_t>(global.maxConcurThreads))) +
          ", ExternalConfig cache=" +
          std::to_string(externalConfigCacheMaxEntries()) + " entries/" +
          std::to_string(externalConfigCacheMaxBytes()) + " bytes" +
          ", ruleset conversion cache=" +
          std::to_string(rulesetConversionCacheMaxEntries()) + " entries/" +
          std::to_string(rulesetConversionCacheMaxBytes()) + " bytes。");
  // Register cleanup before any background refresh starts. The HTTP backend
  // drains accepted requests before returning, so only then may the executor
  // cancel unobserved work and release its curl leases before the pool stops.
  defer(shutdown_runtime();)
  if (!prepareRuntimeCoordinator())
    return 1;
  if (!commitRuntimeCoordinator())
    return 1;
  if (!validatingPortableUpdate()) {
    statistics::initialize();
    if (!policy_generator && !global.updateRulesetOnRequest)
      refreshRulesets(global.customRulesets, global.rulesetsContent);
  }
  startResourceControlRuntime();

  publishSettingsSnapshot(std::make_shared<const Settings>(global));

  if (global.generatorMode)
    return policy_generator ? simplePolicyGenerator() : simpleGenerator();

  webServer.append_response("GET", "/version/favicon-dark.svg",
                            "image/svg+xml; charset=utf-8",
                            version_page::faviconDark);
  webServer.append_response("GET", "/version/favicon-light.svg",
                            "image/svg+xml; charset=utf-8",
                            version_page::faviconLight);

  webServer.append_response("GET", "/version", "text/html; charset=utf-8",
                            version_page::page);
  webServer.append_response("GET", "/inspect", "text/html; charset=utf-8",
                            inspect_page::page);
  webServer.append_response("GET", subscription::kEditorRoute,
                            "text/html; charset=utf-8", subscription::policyEditor);
  webServer.append_response("POST", subscription::kAnalyzeRoute,
                            "application/json; charset=utf-8", subscription::analyzePolicy);
  if (global.statisticsEnabled) {
    webServer.append_response(
        "GET", "/dashboard", "text/html; charset=utf-8",
        dashboard_auth::page);
    webServer.append_response(
        "GET", "/dashboard/data", "application/json; charset=utf-8",
        dashboard_auth::data);
  }

  webServer.append_response(
      "GET", "/robots.txt", "text/plain; charset=utf-8",
      [](RESPONSE_CALLBACK_ARGS) -> std::string {
        return "User-agent: *\n"
               "Disallow: /version\n"
               "Disallow: /inspect\n"
               "Disallow: /dashboard\n"
               "Disallow: /v\n";
      });

  webServer.append_response("GET", "/healthz", "text/plain; charset=utf-8",
                            [](RESPONSE_CALLBACK_ARGS) -> std::string {
                              return "ok\n";
                            });

  const auto convert = global.statisticsEnabled ? subconverterTracked : subconverter;
  async_response_callback convert_async;
  if (global.resourceControlEffective != "compat")
    convert_async = global.statisticsEnabled ? subconverterTrackedAsync
                                             : subconverterAsync;
  auto addSubscriptionRoute = [&](const char *path) {
    webServer.append_response("GET", path, "text/plain;charset=utf-8",
                              convert, convert_async);
    webServer.append_response("HEAD", path, "text/plain", convert, convert_async);
  };
  addSubscriptionRoute(subscription::kLegacyRoute);
  addSubscriptionRoute(subscription::kPolicyRoute);

  webServer.append_response("GET", "/getruleset", "text/plain;charset=utf-8",
                            getRuleset);

  const std::string runtime_state_path = publishRuntimeState();
  defer(if (!runtime_state_path.empty())
            std::remove(runtime_state_path.c_str());)
  if (global.securityProfile == "lan" &&
      (global.listenAddress == "0.0.0.0" || global.listenAddress == "::")) {
    writeLog(LOG_LEVEL_WARNING,
             "当前安全档位为 lan，但正在监听所有网络接口。面向公网部署请使用 "
             "security.profile=public。");
  }
  logSecurityPosture();
  int listen_backlog = global.maxPendingConns;
  std::size_t request_body_limit = 100 * 1024 * 1024;
  const ResourceControlSnapshot listener_resources =
      resourceControlSnapshot();
  if (listener_resources.effective_mode == "force_max" &&
      listener_resources.calculated_force_max_budget.valid) {
    listen_backlog = static_cast<int>(std::min<uint64_t>(
        listener_resources.calculated_force_max_budget
            .transport_queue_entries,
        INT_MAX));
    const ForceMaxBudget &budget =
        listener_resources.calculated_force_max_budget;
    request_body_limit = forceMaxRequestBodyLimit(
        budget.transport_active_bytes, request_body_limit);
  }
  listener_args args = {
      global.listenAddress,
      global.listenPort,
      global.maxPendingConns,
      listen_backlog,
      global.maxConcurThreads,
      cron_tick_caller,
      200,
      static_cast<uint32_t>(global.requestDeadlineMs),
      begin_runtime_shutdown,
      drain_runtime_shutdown,
      request_body_limit,
      refreshResourceControlThreadBaseline};
  if (listener_resources.effective_mode == "force_max" &&
      listener_resources.calculated_force_max_budget.valid) {
    args.accepted_conn = static_cast<int>(std::min<uint64_t>(
        listener_resources.calculated_force_max_budget.accepted_connections,
        INT_MAX));
    args.wait_on_connection_capacity = true;
  }
  // std::cout<<"Serving HTTP @
  // http://"<<listen_address<<":"<<listen_port<<std::endl;
  writeLog(LOG_LEVEL_INFO,
           "正在启动 HTTP 服务：http://" + global.listenAddress + ":" +
               std::to_string(global.listenPort));
  return webServer.start_web_server(&args);
}
