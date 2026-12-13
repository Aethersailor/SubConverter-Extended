#include <algorithm>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>

#include "config/binding.h"
#include "handler/webget.h"
#include "import_lines.h"
#include "interfaces.h"
#include "multithread.h"
#include "script/cron.h"
#include "server/request_context.h"
#include "settings.h"
#include "settings_view.h"
#include "utils/bounded_output.h"
#include "utils/logger.h"
#include "utils/concurrent_lru_cache.h"
#include "utils/md5/md5_interface.h"
#include "utils/network.h"
#include "utils/redact.h"
#include "utils/resource_control.h"
#include "utils/system.h"

// multi-thread lock
std::mutex gMutexConfigure;

Settings global;

namespace {

constexpr const char *kDefaultExternalConfig =
    "https://gcore.jsdelivr.net/gh/Aethersailor/"
    "Custom_OpenClash_Rules@refs/heads/main/cfg/Custom_Clash.ini";

void readCommonScalars(Settings &settings, const auto &read) {
  read("prepend_insert_url", settings.prependInsert);
  read("base_path", settings.basePath);
  read("clash_rule_base", settings.clashBase);
  read("surge_rule_base", settings.surgeBase);
  read("surfboard_rule_base", settings.surfboardBase);
  read("mellow_rule_base", settings.mellowBase);
  read("quan_rule_base", settings.quanBase);
  read("quanx_rule_base", settings.quanXBase);
  read("loon_rule_base", settings.loonBase);
  read("sssub_rule_base", settings.SSSubBase);
  read("singbox_rule_base", settings.singBoxBase);
  read("stash_rule_base", settings.stashBase);
  read("default_external_config", settings.defaultExtConfig);
  read("fallback_to_default_external_config",
       settings.fallbackToDefaultExternalConfig);
  read("append_proxy_type", settings.appendType);
  read("proxy_config", settings.proxyConfig);
  read("proxy_ruleset", settings.proxyRuleset);
  read("proxy_subscription", settings.proxySubscription);
  read("proxy_bypass", settings.proxyBypass);
  read("reload_conf_on_request", settings.reloadConfOnRequest);

  const auto bypass = ProxyBypassPolicy::parse(settings.proxyBypass);
  if (!bypass.valid)
    throw std::invalid_argument("proxy_bypass 配置无效：" + bypass.error + "。");
  if (settings.defaultExtConfig.empty())
    settings.defaultExtConfig = kDefaultExternalConfig;
}

struct PreferenceLoad {
  ScopedLogLevelOverride log;
  long download_limit;
};

void readAdvancedScalars(Settings &settings, PreferenceLoad &load,
                         std::optional<bool> cache_enabled, const auto &read) {
  read("force_max_curve_fingerprint", settings.forceMaxCurveFingerprint);
  read("max_pending_connections", settings.maxPendingConns);
  read("max_concurrent_threads", settings.maxConcurThreads);
  read("request_deadline_ms", settings.requestDeadlineMs);
  read("max_allowed_rulesets", settings.maxAllowedRulesets);
  read("max_allowed_rules", settings.maxAllowedRules);
  read("max_allowed_download_size", load.download_limit);
  // Imports run before the new resource budget is validated. Keep the active
  // limit (or the startup default) until then, applying tighter limits now.
  if (load.download_limit > 0 &&
      (settings.maxAllowedDownloadSize <= 0 ||
       load.download_limit < settings.maxAllowedDownloadSize))
    settings.maxAllowedDownloadSize = load.download_limit;
  // INI and YAML historically ignore TTLs unless enable_cache is present.
  if (cache_enabled.has_value()) {
    if (*cache_enabled) {
      read("cache_subscription", settings.cacheSubscription);
      read("cache_config", settings.cacheConfig);
      read("cache_ruleset", settings.cacheRuleset);
      read("serve_cache_on_fetch_fail", settings.serveCacheOnFetchFail);
    } else {
      settings.cacheSubscription = settings.cacheConfig = settings.cacheRuleset = 0;
    }
  }
  read("script_clean_context", settings.scriptCleanContext);
  read("async_fetch_ruleset", settings.asyncFetchRuleset);
  read("skip_failed_links", settings.skipFailedLinks);
  read("enable_request_coalescing", settings.enableRequestCoalescing);
  read("coalesce_retry_on_5xx", settings.coalesceRetryOn5xx);
  read("allow_insecure_tls", settings.allowInsecureTls);
  read("response_cache_ttl", settings.responseCacheTtl);
}

LogLevel configuredLogLevel(const std::string &value,
                            bool print_debug_info) {
  if (print_debug_info)
    return LOG_LEVEL_VERBOSE;
  const std::string normalized =
      toLower(trimWhitespace(value, true, true));
  switch (hash_(normalized)) {
  case "warn"_hash:
    return LOG_LEVEL_WARNING;
  case "error"_hash:
    return LOG_LEVEL_ERROR;
  case "fatal"_hash:
    return LOG_LEVEL_FATAL;
  case "verbose"_hash:
    return LOG_LEVEL_VERBOSE;
  case "debug"_hash:
    return LOG_LEVEL_DEBUG;
  default:
    return LOG_LEVEL_INFO;
  }
}

const char *configuredLogLevelName(LogLevel level) {
  switch (level) {
  case LogLevel::Fatal:
    return "fatal";
  case LogLevel::Error:
    return "error";
  case LogLevel::Warning:
    return "warn";
  case LogLevel::Info:
    return "info";
  case LogLevel::Debug:
    return "debug";
  case LogLevel::Verbose:
    return "verbose";
  }
  return "info";
}

void applyConfiguredLogLevel(Settings &settings, const std::string &value,
                             bool print_debug_info,
                             ScopedLogLevelOverride &log_level_scope) {
  settings.printDbgInfo = print_debug_info;
  settings.logLevel = configuredLogLevel(value, print_debug_info);
  log_level_scope.set(settings.logLevel);
  writeLog(LOG_LEVEL_DEBUG,
           "LOG_LEVEL_CONFIGURED level=" +
               std::string(configuredLogLevelName(settings.logLevel)) +
               " print_debug_info=" +
               std::string(print_debug_info ? "true" : "false") +
               " phase=pre-import");
}

} // namespace

const std::map<std::string, ruleset_type> RulesetTypes = {
    {"clash-domain:", RULESET_CLASH_DOMAIN},
    {"clash-ipcidr:", RULESET_CLASH_IPCIDR},
    {"clash-classic:", RULESET_CLASH_CLASSICAL},
    {"quanx:", RULESET_QUANX},
    {"surge:", RULESET_SURGE}};

static bool parseBoolSetting(const std::string &value) {
  std::string normalized = toLower(trimWhitespace(value, true, true));
  return normalized == "1" || normalized == "true" || normalized == "yes" ||
         normalized == "on";
}

static bool isRecognizedBoolSetting(const std::string &value) {
  std::string normalized = toLower(trimWhitespace(value, true, true));
  return normalized == "1" || normalized == "true" || normalized == "yes" ||
         normalized == "on" || normalized == "0" || normalized == "false" ||
         normalized == "no" || normalized == "off";
}

static int requireEnvironmentPort(const char *name, const std::string &value) {
  const std::string normalized = trimWhitespace(value, true, true);
  std::size_t consumed = 0;
  long long parsed = 0;
  try {
    parsed = std::stoll(normalized, &consumed, 10);
  } catch (const std::exception &) {
    throw std::invalid_argument(std::string(name) +
                                " must be an integer from 1 to 65535");
  }
  if (consumed != normalized.size() || parsed < 1 || parsed > 65535) {
    throw std::invalid_argument(std::string(name) +
                                " must be an integer from 1 to 65535");
  }
  return static_cast<int>(parsed);
}

static void finalizeBasicEnvironmentSettings(Settings &settings) {
  std::string listen_address = getEnv("SUBCONVERTER_LISTEN_ADDRESS");
  if (!listen_address.empty()) {
    listen_address = trimWhitespace(listen_address, true, true);
    if (listen_address.empty())
      throw std::invalid_argument(
          "SUBCONVERTER_LISTEN_ADDRESS must not be blank");
    settings.listenAddress = listen_address;
  }

  const std::string listen_port = getEnv("SUBCONVERTER_LISTEN_PORT");
  if (!listen_port.empty())
    settings.listenPort =
        requireEnvironmentPort("SUBCONVERTER_LISTEN_PORT", listen_port);
  else if (const auto port = getEnv("PORT"); !port.empty())
    settings.listenPort = to_int(port, settings.listenPort);

  const std::string log_level = getEnv("SUBCONVERTER_LOG_LEVEL");
  if (!log_level.empty()) {
    const std::string normalized =
        toLower(trimWhitespace(log_level, true, true));
    if (normalized != "fatal" && normalized != "error" &&
        normalized != "warn" && normalized != "info" &&
        normalized != "debug" && normalized != "verbose") {
      throw std::invalid_argument(
          "SUBCONVERTER_LOG_LEVEL must be fatal, error, warn, info, debug, "
          "or verbose");
    }
    settings.printDbgInfo = false;
    settings.logLevel = configuredLogLevel(normalized, false);
  }

  const std::string statistics_enabled =
      getEnv("SUBCONVERTER_STATISTICS_ENABLED");
  if (!statistics_enabled.empty()) {
    if (!isRecognizedBoolSetting(statistics_enabled)) {
      throw std::invalid_argument(
          "SUBCONVERTER_STATISTICS_ENABLED must be a boolean value");
    }
    settings.statisticsEnabled = parseBoolSetting(statistics_enabled);
  }
}

static std::string securityLogValue(const std::string &value) {
  static const char hex[] = "0123456789ABCDEF";
  std::string escaped;
  const size_t limit = std::min<size_t>(value.size(), 80);
  escaped.reserve(limit);
  for (size_t index = 0; index < limit; ++index) {
    const unsigned char ch = static_cast<unsigned char>(value[index]);
    if (ch < 0x20 || ch == 0x7f || ch == '\'' || ch == '\\') {
      escaped += "\\x";
      escaped += hex[ch >> 4];
      escaped += hex[ch & 0x0f];
    } else {
      escaped.push_back(static_cast<char>(ch));
    }
  }
  if (value.size() > limit)
    escaped += "...";
  return escaped;
}

static int requireProxyProviderInterval(const std::string &value) {
  int interval = 0;
  if (!parseProxyProviderInterval(value, interval)) {
    throw std::invalid_argument(
        "proxy_provider.interval 必须是 0 到 2147483647 之间的十进制整数。");
  }
  return interval;
}

static int requireProxyProviderInterval(std::int64_t value) {
  return requireProxyProviderInterval(std::to_string(value));
}

static bool requireProxyProviderDirect(const std::string &value) {
  bool proxy_direct = false;
  if (!parseProxyProviderDirect(value, proxy_direct)) {
    throw std::invalid_argument(
        "proxy_provider.proxy_direct 必须是 true、false、1 或 0。");
  }
  return proxy_direct;
}

static std::string readProxyProviderHealthCheckUrl(const std::string &value) {
  std::string url = trim(value);
  if (!url.empty() && !isValidHttpUrl(url)) {
    throw std::invalid_argument(
        "proxy_provider.health_check_url 必须是包含主机的 HTTP(S) URL。");
  }
  return url;
}

static bool pathInsideRoot(const std::string &path, const std::string &root) {
  return isPathInScope(path, root);
}

static void finalizeSecuritySettings(Settings &settings) {
  std::string profile_override = getEnv("SUBCONVERTER_SECURITY_PROFILE");
  if (!profile_override.empty()) {
    settings.securityProfile = profile_override;
    settings.securityDiagnostics.profileSource = "environment";
  }

  std::string upload_override = getEnv("SUBCONVERTER_ALLOW_PUBLIC_UPLOAD");
  if (!upload_override.empty()) {
    settings.allowPublicUpload = parseBoolSetting(upload_override);
    settings.securityDiagnostics.uploadSource = "environment";
    settings.securityDiagnostics.uploadInput = upload_override;
    settings.securityDiagnostics.uploadInputValid =
        isRecognizedBoolSetting(upload_override);
  }

  settings.securityProfile =
      toLower(trimWhitespace(settings.securityProfile, true, true));
  if (settings.securityProfile != "lan" && settings.securityProfile != "public" &&
      settings.securityProfile != "strict") {
    writeLog(LOG_LEVEL_WARNING,
             "security.profile 的值无效：'" + settings.securityProfile +
                 "'，已回退为 lan。");
    settings.securityDiagnostics.profileInputValid = false;
    settings.securityDiagnostics.profileUsedCompatibilityFallback = true;
    writeLog(LOG_LEVEL_WARNING,
             "SECURITY_PROFILE_INVALID_FALLBACK source=" +
                 settings.securityDiagnostics.profileSource + " input='" +
                 securityLogValue(settings.securityProfile) +
                 "' effective=lan compatibility_fallback=true；该回退仅用于"
                 "兼容，不代表实例适合公网暴露。");
    settings.securityProfile = "lan";
  }

  if (!settings.securityDiagnostics.uploadInputValid) {
    writeLog(LOG_LEVEL_WARNING,
             "SECURITY_UPLOAD_VALUE_INVALID source=" +
                 settings.securityDiagnostics.uploadSource + " input='" +
                 securityLogValue(settings.securityDiagnostics.uploadInput) +
                 "' effective=" +
                 (settings.allowPublicUpload ? "true" : "false") +
                 " compatibility_behavior=preserved。");
  }

  writeLog(LOG_LEVEL_INFO, "当前安全档位：" + settings.securityProfile);
  writeLog(LOG_LEVEL_INFO,
           "SECURITY_PROFILE_EFFECTIVE profile=" + settings.securityProfile +
               " source=" + settings.securityDiagnostics.profileSource +
               (settings.securityDiagnostics.profileSource != "environment" ||
                        settings.securityDiagnostics.profileFileSource.empty()
                    ? ""
                    : " file_candidate=" +
                          settings.securityDiagnostics.profileFileSource) +
               " input_valid=" +
               (settings.securityDiagnostics.profileInputValid ? "true"
                                                               : "false") +
               " compatibility_fallback=" +
               (settings.securityDiagnostics.profileUsedCompatibilityFallback
                    ? "true"
                    : "false"));
}

static void finalizePerformanceSettings(Settings &settings) {
  std::string disable_coalescing = getEnv("SUBCONVERTER_DISABLE_COALESCING");
  if (!disable_coalescing.empty() && parseBoolSetting(disable_coalescing))
    settings.enableRequestCoalescing = false;

  std::string retry_on_5xx = getEnv("SUBCONVERTER_COALESCE_RETRY_ON_5XX");
  if (!retry_on_5xx.empty())
    settings.coalesceRetryOn5xx = parseBoolSetting(retry_on_5xx);

  std::string max_concurrent_threads =
      getEnv("SUBCONVERTER_MAX_CONCURRENT_THREADS");
  if (!max_concurrent_threads.empty())
    settings.maxConcurThreads =
        to_int(max_concurrent_threads, settings.maxConcurThreads);

  std::string request_deadline_ms =
      getEnv("SUBCONVERTER_REQUEST_DEADLINE_MS");
  if (!request_deadline_ms.empty())
    settings.requestDeadlineMs =
        to_int(request_deadline_ms, settings.requestDeadlineMs);

  std::string resource_control =
      getEnv("SUBCONVERTER_RESOURCE_CONTROL");
  if (!resource_control.empty()) {
    settings.resourceControl = resource_control;
    settings.resourceControlSource = "environment";
  }

  std::string force_max_curve_fingerprint =
      getEnv("SUBCONVERTER_FORCE_MAX_CURVE_FINGERPRINT");
  if (!force_max_curve_fingerprint.empty())
    settings.forceMaxCurveFingerprint =
        trimWhitespace(force_max_curve_fingerprint, true, true);

  std::string response_cache_ttl = getEnv("SUBCONVERTER_RESPONSE_CACHE_TTL");
  if (!response_cache_ttl.empty())
    settings.responseCacheTtl =
        to_int(response_cache_ttl, settings.responseCacheTtl);

  if (settings.responseCacheTtl < 0)
    settings.responseCacheTtl = 0;
  if (settings.maxConcurThreads < 1)
    settings.maxConcurThreads = 1;
  settings.requestDeadlineMs =
      std::clamp(settings.requestDeadlineMs, 100, 300000);
  if (settings.responseCacheTtl > 5) {
    writeLog(LOG_LEVEL_WARNING,
             "response_cache_ttl 最大允许 5 秒，已自动收敛到 5。");
    settings.responseCacheTtl = 5;
  }
}

static void finalizeDashboardAuthSettings(Settings &settings) {
  std::string client_ip_header =
      getEnv("SUBCONVERTER_DASHBOARD_CLIENT_IP_HEADER");
  if (!client_ip_header.empty())
    settings.dashboardAuthClientIpHeader = client_ip_header;
  std::string trusted_proxy_cidrs =
      getEnv("SUBCONVERTER_DASHBOARD_TRUSTED_PROXY_CIDRS");
  if (!trusted_proxy_cidrs.empty())
    settings.dashboardAuthTrustedProxyCidrs = split(trusted_proxy_cidrs, ",");

  for (std::string &cidr : settings.dashboardAuthTrustedProxyCidrs)
    cidr = trimWhitespace(cidr, true, true);
  settings.dashboardAuthTrustedProxyCidrs.erase(
      std::remove_if(settings.dashboardAuthTrustedProxyCidrs.begin(),
                     settings.dashboardAuthTrustedProxyCidrs.end(),
                     [](const std::string &value) { return value.empty(); }),
      settings.dashboardAuthTrustedProxyCidrs.end());
  settings.dashboardClientIpPolicy = client_ip::makePolicy(
      settings.dashboardAuthClientIpHeader,
      settings.dashboardAuthTrustedProxyCidrs);
  const auto header = client_ip::parseHeader(settings.dashboardAuthClientIpHeader);
  settings.dashboardAuthClientIpHeader = client_ip::headerSettingName(header);
  const bool header_configured = header != client_ip::Header::None;
  if (header_configured != !settings.dashboardAuthTrustedProxyCidrs.empty()) {
    writeLog(LOG_LEVEL_WARNING,
             "Dashboard 客户端 IP 头与 trusted proxy CIDR 必须同时配置；"
             "当前已安全降级为仅使用 socket peer。");
  }
  if (settings.dashboardAuthMaxFailures < 1)
    settings.dashboardAuthMaxFailures = 1;
  if (settings.dashboardAuthWindowSeconds < 1)
    settings.dashboardAuthWindowSeconds = 1;
  if (settings.dashboardAuthLockSeconds < 1)
    settings.dashboardAuthLockSeconds = 1;
}

static void finalizeManagedConfig(Settings &settings) {
  auto normalize_managed_prefix = [](const std::string &raw_value) {
    std::string value = trimWhitespace(raw_value, true, true);
    while (value.size() > 1 && value.back() == '/' && !endsWith(value, "://"))
      value.pop_back();
    return value;
  };
  settings.managedConfigPrefix =
      normalize_managed_prefix(settings.managedConfigPrefix);
  const std::string env_managed_config_prefix =
      normalize_managed_prefix(getEnv("MANAGED_CONFIG_PREFIX"));
  const std::string env_managed_prefix =
      normalize_managed_prefix(getEnv("MANAGED_PREFIX"));
  if (settings.configGeneration == 0 && !env_managed_config_prefix.empty() &&
      !env_managed_prefix.empty() &&
      env_managed_config_prefix != env_managed_prefix) {
    writeLog(LOG_LEVEL_WARNING,
             "同时设置了 MANAGED_CONFIG_PREFIX 和 MANAGED_PREFIX，使用 "
             "MANAGED_CONFIG_PREFIX。");
  }
  if (!env_managed_config_prefix.empty())
    settings.managedConfigPrefix = env_managed_config_prefix;
  else if (!env_managed_prefix.empty())
    settings.managedConfigPrefix = env_managed_prefix;
  settings.templateVars["managed_config_prefix"] = settings.managedConfigPrefix;
}

bool isPublicFetchRestricted(FetchContext context) {
  const Settings &settings = effectiveSettings();
  return context == FetchContext::PublicRequest &&
         (settings.securityProfile == "public" ||
          settings.securityProfile == "strict");
}

bool isTrustedLocalResourcePath(const std::string &path) {
  const Settings &settings = effectiveSettings();
  return pathInsideRoot(path, settings.basePath) ||
         pathInsideRoot(path, settings.templatePath) ||
         pathInsideRoot(path, "Custom_OpenClash_Rules") ||
         pathInsideRoot(path, "base/Custom_OpenClash_Rules");
}

bool isPublicUploadAllowed() {
  const Settings &settings = effectiveSettings();
  if (settings.securityProfile == "lan")
    return true;
  if (settings.securityProfile == "strict")
    return false;
  return settings.allowPublicUpload;
}

void logSecurityPosture() {
  const bool upload_allowed = isPublicUploadAllowed();
  writeLog(LOG_LEVEL_INFO,
           "SECURITY_UPLOAD_EFFECTIVE profile=" + global.securityProfile +
               " configured_allow_public_upload=" +
               (global.allowPublicUpload ? "true" : "false") + " source=" +
               global.securityDiagnostics.uploadSource +
               (global.securityDiagnostics.uploadSource != "environment" ||
                        global.securityDiagnostics.uploadFileSource.empty()
                    ? ""
                    : " file_candidate=" +
                          global.securityDiagnostics.uploadFileSource) +
               " effective=" +
               (upload_allowed ? "allowed" : "blocked") +
               (global.securityProfile == "lan"
                    ? " reason=lan-compatibility"
                    : global.securityProfile == "strict"
                          ? " reason=strict-policy"
                          : " reason=public-upload-setting"));

  const bool wildcard_bind = global.listenAddress == "0.0.0.0" ||
                             global.listenAddress == "::" ||
                             global.listenAddress == "[::]";
  if (global.securityProfile == "lan" && wildcard_bind) {
    std::string bind_endpoint = global.listenAddress;
    if (bind_endpoint.find(':') != std::string::npos &&
        !startsWith(bind_endpoint, "[")) {
      bind_endpoint = "[" + bind_endpoint + "]";
    }
    writeLog(LOG_LEVEL_WARNING,
             "SECURITY_EXPOSURE_POSSIBLE profile=lan bind=" +
                 bind_endpoint + ":" +
                 std::to_string(global.listenPort) +
                 " public_reachability=unknown；监听所有本地接口不等于已暴露"
                 "公网，请同时检查端口发布、宿主防火墙、云安全组、NAT 和"
                 "反向代理。公网部署请显式使用 public 或 strict。");
  }
}

static bool canImportLocalPath(const std::string &path, FetchContext context) {
  if (!isPublicFetchRestricted(context) || isTrustedLocalResourcePath(path))
    return true;
  writeLog(LOG_LEVEL_WARNING, "已阻止公开请求导入本地文件：" + path);
  return false;
}

static bool readImportLocalPath(const std::string &path, bool scope_limit,
                                FetchContext context, std::string &content) {
  const bool trusted = isTrustedLocalResourcePath(path);
  const bool effective_scope_limit = scope_limit && !trusted;
  if (!fileExist(path, effective_scope_limit) ||
      !canImportLocalPath(path, context))
    return false;
  content = fileGet(path, effective_scope_limit);
  return true;
}

namespace {

struct ResolvedImportView {
  const string_map *resolved = nullptr;
  string_array *missing = nullptr;
  std::vector<UnresolvedImportSource> *flow_missing = nullptr;
  bool active = false;
};

thread_local ResolvedImportView resolved_import_view;

class ImportReader {
public:
  // Borrow the resolved payload or the synchronous buffer until the next read.
  const std::string *read(const std::string &path, bool scope_limit,
                          FetchContext context);

private:
  std::string storage;
  std::optional<ProxyPolicy> proxy;
};

const std::string *ImportReader::read(const std::string &path, bool scope_limit,
                                      FetchContext context) {
  if (!resolved_import_view.active) {
    if (!readImportLocalPath(path, scope_limit, context, storage)) {
      if (!isLink(path)) {
        writeLog(LOG_LEVEL_ERROR, "文件不存在或不是有效 URL：" + path);
        return nullptr;
      }
      const Settings &settings = effectiveSettings();
      if (!proxy)
        proxy = parseProxy(settings.proxyConfig, settings.proxyBypass);
      storage = webGet(path, *proxy, settings.cacheConfig, nullptr, nullptr,
                       context);
    }
    return storage.empty() ? nullptr : &storage;
  }

  if (resolved_import_view.resolved) {
    const std::string key = resolved_import_view.flow_missing
                                ? resolvedImportKey(path, context)
                                : path;
    const auto found = resolved_import_view.resolved->find(key);
    if (found != resolved_import_view.resolved->end())
      return found->second.empty() ? nullptr : &found->second;
  }
  if (resolved_import_view.flow_missing) {
    auto &missing = *resolved_import_view.flow_missing;
    if (std::find_if(missing.begin(), missing.end(),
                     [&](const UnresolvedImportSource &source) {
                       return source.path == path &&
                              source.context == context;
                     }) == missing.end())
      missing.push_back({path, context});
    return nullptr;
  }
  if (resolved_import_view.missing &&
      std::find(resolved_import_view.missing->begin(),
                resolved_import_view.missing->end(), path) ==
          resolved_import_view.missing->end())
    resolved_import_view.missing->push_back(path);
  return nullptr;
}

bool visitImportLevel(const string_array &target, bool scope_limit,
                      FetchContext context, bool log, auto emit) {
  ImportReader reader;
  for (const auto &item : target) {
    const auto source = import_lines::path(item);
    if (!source) {
      emit(item, false);
      continue;
    }
    const std::string path(*source);
    if (log)
      writeLog(LOG_LEVEL_VERBOSE, "正在导入项目：" + path);
    const auto *content = reader.read(path, scope_limit, context);
    if (!content)
      return false;
    import_lines::Lines lines(*content,
                              resolved_import_view.flow_missing != nullptr);
    while (const auto line = lines.next())
      emit(*line, true);
  }
  return true;
}

} // namespace

ScopedResolvedImportView::ScopedResolvedImportView(
    const string_map *resolved, string_array *missing) noexcept
    : previous_resolved_(resolved_import_view.resolved),
      previous_missing_(resolved_import_view.missing),
      previous_flow_missing_(resolved_import_view.flow_missing),
      previous_active_(resolved_import_view.active) {
  resolved_import_view = {resolved, missing, nullptr,
                          resolved != nullptr || missing != nullptr};
}

ScopedResolvedImportView::ScopedResolvedImportView(
    const string_map *resolved,
    std::vector<UnresolvedImportSource> *missing) noexcept
    : previous_resolved_(resolved_import_view.resolved),
      previous_missing_(resolved_import_view.missing),
      previous_flow_missing_(resolved_import_view.flow_missing),
      previous_active_(resolved_import_view.active) {
  resolved_import_view = {resolved, nullptr, missing,
                          resolved != nullptr || missing != nullptr};
}

ScopedResolvedImportView::~ScopedResolvedImportView() {
  resolved_import_view = {previous_resolved_, previous_missing_,
                          previous_flow_missing_, previous_active_};
}

std::string resolvedImportKey(const std::string &path,
                              FetchContext context) {
  return std::to_string(static_cast<unsigned>(context)) + ":" + path;
}

int importItems(string_array &target, bool scope_limit, FetchContext context) {
  if (std::none_of(target.begin(), target.end(), import_lines::hasMarker))
    return 0;
  const bool flow = resolved_import_view.flow_missing != nullptr;
  const bool preflight = flow && bounded_output_reservation;
  for (unsigned int depth = 0; depth <= import_lines::maxNestedDepth; ++depth) {
    string_array result;
    if (preflight) {
      // A payload is fetched once but can expand many times. Only the flow's
      // read-only map can be visited twice without repeating I/O.
      size_t items = 0;
      uint64_t bytes = 0;
      const auto measure = [&](std::string_view line, bool) {
        ++items;
        bytes += sizeof(std::string);
        if (line.size() > std::string().capacity())
          bytes += line.size() + 1;
        // Stop large expansions early without resizing the lease per line.
        if (bytes >= 64 * 1024) {
          reserveBoundedOutputBytes(bytes);
          bytes = 0;
        }
      };
      if (!visitImportLevel(target, scope_limit, context, true, measure))
        return -1;
      if (bytes)
        reserveBoundedOutputBytes(bytes);
      result.reserve(items);
    }

    size_t count = 0;
    bool nested = false;
    const auto append = [&](std::string_view line, bool imported) {
      result.emplace_back(line);
      if (imported) {
        ++count;
        if (flow && !nested)
          nested = import_lines::hasMarker(line);
      }
    };
    if (!visitImportLevel(target, scope_limit, context, !preflight, append))
      return -1;
    target.swap(result);
    writeLog(LOG_LEVEL_VERBOSE,
             "已导入 " + std::to_string(count) + " 个项目。");
    if (!nested)
      return 0;
  }
  return -1;
}

toml::value parseToml(const std::string &content, const std::string &fname) {
  std::istringstream is(content);
  return toml::parse(is, fname);
}

int importItems(std::vector<toml::value> &root, const std::string &import_key,
                bool scope_limit = true,
                FetchContext context = FetchContext::TrustedConfig) {
  ImportReader reader;
  std::vector<toml::value> newRoot;
  auto iter = root.begin();
  size_t count = 0;
  bool failed = false;

  while (iter != root.end()) {
    auto &table = iter->as_table();
    if (table.find("import") == table.end())
      newRoot.emplace_back(std::move(*iter));
    else {
      const std::string &path = toml::get<std::string>(table.at("import"));
      writeLog(LOG_LEVEL_VERBOSE, "正在导入项目：" + path);
      const auto *content = reader.read(path, scope_limit, context);
      if (!content) {
        failed = true;
      } else {
        try {
          auto items = parseToml(*content, path);
          auto list = toml::find<std::vector<toml::value>>(items, import_key);
          count += list.size();
          std::move(list.begin(), list.end(), std::back_inserter(newRoot));
        } catch (const std::exception &e) {
          writeLog(LOG_LEVEL_ERROR, "导入项目失败：" + summarizeUrlForLog(path) +
                          "，detail=" + summarizeSensitiveTextForLog(e.what()));
          failed = true;
        }
      }
    }
    iter++;
  }
  root.swap(newRoot);
  writeLog(LOG_LEVEL_VERBOSE,
           "已导入 " + std::to_string(count) + " 个项目。");
  return failed ? -1 : 0;
}

int readRegexMatch(YAML::Node node, const std::string &delimiter,
                   string_array &dest, bool scope_limit = true,
                   FetchContext context = FetchContext::TrustedConfig) {
  for (auto &&object : node) {
    std::string script, url, match, rep, strLine;
    object["script"] >>= script;
    if (!script.empty()) {
      dest.emplace_back("!!script:" + script);
      continue;
    }
    object["import"] >>= url;
    if (!url.empty()) {
      dest.emplace_back("!!import:" + url);
      continue;
    }
    object["match"] >>= match;
    object["replace"] >>= rep;
    if (!match.empty() && !rep.empty())
      strLine = match + delimiter + rep;
    else
      continue;
    dest.emplace_back(std::move(strLine));
  }
  return importItems(dest, scope_limit, context);
}

int readEmoji(YAML::Node node, string_array &dest, bool scope_limit = true,
              FetchContext context = FetchContext::TrustedConfig) {
  for (auto &&object : node) {
    std::string script, url, match, rep, strLine;
    object["script"] >>= script;
    if (!script.empty()) {
      dest.emplace_back("!!script:" + script);
      continue;
    }
    object["import"] >>= url;
    if (!url.empty()) {
      url = "!!import:" + url;
      dest.emplace_back(url);
      continue;
    }
    object["match"] >>= match;
    object["emoji"] >>= rep;
    if (!match.empty() && !rep.empty())
      strLine = match + "," + rep;
    else
      continue;
    dest.emplace_back(std::move(strLine));
  }
  return importItems(dest, scope_limit, context);
}

int readGroup(YAML::Node node, string_array &dest, bool scope_limit = true,
              FetchContext context = FetchContext::TrustedConfig) {
  for (YAML::Node &&object : node) {
    string_array tempArray;
    std::string name, type;
    object["import"] >>= name;
    if (!name.empty()) {
      dest.emplace_back("!!import:" + name);
      continue;
    }
    std::string url = "https://www.gstatic.com/generate_204", interval = "300",
                tolerance, timeout;
    object["name"] >>= name;
    object["type"] >>= type;
    tempArray.emplace_back(name);
    tempArray.emplace_back(type);
    object["url"] >>= url;
    object["interval"] >>= interval;
    object["tolerance"] >>= tolerance;
    object["timeout"] >>= timeout;
    for (std::size_t j = 0; j < object["rule"].size(); j++)
      tempArray.emplace_back(safe_as<std::string>(object["rule"][j]));
    switch (hash_(type)) {
    case "select"_hash:
      if (tempArray.size() < 3)
        continue;
      break;
    case "ssid"_hash:
      if (tempArray.size() < 4)
        continue;
      break;
    default:
      if (tempArray.size() < 3)
        continue;
      tempArray.emplace_back(url);
      tempArray.emplace_back(interval + "," + timeout + "," + tolerance);
    }

    std::string strLine = join(tempArray, "`");
    dest.emplace_back(std::move(strLine));
  }
  return importItems(dest, scope_limit, context);
}

int readRuleset(YAML::Node node, string_array &dest, bool scope_limit = true,
                FetchContext context = FetchContext::TrustedConfig) {
  for (auto &&object : node) {
    std::string strLine, name, url, group, interval;
    string_array options;
    object["import"] >>= name;
    if (!name.empty()) {
      dest.emplace_back("!!import:" + name);
      continue;
    }
    object["ruleset"] >>= url;
    object["group"] >>= group;
    object["rule"] >>= name;
    object["interval"] >>= interval;
    if (object["options"].IsSequence())
      object["options"] >> options;
    if (!url.empty()) {
      strLine = group + "," + url;
      if (!options.empty() && interval.empty())
        interval = "86400";
      if (!interval.empty())
        strLine += "," + interval;
      if (!options.empty())
        strLine += "|" + join(options, "|");
    } else if (!name.empty())
      strLine = group + ",[]" + name;
    else
      continue;
    dest.emplace_back(std::move(strLine));
  }
  return importItems(dest, scope_limit, context);
}

RulesetDelivery rulesetDelivery(RulesetRefreshMode mode, ruleset_type type,
                               const std::string &path, const RulesetOptions &options) {
  if (mode == RulesetRefreshMode::FetchAll ||
      !(startsWith(path, "https://") || startsWith(path, "http://")))
    return RulesetDelivery::ServerFetched;
  const bool clash_type = type == RULESET_CLASH_DOMAIN || type == RULESET_CLASH_IPCIDR ||
                          type == RULESET_CLASH_CLASSICAL;
  if (mode == RulesetRefreshMode::PreferClashClassicalProviders ||
      (mode == RulesetRefreshMode::PreferClashProviders && clash_type))
    return RulesetDelivery::ClashProvider;
  if (mode == RulesetRefreshMode::PreferNativeStashProviders && clash_type) {
    const auto name = toLower(path.substr(0, path.find_first_of("?#")));
    if (!options.stash_format.empty() || endsWith(name, ".mrs") ||
        endsWith(name, ".yaml") || endsWith(name, ".yml"))
      return RulesetDelivery::NativeStashProvider;
  }
  return RulesetDelivery::ServerFetched;
}

void refreshRulesets(RulesetConfigs &ruleset_list,
                     std::vector<RulesetContent> &ruleset_content_array,
                     FetchContext context, RulesetRefreshMode mode,
                     const std::vector<RulesetContent> *reusable_content) {
  RequestStageTimer rules_timer(RequestStage::Rules);
  ruleset_content_array.clear();
  ruleset_content_array.reserve(ruleset_list.size());
  std::string rule_group, rule_url, rule_url_typed;
  RulesetContent rc;

  const Settings &settings = effectiveSettings();
  ProxyPolicy proxy = parseProxy(settings.proxyRuleset, settings.proxyBypass);

  size_t source_index = 0;
  for (RulesetConfig &x : ruleset_list) {
    rule_group = x.Group;
    rule_url = x.Url;
    std::string::size_type pos = x.Url.find("[]");
    if (pos != std::string::npos) {
      writeLog(LOG_LEVEL_INFO,
               "正在添加规则：'" + rule_url.substr(pos + 2) + "," +
                   rule_group + "'。");
      if (reusable_content &&
          reusable_content->size() == ruleset_list.size())
        rc = (*reusable_content)[source_index];
      else
        rc = {rule_group,
              "",
              "",
              RULESET_SURGE,
              makeReadyStringFuture(rule_url.substr(pos)),
              0,
              x.Options,
              RulesetDelivery::ServerFetched,
              {}};
    } else {
      ruleset_type type = RULESET_SURGE;
      rule_url_typed = rule_url;
      auto iter = std::find_if(
          RulesetTypes.begin(), RulesetTypes.end(),
          [rule_url](auto y) { return startsWith(rule_url, y.first); });
      if (iter != RulesetTypes.end()) {
        rule_url.erase(0, iter->first.size());
        type = iter->second;
      }
      if (x.Options.no_resolve && type != RULESET_CLASH_IPCIDR)
        writeLog(LOG_LEVEL_WARNING,
                 "规则集选项 no-resolve 仅适用于 clash-ipcidr，已对策略组 '" +
                     rule_group + "' 安全忽略。");

      writeLog(LOG_LEVEL_INFO,
               "正在更新规则集 URL：'" + summarizeUrlForLog(rule_url) +
                   "'，策略组：'" +
                   rule_group + "'。");
      const auto delivery = rulesetDelivery(mode, type, rule_url, x.Options);
      if (delivery == RulesetDelivery::ServerFetched && reusable_content &&
          reusable_content->size() == ruleset_list.size())
        rc = (*reusable_content)[source_index];
      else
        rc = {rule_group,
              rule_url,
              rule_url_typed,
              type,
              delivery != RulesetDelivery::ServerFetched
                  ? std::shared_future<std::string>{}
                  : fetchFileAsync(rule_url, proxy, settings.cacheRuleset, true,
                                   settings.asyncFetchRuleset, context),
              x.Interval,
              x.Options,
              delivery,
              {}};
    }
    ruleset_content_array.emplace_back(std::move(rc));
    ++source_index;
  }
}

static void checkPreferenceImport(int result) {
  if (result == 0)
    return;
  // Initial startup accepts partial legacy imports. A reload has a known-good
  // snapshot and must not replace it with incomplete groups or rules.
  if (effectiveSettings().configGeneration != 0)
    throw std::invalid_argument("偏好设置导入失败。");
  writeLog(LOG_LEVEL_WARNING, "偏好设置中的部分导入项未能加载。");
}

static void readYAMLConf(Settings &settings, YAML::Node &node,
                         PreferenceLoad &load) {
  std::string early_log_level;
  bool early_print_debug_info = false;
  if (node["advanced"].IsDefined()) {
    node["advanced"]["log_level"] >> early_log_level;
    node["advanced"]["print_debug_info"] >> early_print_debug_info;
  }
  applyConfiguredLogLevel(settings, early_log_level, early_print_debug_info,
                          load.log);

  if (node["advanced"].IsDefined()) {
    if (node["advanced"]["resource_control"].IsDefined()) {
      node["advanced"]["resource_control"] >> settings.resourceControl;
      settings.resourceControlSource = "file:yaml";
    }
    const auto cache = node["advanced"]["enable_cache"];
    std::optional<bool> enabled;
    if (cache.IsDefined())
      enabled = safe_as<bool>(cache);
    readAdvancedScalars(settings, load, enabled, [&](const char *key, auto &value) {
      node["advanced"][key] >> value;
    });
  }

  YAML::Node section = node["common"];
  std::string strLine;
  string_array tempArray;

  if (section["default_url"].IsSequence()) {
    section["default_url"] >> tempArray;
    if (tempArray.size()) {
      strLine = std::accumulate(std::next(tempArray.begin()), tempArray.end(),
                                tempArray[0], [](std::string a, std::string b) {
                                  return std::move(a) + "|" + std::move(b);
                                });
      settings.defaultUrls = strLine;
      eraseElements(tempArray);
    }
  }
  settings.enableInsert = safe_as<std::string>(section["enable_insert"]);
  if (section["insert_url"].IsSequence()) {
    section["insert_url"] >> tempArray;
    if (tempArray.size()) {
      strLine = std::accumulate(std::next(tempArray.begin()), tempArray.end(),
                                tempArray[0], [](std::string a, std::string b) {
                                  return std::move(a) + "|" + std::move(b);
                                });
      settings.insertUrls = strLine;
      eraseElements(tempArray);
    }
  }
  if (section["exclude_remarks"].IsSequence())
    section["exclude_remarks"] >> settings.excludeRemarks;
  if (section["include_remarks"].IsSequence())
    section["include_remarks"] >> settings.includeRemarks;
  settings.filterScript = safe_as<bool>(section["enable_filter"])
                            ? safe_as<std::string>(section["filter_script"])
                            : "";
  readCommonScalars(settings, [&](const char *key, auto &value) {
    section[key] >> value;
  });

  YAML::Node proxy_provider = node["proxy_provider"];
  if (proxy_provider.IsDefined() && !proxy_provider.IsNull()) {
    if (!proxy_provider.IsMap()) {
      throw std::invalid_argument("proxy_provider 必须是配置映射。");
    }
    YAML::Node interval = proxy_provider["interval"];
    if (interval.IsDefined()) {
      if (!interval.IsScalar()) {
        throw std::invalid_argument(
            "proxy_provider.interval 必须是十进制整数。");
      }
      settings.proxyProviderInterval =
          requireProxyProviderInterval(interval.as<std::string>());
    }
    YAML::Node proxy_direct = proxy_provider["proxy_direct"];
    if (proxy_direct.IsDefined()) {
      if (!proxy_direct.IsScalar()) {
        throw std::invalid_argument(
            "proxy_provider.proxy_direct 必须是布尔值。");
      }
      settings.proxyProviderDirect =
          requireProxyProviderDirect(proxy_direct.as<std::string>());
    }
    const YAML::Node health_check_url = proxy_provider["health_check_url"];
    if (health_check_url.IsDefined() && !health_check_url.IsNull()) {
      if (!health_check_url.IsScalar()) {
        throw std::invalid_argument(
            "proxy_provider.health_check_url 必须是字符串。");
      }
      settings.proxyProviderHealthCheckUrl =
          readProxyProviderHealthCheckUrl(health_check_url.as<std::string>());
    }
  }

  if (node["custom_openclash_rules"].IsDefined()) {
    section = node["custom_openclash_rules"];
    section["fallback_enabled"] >>
        settings.customOpenClashRulesSourceSwitch;
  }

  if (node["userinfo"].IsDefined()) {
    section = node["userinfo"];
    if (section["stream_rule"].IsSequence()) {
      checkPreferenceImport(readRegexMatch(section["stream_rule"], "|", tempArray, false));
      settings.streamNodeRules =
          INIBinding::from<RegexMatchConfig>::from_ini(tempArray, "|");
      eraseElements(tempArray);
    }
    if (section["time_rule"].IsSequence()) {
      checkPreferenceImport(readRegexMatch(section["time_rule"], "|", tempArray, false));
      settings.timeNodeRules =
          INIBinding::from<RegexMatchConfig>::from_ini(tempArray, "|");
      eraseElements(tempArray);
    }
  }

  if (node["node_pref"].IsDefined()) {
    section = node["node_pref"];
    settings.UDPFlag.set(safe_as<std::string>(section["udp_flag"]));
    settings.TFOFlag.set(safe_as<std::string>(section["tcp_fast_open_flag"]));
    settings.skipCertVerify.set(
        safe_as<std::string>(section["skip_cert_verify_flag"]));
    settings.TLS13Flag.set(safe_as<std::string>(section["tls13_flag"]));
    section["sort_flag"] >> settings.enableSort;
    section["sort_script"] >> settings.sortScript;
    section["filter_deprecated_nodes"] >> settings.filterDeprecated;
    section["append_sub_userinfo"] >> settings.appendUserinfo;
    section["clash_use_new_field_name"] >> settings.clashUseNewField;
    section["clash_proxies_style"] >> settings.clashProxiesStyle;
    section["singbox_add_clash_modes"] >> settings.singBoxAddClashModes;
    if (section["rename_node"].IsSequence()) {
      checkPreferenceImport(readRegexMatch(section["rename_node"], "@", tempArray, false));
      settings.renames =
          INIBinding::from<RegexMatchConfig>::from_ini(tempArray, "@");
      eraseElements(tempArray);
    }
  }

  if (node["managed_config"].IsDefined()) {
    section = node["managed_config"];
    section["write_managed_config"] >> settings.writeManagedConfig;
    section["managed_config_prefix"] >> settings.managedConfigPrefix;
    section["config_update_interval"] >> settings.updateInterval;
    section["config_update_strict"] >> settings.updateStrict;
    section["quanx_device_id"] >> settings.quanXDevID;
  }

  if (node["surge_external_proxy"].IsDefined()) {
    node["surge_external_proxy"]["surge_ssr_path"] >> settings.surgeSSRPath;
    node["surge_external_proxy"]["resolve_hostname"] >>
        settings.surgeResolveHostname;
  }

  if (node["remote_subscription"].IsDefined() &&
      node["remote_subscription"].IsMap()) {
    node["remote_subscription"]["surge_policy_path"] >>
        settings.surgePolicyPath;
    node["remote_subscription"]["surfboard_policy_path"] >>
        settings.surfboardPolicyPath;
    node["remote_subscription"]["loon_remote_proxy"] >>
        settings.loonRemoteProxy;
  }

  if (node["singbox"].IsDefined() && node["singbox"].IsMap()) {
    node["singbox"]["wireguard_endpoint"] >>
        settings.singBoxWireGuardEndpoint;
    node["singbox"]["snell_outbound"] >> settings.singBoxSnellOutbound;
  }

  if (node["emojis"].IsDefined()) {
    section = node["emojis"];
    section["enabled"] >> settings.emojiEnabled;
    section["add_emoji"] >> settings.addEmoji;
    section["remove_old_emoji"] >> settings.removeEmoji;
    if (section["rules"].IsSequence()) {
      checkPreferenceImport(readEmoji(section["rules"], tempArray, false));
      settings.emojis =
          INIBinding::from<RegexMatchConfig>::from_ini(tempArray, ",");
      eraseElements(tempArray);
    }
  }

  const char *rulesets_title =
      node["rulesets"].IsDefined() ? "rulesets" : "ruleset";
  if (node[rulesets_title].IsDefined()) {
    section = node[rulesets_title];
    section["enabled"] >> settings.enableRuleGen;
    section["overwrite_original_rules"] >> settings.overwriteOriginalRules;
    section["update_ruleset_on_request"] >> settings.updateRulesetOnRequest;
    const char *ruleset_title =
        section["rulesets"].IsDefined() ? "rulesets" : "surge_ruleset";
    if (section[ruleset_title].IsSequence()) {
      string_array vArray;
      checkPreferenceImport(readRuleset(section[ruleset_title], vArray, false));
      settings.customRulesets = INIBinding::from<RulesetConfig>::from_ini(vArray);
    }
  }

  const char *groups_title =
      node["proxy_groups"].IsDefined() ? "proxy_groups" : "proxy_group";
  if (node[groups_title].IsDefined() &&
      node[groups_title]["custom_proxy_group"].IsDefined()) {
    string_array vArray;
    checkPreferenceImport(readGroup(node[groups_title]["custom_proxy_group"], vArray, false));
    settings.customProxyGroups =
        INIBinding::from<ProxyGroupConfig>::from_ini(vArray);
  }

  if (node["template"].IsDefined()) {
    node["template"]["template_path"] >> settings.templatePath;
    if (node["template"]["globals"].IsSequence()) {
      for (size_t i = 0; i < node["template"]["globals"].size(); i++) {
        std::string key, value;
        node["template"]["globals"][i]["key"] >> key;
        node["template"]["globals"][i]["value"] >> value;
        settings.templateVars[key] = value;
      }
    }
  }

  if (node["aliases"].IsSequence()) {
    for (size_t i = 0; i < node["aliases"].size(); i++) {
      std::string uri, target;
      node["aliases"][i]["uri"] >> uri;
      node["aliases"][i]["target"] >> target;
      settings.aliases[uri] = target;
    }
  }

  if (node["tasks"].IsSequence()) {
    string_array vArray;
    for (size_t i = 0; i < node["tasks"].size(); i++) {
      std::string name, exp, path, timeout;
      node["tasks"][i]["import"] >> name;
      if (name.size()) {
        vArray.emplace_back("!!import:" + name);
        continue;
      }
      node["tasks"][i]["name"] >> name;
      node["tasks"][i]["cronexp"] >> exp;
      node["tasks"][i]["path"] >> path;
      node["tasks"][i]["timeout"] >> timeout;
      strLine = name + "`" + exp + "`" + path + "`" + timeout;
      vArray.emplace_back(std::move(strLine));
    }
    checkPreferenceImport(importItems(vArray, false));
    settings.cronTasks = INIBinding::from<CronTaskConfig>::from_ini(vArray);
  }

  if (node["server"].IsDefined()) {
    node["server"]["listen"] >> settings.listenAddress;
    node["server"]["port"] >> settings.listenPort;
    node["server"]["serve_file_root"] >>= settings.serveFileRoot;
  }

  if (node["statistics"].IsDefined()) {
    YAML::Node stats = node["statistics"];
    stats["enabled"] >> settings.statisticsEnabled;
    stats["data_dir"] >> settings.statisticsDataDir;
    stats["flush_interval"] >> settings.statisticsFlushInterval;
    if (stats["geo"].IsDefined()) {
      stats["geo"]["provider"] >> settings.statisticsGeoProvider;
      if (stats["geo"]["country_headers"].IsSequence()) {
        string_array country_headers;
        stats["geo"]["country_headers"] >> country_headers;
        if (!country_headers.empty())
          settings.statisticsCountryHeaders = country_headers;
      }
      if (stats["geo"]["china_region_headers"].IsSequence()) {
        string_array region_headers;
        stats["geo"]["china_region_headers"] >> region_headers;
        if (!region_headers.empty())
          settings.statisticsChinaRegionHeaders = region_headers;
      }
    }
    if (stats["dashboard_auth"].IsDefined()) {
      YAML::Node auth = stats["dashboard_auth"];
      auth["enabled"] >> settings.dashboardAuthEnabled;
      auth["username"] >> settings.dashboardAuthUsername;
      auth["password"] >> settings.dashboardAuthPassword;
      auth["max_failures"] >> settings.dashboardAuthMaxFailures;
      auth["window_seconds"] >> settings.dashboardAuthWindowSeconds;
      auth["lock_seconds"] >> settings.dashboardAuthLockSeconds;
      if (auth["client_ip"].IsDefined()) {
        YAML::Node client_ip = auth["client_ip"];
        client_ip["header"] >> settings.dashboardAuthClientIpHeader;
        if (client_ip["trusted_proxy_cidrs"].IsSequence())
          client_ip["trusted_proxy_cidrs"] >>
              settings.dashboardAuthTrustedProxyCidrs;
      }
    }
  }
  if (node["security"].IsDefined()) {
    if (node["security"]["profile"].IsDefined()) {
      settings.securityDiagnostics.profileSource = "file:yaml";
      settings.securityDiagnostics.profileFileSource = "file:yaml";
      node["security"]["profile"] >> settings.securityProfile;
    }
    if (node["security"]["allow_public_upload"].IsDefined()) {
      settings.securityDiagnostics.uploadSource = "file:yaml";
      settings.securityDiagnostics.uploadFileSource = "file:yaml";
      node["security"]["allow_public_upload"] >> settings.allowPublicUpload;
    }
  }
}

template <class T, class... U>
void find_if_exist(const toml::value &v, const toml::value::key_type &k,
                   T &target, U &&...args) {
  if (v.contains(k))
    target = toml::find<T>(v, k);
  if constexpr (sizeof...(args) > 0)
    find_if_exist(v, std::forward<U>(args)...);
}

void operate_toml_kv_table(
    const std::vector<toml::table> &arr, const toml::value::key_type &key_name,
    const toml::value::key_type &value_name,
    std::function<void(const toml::value &, const toml::value &)> binary_op) {
  for (const toml::table &table : arr) {
    const auto &key = table.at(key_name), &value = table.at(value_name);
    binary_op(key, value);
  }
}

static void readTOMLConf(Settings &settings, const toml::value &root,
                         PreferenceLoad &load) {
  const auto &section_common = root.at("common");
  const auto &section_advanced = root.at("advanced");
  applyConfiguredLogLevel(
      settings, toml::find_or<std::string>(section_advanced, "log_level", ""),
      toml::find_or<bool>(section_advanced, "print_debug_info", false),
      load.log);
  if (section_advanced.contains("resource_control")) {
    settings.resourceControl =
        toml::find<std::string>(section_advanced, "resource_control");
    settings.resourceControlSource = "file:toml";
  }

  bool enabled = true;
  find_if_exist(section_advanced, "enable_cache", enabled);
  readAdvancedScalars(settings, load, enabled, [&](const char *key, auto &value) {
    find_if_exist(section_advanced, key, value);
  });

  string_array default_url, insert_url;

  find_if_exist(section_common, "default_url", default_url, "insert_url",
                insert_url);
  settings.defaultUrls = join(default_url, "|");
  settings.insertUrls = join(insert_url, "|");

  bool filter = false;
  find_if_exist(
      section_common, "exclude_remarks", settings.excludeRemarks,
      "include_remarks", settings.includeRemarks, "enable_insert",
      settings.enableInsert, "enable_filter", filter);
  readCommonScalars(settings, [&](const char *key, auto &value) {
    find_if_exist(section_common, key, value);
  });

  if (root.contains("proxy_provider")) {
    const auto &section_proxy_provider =
        root.as_table().at("proxy_provider");
    if (!section_proxy_provider.is_table()) {
      throw std::invalid_argument("proxy_provider 必须是 TOML 表。");
    }
    if (section_proxy_provider.contains("interval")) {
      const auto &interval =
          section_proxy_provider.as_table().at("interval");
      if (!interval.is_integer()) {
        throw std::invalid_argument(
            "proxy_provider.interval 必须是 TOML 整数。");
      }
      settings.proxyProviderInterval =
          requireProxyProviderInterval(interval.as_integer());
    }
    if (section_proxy_provider.contains("proxy_direct")) {
      const auto &proxy_direct =
          section_proxy_provider.as_table().at("proxy_direct");
      if (!proxy_direct.is_boolean()) {
        throw std::invalid_argument(
            "proxy_provider.proxy_direct 必须是 TOML 布尔值。");
      }
      settings.proxyProviderDirect = proxy_direct.as_boolean();
    }
    if (section_proxy_provider.contains("health_check_url")) {
      const auto &health_check_url =
          section_proxy_provider.as_table().at("health_check_url");
      if (!health_check_url.is_string()) {
        throw std::invalid_argument(
            "proxy_provider.health_check_url 必须是字符串。");
      }
      settings.proxyProviderHealthCheckUrl =
          readProxyProviderHealthCheckUrl(health_check_url.as_string());
    }
  }

  if (filter)
    find_if_exist(section_common, "filter_script", settings.filterScript);
  else
    settings.filterScript.clear();

  auto section_custom_openclash =
      toml::find_or(root, "custom_openclash_rules",
                    toml::value(toml::table()));
  find_if_exist(section_custom_openclash, "fallback_enabled",
                settings.customOpenClashRulesSourceSwitch);

  settings.streamNodeRules = toml::find_or<RegexMatchConfigs>(
      root, "userinfo", "stream_rule", RegexMatchConfigs{});
  settings.timeNodeRules = toml::find_or<RegexMatchConfigs>(
      root, "userinfo", "time_rule", RegexMatchConfigs{});

  const auto &section_node_pref = root.at("node_pref");

  find_if_exist(
      section_node_pref, "udp_flag", settings.UDPFlag, "tcp_fast_open_flag",
      settings.TFOFlag, "skip_cert_verify_flag", settings.skipCertVerify,
      "tls13_flag", settings.TLS13Flag, "sort_flag", settings.enableSort,
      "sort_script", settings.sortScript, "filter_deprecated_nodes",
      settings.filterDeprecated, "append_sub_userinfo", settings.appendUserinfo,
      "clash_use_new_field_name", settings.clashUseNewField,
      "clash_proxies_style", settings.clashProxiesStyle,
      "singbox_add_clash_modes", settings.singBoxAddClashModes);

  auto renameconfs = toml::find_or<std::vector<toml::value>>(section_node_pref,
                                                             "rename_node", {});
  checkPreferenceImport(importItems(renameconfs, "rename_node", false));
  settings.renames = toml::get<RegexMatchConfigs>(toml::value(renameconfs));

  const auto &section_managed = root.at("managed_config");

  find_if_exist(section_managed, "write_managed_config",
                settings.writeManagedConfig, "managed_config_prefix",
                settings.managedConfigPrefix, "config_update_interval",
                settings.updateInterval, "config_update_strict",
                settings.updateStrict, "quanx_device_id", settings.quanXDevID);

  const auto &section_surge_external = root.at("surge_external_proxy");
  find_if_exist(section_surge_external, "surge_ssr_path", settings.surgeSSRPath,
                "resolve_hostname", settings.surgeResolveHostname);

  if (root.contains("remote_subscription")) {
    const auto &section_remote_subscription =
        root.as_table().at("remote_subscription");
    if (section_remote_subscription.is_table()) {
      find_if_exist(section_remote_subscription, "surge_policy_path",
                    settings.surgePolicyPath, "surfboard_policy_path",
                    settings.surfboardPolicyPath, "loon_remote_proxy",
                    settings.loonRemoteProxy);
    }
  }

  if (root.contains("singbox")) {
    const auto &section_singbox = root.as_table().at("singbox");
    if (section_singbox.is_table()) {
      find_if_exist(section_singbox, "wireguard_endpoint",
                    settings.singBoxWireGuardEndpoint, "snell_outbound",
                    settings.singBoxSnellOutbound);
    }
  }

  const auto &section_emojis = root.at("emojis");

  find_if_exist(section_emojis, "enabled", settings.emojiEnabled,
                "add_emoji", settings.addEmoji, "remove_old_emoji",
                settings.removeEmoji);

  auto emojiconfs =
      toml::find_or<std::vector<toml::value>>(section_emojis, "emoji", {});
  checkPreferenceImport(importItems(emojiconfs, "emoji", false));
  settings.emojis = toml::get<RegexMatchConfigs>(toml::value(emojiconfs));

  auto groups =
      toml::find_or<std::vector<toml::value>>(root, "custom_groups", {});
  checkPreferenceImport(importItems(groups, "custom_groups", false));
  settings.customProxyGroups = toml::get<ProxyGroupConfigs>(toml::value(groups));

  const auto &section_ruleset = root.at("ruleset");

  find_if_exist(section_ruleset, "enabled", settings.enableRuleGen,
                "overwrite_original_rules", settings.overwriteOriginalRules,
                "update_ruleset_on_request", settings.updateRulesetOnRequest);

  auto rulesets = toml::find_or<std::vector<toml::value>>(root, "rulesets", {});
  checkPreferenceImport(importItems(rulesets, "rulesets", false));
  settings.customRulesets = toml::get<RulesetConfigs>(toml::value(rulesets));

  const auto &section_template = root.at("template");

  settings.templatePath = toml::find_or(section_template, "template_path", "template");

  operate_toml_kv_table(
      toml::find_or<std::vector<toml::table>>(section_template, "globals", {}),
      "key", "value", [&](const toml::value &key, const toml::value &value) {
        settings.templateVars[key.as_string()] = value.as_string();
      });

  operate_toml_kv_table(
      toml::find_or<std::vector<toml::table>>(root, "aliases", {}), "uri",
      "target", [&](const toml::value &key, const toml::value &value) {
        settings.aliases[key.as_string()] = value.as_string();
      });

  auto tasks = toml::find_or<std::vector<toml::value>>(root, "tasks", {});
  checkPreferenceImport(importItems(tasks, "tasks", false));
  settings.cronTasks = toml::get<CronTaskConfigs>(toml::value(tasks));

  const auto &section_server = root.at("server");

  find_if_exist(section_server, "listen", settings.listenAddress, "port",
                settings.listenPort, "serve_file_root",
                settings.serveFileRoot);

  auto section_statistics =
      toml::find_or(root, "statistics", toml::value(toml::table()));
  find_if_exist(section_statistics, "enabled", settings.statisticsEnabled,
                "data_dir", settings.statisticsDataDir, "flush_interval",
                settings.statisticsFlushInterval);
  auto section_statistics_geo =
      toml::find_or(section_statistics, "geo", toml::value(toml::table()));
  find_if_exist(section_statistics_geo, "provider",
                settings.statisticsGeoProvider);
  string_array country_headers = toml::find_or<string_array>(
      section_statistics_geo, "country_headers", string_array{});
  if (!country_headers.empty())
    settings.statisticsCountryHeaders = country_headers;
  string_array region_headers = toml::find_or<string_array>(
      section_statistics_geo, "china_region_headers", string_array{});
  if (!region_headers.empty())
    settings.statisticsChinaRegionHeaders = region_headers;
  auto section_dashboard_auth =
      toml::find_or(section_statistics, "dashboard_auth",
                    toml::value(toml::table()));
  find_if_exist(section_dashboard_auth, "enabled",
                settings.dashboardAuthEnabled, "username",
                settings.dashboardAuthUsername, "password",
                settings.dashboardAuthPassword, "max_failures",
                settings.dashboardAuthMaxFailures, "window_seconds",
                settings.dashboardAuthWindowSeconds, "lock_seconds",
                settings.dashboardAuthLockSeconds);
  auto section_dashboard_client_ip =
      toml::find_or(section_dashboard_auth, "client_ip",
                    toml::value(toml::table()));
  find_if_exist(section_dashboard_client_ip, "header",
                settings.dashboardAuthClientIpHeader);
  settings.dashboardAuthTrustedProxyCidrs = toml::find_or<string_array>(
      section_dashboard_client_ip, "trusted_proxy_cidrs",
      settings.dashboardAuthTrustedProxyCidrs);

  auto section_security =
      toml::find_or(root, "security", toml::value(toml::table()));
  if (section_security.contains("profile")) {
    settings.securityDiagnostics.profileSource = "file:toml";
    settings.securityDiagnostics.profileFileSource = "file:toml";
  }
  if (section_security.contains("allow_public_upload")) {
    settings.securityDiagnostics.uploadSource = "file:toml";
    settings.securityDiagnostics.uploadFileSource = "file:toml";
  }
  find_if_exist(section_security, "profile", settings.securityProfile,
                "allow_public_upload", settings.allowPublicUpload);
}

static void readINIConf(Settings &settings, INIReader &ini,
                        PreferenceLoad &load) {
  std::string early_log_level;
  bool early_print_debug_info = false;
  ini.get_if_exist("advanced", "log_level", early_log_level);
  ini.get_bool_if_exist("advanced", "print_debug_info", early_print_debug_info);
  applyConfiguredLogLevel(settings, early_log_level, early_print_debug_info,
                          load.log);

  const auto read = [&]<typename T>(const char *key, T &value) {
    if constexpr (std::is_same_v<T, bool>)
      ini.get_bool_if_exist(key, value);
    else if constexpr (std::is_same_v<T, std::string>)
      ini.get_if_exist(key, value);
    else
      ini.get_number_if_exist(key, value);
  };

  ini.set_current_section("advanced");
  if (ini.item_exist("resource_control")) {
    ini.get_if_exist("resource_control", settings.resourceControl);
    settings.resourceControlSource = "file:ini";
  }
  std::optional<bool> enabled;
  if (ini.item_exist("enable_cache"))
    enabled = ini.get_bool("enable_cache");
  readAdvancedScalars(settings, load, enabled, read);

  string_array tempArray;
  // enter_section leaves the preceding section active if a section is missing.
  ini.set_current_section("common");
  ini.get_if_exist("default_url", settings.defaultUrls);
  settings.enableInsert = ini.get("enable_insert");
  ini.get_if_exist("insert_url", settings.insertUrls);
  if (ini.item_prefix_exist("exclude_remarks"))
    ini.get_all("exclude_remarks", settings.excludeRemarks);
  if (ini.item_prefix_exist("include_remarks"))
    ini.get_all("include_remarks", settings.includeRemarks);
  settings.filterScript =
      ini.get_bool("enable_filter") ? ini.get("filter_script") : "";
  readCommonScalars(settings, read);

  if (ini.section_exist("proxy_provider")) {
    ini.set_current_section("proxy_provider");
    if (ini.item_exist("interval")) {
      std::string interval;
      ini.get_if_exist("interval", interval);
      settings.proxyProviderInterval = requireProxyProviderInterval(interval);
    }
    if (ini.item_exist("proxy_direct")) {
      std::string proxy_direct;
      ini.get_if_exist("proxy_direct", proxy_direct);
      settings.proxyProviderDirect =
          requireProxyProviderDirect(proxy_direct);
    }
    if (ini.item_exist("health_check_url")) {
      settings.proxyProviderHealthCheckUrl =
          readProxyProviderHealthCheckUrl(ini.get("health_check_url"));
    }
  }

  if (ini.section_exist("custom_openclash_rules")) {
    ini.set_current_section("custom_openclash_rules");
    ini.get_bool_if_exist("fallback_enabled",
                          settings.customOpenClashRulesSourceSwitch);
  }

  if (ini.section_exist("surge_external_proxy")) {
    ini.set_current_section("surge_external_proxy");
    ini.get_if_exist("surge_ssr_path", settings.surgeSSRPath);
    ini.get_bool_if_exist("resolve_hostname", settings.surgeResolveHostname);
  }

  if (ini.section_exist("remote_subscription")) {
    ini.set_current_section("remote_subscription");
    ini.get_bool_if_exist("surge_policy_path", settings.surgePolicyPath);
    ini.get_bool_if_exist("surfboard_policy_path",
                          settings.surfboardPolicyPath);
    ini.get_bool_if_exist("loon_remote_proxy", settings.loonRemoteProxy);
  }

  if (ini.section_exist("singbox")) {
    ini.set_current_section("singbox");
    ini.get_bool_if_exist("wireguard_endpoint",
                          settings.singBoxWireGuardEndpoint);
    ini.get_bool_if_exist("snell_outbound", settings.singBoxSnellOutbound);
  }

  if (ini.section_exist("node_pref")) {
    ini.set_current_section("node_pref");
    settings.UDPFlag.set(ini.get("udp_flag"));
    settings.TFOFlag.set(ini.get("tcp_fast_open_flag"));
    settings.skipCertVerify.set(ini.get("skip_cert_verify_flag"));
    settings.TLS13Flag.set(ini.get("tls13_flag"));
    ini.get_bool_if_exist("sort_flag", settings.enableSort);
    settings.sortScript = ini.get("sort_script");
    ini.get_bool_if_exist("filter_deprecated_nodes", settings.filterDeprecated);
    ini.get_bool_if_exist("append_sub_userinfo", settings.appendUserinfo);
    ini.get_bool_if_exist("clash_use_new_field_name", settings.clashUseNewField);
    ini.get_if_exist("clash_proxies_style", settings.clashProxiesStyle);
    ini.get_bool_if_exist("singbox_add_clash_modes",
                          settings.singBoxAddClashModes);
    if (ini.item_prefix_exist("rename_node")) {
      ini.get_all("rename_node", tempArray);
      checkPreferenceImport(importItems(tempArray, false));
      settings.renames =
          INIBinding::from<RegexMatchConfig>::from_ini(tempArray, "@");
      eraseElements(tempArray);
    }
  }

  if (ini.section_exist("userinfo")) {
    ini.set_current_section("userinfo");
    if (ini.item_prefix_exist("stream_rule")) {
      ini.get_all("stream_rule", tempArray);
      checkPreferenceImport(importItems(tempArray, false));
      settings.streamNodeRules =
          INIBinding::from<RegexMatchConfig>::from_ini(tempArray, "|");
      eraseElements(tempArray);
    }
    if (ini.item_prefix_exist("time_rule")) {
      ini.get_all("time_rule", tempArray);
      checkPreferenceImport(importItems(tempArray, false));
      settings.timeNodeRules =
          INIBinding::from<RegexMatchConfig>::from_ini(tempArray, "|");
      eraseElements(tempArray);
    }
  }

  ini.set_current_section("managed_config");
  ini.get_bool_if_exist("write_managed_config", settings.writeManagedConfig);
  ini.get_if_exist("managed_config_prefix", settings.managedConfigPrefix);
  ini.get_int_if_exist("config_update_interval", settings.updateInterval);
  ini.get_bool_if_exist("config_update_strict", settings.updateStrict);
  ini.get_if_exist("quanx_device_id", settings.quanXDevID);

  ini.set_current_section("emojis");
  ini.get_bool_if_exist("enabled", settings.emojiEnabled);
  ini.get_bool_if_exist("add_emoji", settings.addEmoji);
  ini.get_bool_if_exist("remove_old_emoji", settings.removeEmoji);
  if (ini.item_prefix_exist("rule")) {
    ini.get_all("rule", tempArray);
    checkPreferenceImport(importItems(tempArray, false));
    settings.emojis =
        INIBinding::from<RegexMatchConfig>::from_ini(tempArray, ",");
    eraseElements(tempArray);
  }

  if (ini.section_exist("rulesets"))
    ini.set_current_section("rulesets");
  else
    ini.set_current_section("ruleset");
  ini.get_bool_if_exist("enabled", settings.enableRuleGen);
  if (settings.enableRuleGen) {
    ini.get_bool_if_exist("overwrite_original_rules",
                          settings.overwriteOriginalRules);
    ini.get_bool_if_exist("update_ruleset_on_request",
                          settings.updateRulesetOnRequest);
    if (ini.item_prefix_exist("ruleset")) {
      string_array vArray;
      ini.get_all("ruleset", vArray);
      checkPreferenceImport(importItems(vArray, false));
      settings.customRulesets = INIBinding::from<RulesetConfig>::from_ini(vArray);
    } else if (ini.item_prefix_exist("surge_ruleset")) {
      string_array vArray;
      ini.get_all("surge_ruleset", vArray);
      checkPreferenceImport(importItems(vArray, false));
      settings.customRulesets = INIBinding::from<RulesetConfig>::from_ini(vArray);
    }
  }

  if (ini.section_exist("proxy_groups"))
    ini.set_current_section("proxy_groups");
  else
    ini.set_current_section("clash_proxy_group");
  if (ini.item_prefix_exist("custom_proxy_group")) {
    string_array vArray;
    ini.get_all("custom_proxy_group", vArray);
    checkPreferenceImport(importItems(vArray, false));
    settings.customProxyGroups =
        INIBinding::from<ProxyGroupConfig>::from_ini(vArray);
  }

  ini.set_current_section("template");
  ini.get_if_exist("template_path", settings.templatePath);
  string_multimap tempmap;
  ini.get_items(tempmap);
  for (auto &x : tempmap) {
    if (x.first == "template_path")
      continue;
    settings.templateVars[x.first] = x.second;
  }

  if (ini.section_exist("aliases")) {
    ini.set_current_section("aliases");
    ini.get_items(tempmap);
    for (auto &x : tempmap)
      settings.aliases[x.first] = x.second;
  }

  if (ini.section_exist("tasks")) {
    string_array vArray;
    ini.set_current_section("tasks");
    ini.get_all("task", vArray);
    checkPreferenceImport(importItems(vArray, false));
    settings.cronTasks = INIBinding::from<CronTaskConfig>::from_ini(vArray);
  }

  ini.set_current_section("server");
  ini.get_if_exist("listen", settings.listenAddress);
  ini.get_int_if_exist("port", settings.listenPort);
  settings.serveFileRoot = ini.get("serve_file_root");

  if (ini.section_exist("statistics")) {
    ini.set_current_section("statistics");
    ini.get_bool_if_exist("enabled", settings.statisticsEnabled);
    ini.get_if_exist("data_dir", settings.statisticsDataDir);
    ini.get_int_if_exist("flush_interval", settings.statisticsFlushInterval);
    ini.get_if_exist("geo_provider", settings.statisticsGeoProvider);
    if (ini.item_exist("country_headers")) {
      string_array country_headers = split(ini.get("country_headers"), ",");
      for (std::string &header : country_headers)
        header = trimWhitespace(header, true, true);
      country_headers.erase(
          std::remove_if(country_headers.begin(), country_headers.end(),
                         [](const std::string &value) { return value.empty(); }),
          country_headers.end());
      if (!country_headers.empty())
        settings.statisticsCountryHeaders = country_headers;
    }
    if (ini.item_exist("china_region_headers")) {
      string_array region_headers =
          split(ini.get("china_region_headers"), ",");
      for (std::string &header : region_headers)
        header = trimWhitespace(header, true, true);
      region_headers.erase(
          std::remove_if(region_headers.begin(), region_headers.end(),
                         [](const std::string &value) { return value.empty(); }),
          region_headers.end());
      if (!region_headers.empty())
        settings.statisticsChinaRegionHeaders = region_headers;
    }
    ini.get_bool_if_exist("dashboard_auth_enabled",
                          settings.dashboardAuthEnabled);
    ini.get_if_exist("dashboard_auth_username",
                     settings.dashboardAuthUsername);
    ini.get_if_exist("dashboard_auth_password",
                     settings.dashboardAuthPassword);
    ini.get_int_if_exist("dashboard_auth_max_failures",
                         settings.dashboardAuthMaxFailures);
    ini.get_int_if_exist("dashboard_auth_window_seconds",
                         settings.dashboardAuthWindowSeconds);
    ini.get_int_if_exist("dashboard_auth_lock_seconds",
                         settings.dashboardAuthLockSeconds);
    ini.get_if_exist("dashboard_auth_client_ip_header",
                     settings.dashboardAuthClientIpHeader);
    if (ini.item_exist("dashboard_auth_trusted_proxy_cidrs")) {
      settings.dashboardAuthTrustedProxyCidrs =
          split(ini.get("dashboard_auth_trusted_proxy_cidrs"), ",");
    }
  }

  if (ini.section_exist("security")) {
    ini.set_current_section("security");
    if (ini.item_exist("profile")) {
      settings.securityDiagnostics.profileSource = "file:ini";
      settings.securityDiagnostics.profileFileSource = "file:ini";
      ini.get_if_exist("profile", settings.securityProfile);
    }
    if (ini.item_exist("allow_public_upload")) {
      settings.securityDiagnostics.uploadSource = "file:ini";
      settings.securityDiagnostics.uploadFileSource = "file:ini";
      const std::string raw_upload = ini.get("allow_public_upload");
      settings.securityDiagnostics.uploadInput = raw_upload;
      settings.securityDiagnostics.uploadInputValid =
          raw_upload == "true" || raw_upload == "false";
      ini.get_bool_if_exist("allow_public_upload", settings.allowPublicUpload);
    }
  }
}

static const char *readPreferenceFile(Settings &settings,
                                      PreferenceLoad &load,
                                      const char *&failure_event) {
  std::string data = fileGet(settings.prefPath, false);
  const auto extension = toLower(
      std::filesystem::path(settings.prefPath).extension().string());
  if (extension == ".yml" || extension == ".yaml" ||
      (extension != ".ini" && extension != ".toml" &&
       data.find("common:") != std::string::npos)) {
    failure_event = "PREFERENCE_YAML_PARSE_FAILED";
    YAML::Node yaml = YAML::Load(data);
    if (!yaml.size() || !yaml["common"])
      throw std::invalid_argument("YAML 偏好设置缺少必需的 common 节。");
    failure_event = "PREFERENCE_YAML_APPLY_FAILED";
    readYAMLConf(settings, yaml, load);
    return "YAML";
  }

  if (extension != ".ini") {
    failure_event = "PREFERENCE_TOML_PARSE_FAILED";
    toml::value conf;
    try {
      conf = parseToml(data, settings.prefPath);
    } catch (const std::exception &e) {
      if (extension == ".toml")
        throw;
      writeLog(LOG_LEVEL_DEBUG, "PREFERENCE_TOML_PROBE_FAILED detail=" +
                                    summarizeSensitiveTextForLog(e.what()));
    }
    if (!conf.is_empty() && toml::find_or<int>(conf, "version", 0)) {
      failure_event = "PREFERENCE_TOML_APPLY_FAILED";
      readTOMLConf(settings, conf, load);
      return "TOML";
    }
    if (extension == ".toml")
      throw std::invalid_argument("TOML 偏好设置缺少有效的 version 字段。");
  }

  failure_event = "PREFERENCE_INI_PARSE_FAILED";
  INIReader ini;
  ini.allow_dup_section_titles = true;
  if (ini.parse(std::move(data)) != INIREADER_EXCEPTION_NONE)
    throw std::invalid_argument(ini.get_last_error());
  if (ini.section_count() == 0)
    throw std::invalid_argument("INI 偏好设置缺少有效的配置节。");
  failure_event = "PREFERENCE_INI_APPLY_FAILED";
  readINIConf(settings, ini, load);
  return "INI";
}

static void finalizeRuntimeSettings(Settings &settings,
                                    const Settings &previous) {
  if (!settings.enableRuleGen) {
    settings.overwriteOriginalRules = false;
    settings.updateRulesetOnRequest = false;
  }
  finalizeBasicEnvironmentSettings(settings);
  finalizeManagedConfig(settings);
  finalizeSecuritySettings(settings);
  finalizePerformanceSettings(settings);
  finalizeDashboardAuthSettings(settings);
  if (previous.configGeneration != 0) {
    if (settings.listenAddress != previous.listenAddress ||
        settings.listenPort != previous.listenPort ||
        settings.statisticsEnabled != previous.statisticsEnabled) {
      throw std::invalid_argument(
          "listener and statistics enablement changes require a process restart");
    }
    if (settings.statisticsEnabled &&
        (settings.statisticsDataDir != previous.statisticsDataDir ||
         settings.statisticsFlushInterval != previous.statisticsFlushInterval ||
         settings.statisticsGeoProvider != previous.statisticsGeoProvider ||
         settings.statisticsCountryHeaders != previous.statisticsCountryHeaders ||
         settings.statisticsChinaRegionHeaders != previous.statisticsChinaRegionHeaders))
      throw std::invalid_argument("statistics storage and geo changes require a process restart");
  }
  prepareSchedule(settings, previous);
  configureResourceControl(settings, previous);
  if (!settings.updateRulesetOnRequest &&
      settings.customRulesets == previous.customRulesets &&
      settings.allowInsecureTls == previous.allowInsecureTls &&
      settings.proxyRuleset == previous.proxyRuleset &&
      settings.proxyBypass == previous.proxyBypass &&
      settings.maxAllowedDownloadSize == previous.maxAllowedDownloadSize &&
      settings.cacheRuleset == previous.cacheRuleset &&
      settings.serveCacheOnFetchFail == previous.serveCacheOnFetchFail)
    settings.rulesetsContent = previous.rulesetsContent;
  ++settings.configGeneration;
}

bool readConf() {
  guarded_mutex guard(gMutexConfigure);
  writeLog(LOG_LEVEL_INFO, "正在加载偏好设置...");

  const auto previous = captureSettingsSnapshot();
  auto next = std::make_shared<Settings>();
  PreferenceLoad load{{}, next->maxAllowedDownloadSize};
  next->maxAllowedDownloadSize = previous->maxAllowedDownloadSize;
  next->prefPath = global.prefPath;
  next->CFWChildProcess = global.CFWChildProcess;
  next->updateRulesetOnRequest = global.CFWChildProcess;
  next->generatorMode = global.generatorMode;
  next->generateProfiles = global.generateProfiles;
  next->configGeneration = previous->configGeneration;
  // Missing security keys on a CFW reload must not silently revert a
  // restricted instance to the LAN compatibility profile.
  if (previous->configGeneration != 0) {
    next->securityProfile = previous->securityProfile;
    next->securityDiagnostics.profileSource = "reload-retained";
  }

  const char *failure_event = "PREFERENCE_FILE_READ_FAILED";
  try {
    // Imports consult effectiveSettings() while parsing. Only this thread
    // should see the candidate until validation and runtime setup succeed.
    ScopedSettingsView scope(next);
    const char *format =
        readPreferenceFile(*next, load, failure_event);
    next->maxAllowedDownloadSize = load.download_limit;
    finalizeRuntimeSettings(*next, *previous);
    writeLog(LOG_LEVEL_INFO, std::string("已加载 ") + format + " 格式偏好设置。");
    if (previous->configGeneration == 0)
      global = *next;
    publishSettingsSnapshot(std::move(next));
    return true;
  } catch (const std::exception &e) {
    load.log.set(previous->logLevel);
    writeLog(LOG_LEVEL_FATAL, std::string(failure_event) + " detail=" +
                                  summarizeSensitiveTextForLog(e.what()));
    writeLog(LOG_LEVEL_FATAL, "偏好设置加载失败，已保留上一份有效配置。");
    return false;
  }
}

ExternalConfigLoadStatus loadExternalYAML(YAML::Node &node,
                                          ExternalConfig &ext,
                                          FetchContext context) {
  const Settings &settings = effectiveSettings();
  YAML::Node section = node["custom"];

  section["clash_rule_base"] >> ext.clash_rule_base;
  section["surge_rule_base"] >> ext.surge_rule_base;
  section["surfboard_rule_base"] >> ext.surfboard_rule_base;
  section["mellow_rule_base"] >> ext.mellow_rule_base;
  section["quan_rule_base"] >> ext.quan_rule_base;
  section["quanx_rule_base"] >> ext.quanx_rule_base;
  section["loon_rule_base"] >> ext.loon_rule_base;
  section["sssub_rule_base"] >> ext.sssub_rule_base;
  section["singbox_rule_base"] >> ext.singbox_rule_base;
  section["stash_rule_base"] >> ext.stash_rule_base;

  section["enable_rule_generator"] >> ext.enable_rule_generator;
  section["overwrite_original_rules"] >> ext.overwrite_original_rules;
  section["ruleprepend"] >> ext.rule_prepend_sources;
  section["ruleappend"] >> ext.rule_append_sources;

  const char *group_name = section["proxy_groups"].IsDefined()
                               ? "proxy_groups"
                               : "custom_proxy_group";
  if (section[group_name].size()) {
    string_array vArray;
    if (readGroup(section[group_name], vArray, settings.APIMode, context) != 0)
      return ExternalConfigLoadStatus::ImportFailed;
    ext.custom_proxy_group =
        INIBinding::from<ProxyGroupConfig>::from_ini(vArray);
  }

  const char *ruleset_name =
      section["rulesets"].IsDefined() ? "rulesets" : "surge_ruleset";
  if (section[ruleset_name].size()) {
    string_array vArray;
    if (readRuleset(section[ruleset_name], vArray, settings.APIMode, context) !=
        0)
      return ExternalConfigLoadStatus::ImportFailed;
    if (settings.maxAllowedRulesets &&
        vArray.size() > settings.maxAllowedRulesets) {
      writeLog(LOG_LEVEL_WARNING, "外部配置中的规则集数量已超过限制。");
      return ExternalConfigLoadStatus::ResourceLimitExceeded;
    }
    ext.surge_ruleset = INIBinding::from<RulesetConfig>::from_ini(vArray);
  }

  if (section["rename_node"].size()) {
    string_array vArray;
    if (readRegexMatch(section["rename_node"], "@", vArray, settings.APIMode,
                       context) != 0)
      return ExternalConfigLoadStatus::ImportFailed;
    ext.rename = INIBinding::from<RegexMatchConfig>::from_ini(vArray, "@");
  }

  ext.add_emoji = safe_as<std::string>(section["add_emoji"]);
  ext.remove_old_emoji = safe_as<std::string>(section["remove_old_emoji"]);
  const char *emoji_name = section["emojis"].IsDefined() ? "emojis" : "emoji";
  if (section[emoji_name].size()) {
    string_array vArray;
    if (readEmoji(section[emoji_name], vArray, settings.APIMode, context) != 0)
      return ExternalConfigLoadStatus::ImportFailed;
    ext.emoji = INIBinding::from<RegexMatchConfig>::from_ini(vArray, ",");
  }

  section["include_remarks"] >> ext.include;
  section["exclude_remarks"] >> ext.exclude;

  if (node["template_args"].IsSequence() && ext.tpl_args != NULL) {
    std::string key, value;
    for (size_t i = 0; i < node["template_args"].size(); i++) {
      node["template_args"][i]["key"] >> key;
      node["template_args"][i]["value"] >> value;
      ext.tpl_args->local_vars[key] = value;
    }
  }

  return ExternalConfigLoadStatus::Success;
}

ExternalConfigLoadStatus loadExternalTOML(toml::value &root,
                                          ExternalConfig &ext,
                                          FetchContext context) {
  auto section = toml::find(root, "custom");
  bool import_scope_limit = isPublicFetchRestricted(context);

  find_if_exist(section, "enable_rule_generator", ext.enable_rule_generator,
                "overwrite_original_rules", ext.overwrite_original_rules,
                "ruleprepend", ext.rule_prepend_sources, "ruleappend",
                ext.rule_append_sources,
                "clash_rule_base", ext.clash_rule_base, "surge_rule_base",
                ext.surge_rule_base, "surfboard_rule_base",
                ext.surfboard_rule_base, "mellow_rule_base",
                ext.mellow_rule_base, "quan_rule_base", ext.quan_rule_base,
                "quanx_rule_base", ext.quanx_rule_base, "loon_rule_base",
                ext.loon_rule_base, "sssub_rule_base", ext.sssub_rule_base,
                "singbox_rule_base", ext.singbox_rule_base,
                "stash_rule_base", ext.stash_rule_base, "add_emoji",
                ext.add_emoji, "remove_old_emoji", ext.remove_old_emoji,
                "include_remarks", ext.include, "exclude_remarks", ext.exclude);

  if (ext.tpl_args != nullptr)
    operate_toml_kv_table(
        toml::find_or<std::vector<toml::table>>(section, "template_args", {}),
        "key", "value", [&](const toml::value &key, const toml::value &value) {
          std::string val = toml::format(value);
          ext.tpl_args->local_vars[key.as_string()] = val;
        });

  auto groups =
      toml::find_or<std::vector<toml::value>>(root, "custom_groups", {});
  if (importItems(groups, "custom_groups", import_scope_limit, context) != 0)
    return ExternalConfigLoadStatus::ImportFailed;
  ext.custom_proxy_group = toml::get<ProxyGroupConfigs>(toml::value(groups));

  auto rulesets = toml::find_or<std::vector<toml::value>>(root, "rulesets", {});
  if (importItems(rulesets, "rulesets", import_scope_limit, context) != 0)
    return ExternalConfigLoadStatus::ImportFailed;
  const Settings &settings = effectiveSettings();
  if (settings.maxAllowedRulesets &&
      rulesets.size() > settings.maxAllowedRulesets) {
    writeLog(LOG_LEVEL_WARNING, "外部配置中的规则集数量已超过限制。");
    return ExternalConfigLoadStatus::ResourceLimitExceeded;
  }
  ext.surge_ruleset = toml::get<RulesetConfigs>(toml::value(rulesets));

  auto emojiconfs = toml::find_or<std::vector<toml::value>>(root, "emoji", {});
  if (importItems(emojiconfs, "emoji", import_scope_limit, context) != 0)
    return ExternalConfigLoadStatus::ImportFailed;
  ext.emoji = toml::get<RegexMatchConfigs>(toml::value(emojiconfs));

  auto renameconfs =
      toml::find_or<std::vector<toml::value>>(root, "rename_node", {});
  if (importItems(renameconfs, "rename_node", import_scope_limit, context) !=
      0)
    return ExternalConfigLoadStatus::ImportFailed;
  ext.rename = toml::get<RegexMatchConfigs>(toml::value(renameconfs));

  return ExternalConfigLoadStatus::Success;
}

static ExternalConfigLoadStatus
parseExternalConfigContent(const std::string &path,
                           const std::string &base_content,
                           ExternalConfig &ext, FetchContext context) {
  const Settings &settings = effectiveSettings();
  ext.rule_sources_context = context;
  try {
    YAML::Node yaml = YAML::Load(base_content);
    if (yaml.size() && yaml["custom"].IsDefined())
      return loadExternalYAML(yaml, ext, context);
    toml::value conf = parseToml(base_content, path);
    if (!conf.is_empty() && toml::find_or<int>(conf, "version", 0))
      return loadExternalTOML(conf, ext, context);
  } catch (YAML::Exception &e) {
    // ignore
  } catch (toml::exception &e) {
    // ignore
  }

  INIReader ini;
  ini.store_isolated_line = true;
  ini.set_isolated_items_section("custom");
  if (ini.parse(base_content) != INIREADER_EXCEPTION_NONE) {
    // std::cerr<<"Load external configuration failed. Reason:
    // "<<ini.get_last_error()<<"\n";
    writeLog(LOG_LEVEL_ERROR, "EXTERNAL_CONFIG_INI_PARSE_FAILED detail=" +
                    summarizeSensitiveTextForLog(ini.get_last_error()));
    return ExternalConfigLoadStatus::ParseFailed;
  }

  ini.enter_section("custom");
  if (ini.item_prefix_exist("custom_proxy_group")) {
    string_array vArray;
    ini.get_all("custom_proxy_group", vArray);
    if (importItems(vArray, settings.APIMode, context) != 0)
      return ExternalConfigLoadStatus::ImportFailed;
    ext.custom_proxy_group =
        INIBinding::from<ProxyGroupConfig>::from_ini(vArray);
  }
  std::string ruleset_name =
      ini.item_prefix_exist("ruleset") ? "ruleset" : "surge_ruleset";
  if (ini.item_prefix_exist(ruleset_name)) {
    string_array vArray;
    ini.get_all(ruleset_name, vArray);
    if (importItems(vArray, settings.APIMode, context) != 0)
      return ExternalConfigLoadStatus::ImportFailed;
    if (settings.maxAllowedRulesets &&
        vArray.size() > settings.maxAllowedRulesets) {
      writeLog(LOG_LEVEL_WARNING, "外部配置中的规则集数量已超过限制。");
      return ExternalConfigLoadStatus::ResourceLimitExceeded;
    }
    ext.surge_ruleset = INIBinding::from<RulesetConfig>::from_ini(vArray);
  }

  ini.get_if_exist("clash_rule_base", ext.clash_rule_base);
  ini.get_if_exist("surge_rule_base", ext.surge_rule_base);
  ini.get_if_exist("surfboard_rule_base", ext.surfboard_rule_base);
  ini.get_if_exist("mellow_rule_base", ext.mellow_rule_base);
  ini.get_if_exist("quan_rule_base", ext.quan_rule_base);
  ini.get_if_exist("quanx_rule_base", ext.quanx_rule_base);
  ini.get_if_exist("loon_rule_base", ext.loon_rule_base);
  ini.get_if_exist("sssub_rule_base", ext.sssub_rule_base);
  ini.get_if_exist("singbox_rule_base", ext.singbox_rule_base);
  ini.get_if_exist("stash_rule_base", ext.stash_rule_base);

  ini.get_bool_if_exist("overwrite_original_rules",
                        ext.overwrite_original_rules);
  ini.get_bool_if_exist("enable_rule_generator", ext.enable_rule_generator);
  ini.get_all("ruleprepend", ext.rule_prepend_sources);
  ini.get_all("ruleappend", ext.rule_append_sources);

  if (ini.item_prefix_exist("rename")) {
    string_array vArray;
    ini.get_all("rename", vArray);
    if (importItems(vArray, settings.APIMode, context) != 0)
      return ExternalConfigLoadStatus::ImportFailed;
    ext.rename = INIBinding::from<RegexMatchConfig>::from_ini(vArray, "@");
  }
  ext.add_emoji = ini.get("add_emoji");
  ext.remove_old_emoji = ini.get("remove_old_emoji");
  if (ini.item_prefix_exist("emoji")) {
    string_array vArray;
    ini.get_all("emoji", vArray);
    if (importItems(vArray, settings.APIMode, context) != 0)
      return ExternalConfigLoadStatus::ImportFailed;
    ext.emoji = INIBinding::from<RegexMatchConfig>::from_ini(vArray, ",");
  }
  if (ini.item_prefix_exist("include_remarks"))
    ini.get_all("include_remarks", ext.include);
  if (ini.item_prefix_exist("exclude_remarks"))
    ini.get_all("exclude_remarks", ext.exclude);

  if (ini.section_exist("template") && ext.tpl_args != nullptr) {
    ini.enter_section("template");
    string_multimap tempmap;
    ini.get_items(tempmap);
    for (auto &x : tempmap)
      ext.tpl_args->local_vars[x.first] = x.second;
  }

  return ExternalConfigLoadStatus::Success;
}

namespace {

constexpr size_t kExternalConfigCacheEntries = 64;
constexpr size_t kExternalConfigCacheBytes = 8 * 1024 * 1024;
constexpr const char *kExternalConfigParserIdentity =
    "external-config:auto-yaml-toml-ini:v3";

struct CachedExternalConfig {
  ExternalConfigLoadStatus status = ExternalConfigLoadStatus::ParseFailed;
  ExternalConfig config;
  string_map local_vars;
  size_t cache_bytes = 0;
};

ConcurrentLruCache<std::string, CachedExternalConfig> external_config_cache(
    kExternalConfigCacheEntries, kExternalConfigCacheBytes);

static std::string buildExternalConfigCacheKey(
    const std::string &base_content, FetchContext context,
    unsigned long long config_generation) {
  return getMD5(base_content) + ":" +
         std::to_string(static_cast<int>(context)) + ":" +
         std::to_string(config_generation) + ":" +
         kExternalConfigParserIdentity;
}

static size_t localVarsSize(const string_map &vars) {
  size_t bytes = 0;
  for (const auto &[name, value] : vars)
    bytes += name.size() + value.size();
  return bytes;
}

} // namespace

bool isExternalConfigCacheableContent(const std::string &content) {
  std::string lower = toLower(content);
  static const string_array dynamic_markers = {
      "!!import:", "!!script:", "import:", "script:",
      "import =",  "import=",    "script =", "script="};
  for (const std::string &marker : dynamic_markers) {
    if (lower.find(marker) != std::string::npos)
      return false;
  }
  return true;
}

size_t externalConfigCacheMaxEntries() {
  return external_config_cache.maxEntries();
}

size_t externalConfigCacheMaxBytes() {
  return external_config_cache.maxBytes();
}

void clearExternalConfigCache() { external_config_cache.clear(); }

void configureExternalConfigCache(size_t max_entries, size_t max_bytes) {
  external_config_cache.setLimits(max_entries, max_bytes);
}

void setExternalConfigCacheGrowthFrozen(bool frozen) noexcept {
  try {
    external_config_cache.setGrowthFrozen(frozen);
  } catch (...) {
  }
}

ExternalConfigLoadResult loadExternalConfigFromContent(
    const std::string &path, const std::string &config,
    ExternalConfig &ext, FetchContext context,
    const string_map *resolved_imports,
    string_array *missing_imports) {
  template_args empty_tpl_args;
  template_args *request_tpl_args =
      ext.tpl_args ? ext.tpl_args : &empty_tpl_args;
  const Settings &settings = effectiveSettings();
  std::string base_content;
  if (config.empty())
    return {ExternalConfigLoadStatus::FetchFailed};

  bool template_fetch_failed = false;
  if (render_template(config, *request_tpl_args, base_content,
                      settings.templatePath, context,
                      &template_fetch_failed) != 0 ||
      template_fetch_failed)
    return {ExternalConfigLoadStatus::RenderFailed};

  return loadExternalConfigFromRenderedContent(
      path, base_content, ext, context, resolved_imports,
      missing_imports, isExternalConfigCacheableContent(config));
}

ExternalConfigLoadResult loadExternalConfigFromRenderedContent(
    const std::string &path, const std::string &base_content,
    ExternalConfig &ext, FetchContext context,
    const string_map *resolved_imports,
    string_array *missing_imports,
    bool source_cacheable) {
  template_args empty_tpl_args;
  template_args *request_tpl_args =
      ext.tpl_args ? ext.tpl_args : &empty_tpl_args;
  const Settings &settings = effectiveSettings();
  if (base_content.empty())
    return {ExternalConfigLoadStatus::FetchFailed};

  ScopedResolvedImportView import_view(resolved_imports,
                                       missing_imports);

  bool cache_enabled =
      settings.cacheConfig > 0 && source_cacheable &&
      isExternalConfigCacheableContent(base_content);
  const std::string key = buildExternalConfigCacheKey(
      base_content, context, settings.configGeneration);

  CachedExternalConfig cached = external_config_cache.getOrCompute(
      key, cache_enabled,
      [&] {
        CachedExternalConfig value;
        template_args parsed_tpl_args = *request_tpl_args;
        parsed_tpl_args.local_vars.clear();
        ExternalConfig parsed;
        parsed.tpl_args = &parsed_tpl_args;
        value.status =
            parseExternalConfigContent(path, base_content, parsed, context);
        value.local_vars = std::move(parsed_tpl_args.local_vars);
        parsed.tpl_args = nullptr;
        value.config = std::move(parsed);
        value.cache_bytes =
            base_content.size() + localVarsSize(value.local_vars);
        return value;
      },
      [](const CachedExternalConfig &value)
          -> ConcurrentLruCache<std::string,
                                CachedExternalConfig>::CacheSize {
        if (value.status != ExternalConfigLoadStatus::Success)
          return std::nullopt;
        return value.cache_bytes;
      });

  if (cached.status != ExternalConfigLoadStatus::Success)
    return {cached.status};

  template_args *destination_tpl_args = ext.tpl_args;
  ext = std::move(cached.config);
  ext.tpl_args = destination_tpl_args;
  if (destination_tpl_args) {
    for (const auto &[name, value] : cached.local_vars)
      destination_tpl_args->local_vars[name] = value;
  }
  return {ExternalConfigLoadStatus::Success};
}

ExternalConfigLoadResult loadExternalConfig(const std::string &path,
                                            ExternalConfig &ext,
                                            FetchContext context) {
  const Settings &settings = effectiveSettings();
  ProxyPolicy proxy = parseProxy(settings.proxyConfig, settings.proxyBypass);
  std::string config =
      fetchFile(path, proxy, settings.cacheConfig, true, context);
  return loadExternalConfigFromContent(path, config, ext, context);
}
