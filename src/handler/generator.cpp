#include "interfaces.h"

#include <algorithm>
#include <cstdio>
#include <ctime>
#include <memory>
#include <utility>

#include "multithread.h"
#include "parser/subscription_userinfo.h"
#include "settings.h"
#include "settings_view.h"
#include "subscription_route.h"
#include "utils/file.h"
#include "utils/ini_reader/ini_reader.h"
#include "utils/logger.h"
#include "utils/network.h"
#include "utils/redact.h"
#include "utils/stl_extra.h"
#include "utils/string.h"
#include "utils/time_compat.h"

namespace {

bool validPolicyOptions(const INIReader &ini, const std::string &section) {
  const auto *items = ini.section_items(section);
  if (!items)
    return false;
  // Inspect every occurrence, including options on a profile wrapper. A
  // diagnostic body or a direct download must never replace a configuration.
  for (const auto &[key, value] : *items) {
    if (key == "profile_data" || key == "upload_path" ||
        ((key == "direct" || key == "upload" || key == "explain") &&
         value != "false" && value != "0")) {
      writeLog(LOG_LEVEL_ERROR, "--gen-policy 不支持此选项：" + key);
      return false;
    }
  }
  return true;
}

bool loadGeneratorProfile(const std::string &paths, string_multimap &arguments,
                          bool policy) {
  const auto profiles = split(paths, "|");
  for (size_t i = 0; i < profiles.size(); ++i) {
    INIReader ini;
    if (ini.parse(fileGet(profiles[i], true)) != INIREADER_EXCEPTION_NONE ||
        !ini.section_exist("Profile")) {
      if (policy)
        return false;
      writeLog(i == 0 ? LOG_LEVEL_ERROR : LOG_LEVEL_WARNING,
               "无法读取生成配置档：" + profiles[i]);
      if (i == 0)
        return false;
      continue;
    }
    if (policy && !validPolicyOptions(ini, "Profile"))
      return false;
    // Only the first profile supplies options. The rest contribute URLs.
    if (i == 0) {
      ini.get_items("Profile", arguments);
      // The obsolete profile token must not enter a managed subscription URL.
      arguments.erase("token");
      if (arguments.empty())
        return false;
      continue;
    }
    auto url = ini.get("Profile", "url");
    if (url.empty()) {
      if (policy)
        return false;
      continue;
    }
    auto first = arguments.find("url");
    if (first == arguments.end())
      arguments.emplace("url", std::move(url));
    else if (first->second.empty())
      first->second = std::move(url);
    else
      first->second += "|" + url;
  }
  return !arguments.empty();
}

std::string intToStream(unsigned long long stream) {
  char chrs[16] = {}, units[6] = {' ', 'K', 'M', 'G', 'T', 'P'};
  double streamval = stream;
  unsigned int level = 0;
  while (streamval > 1024.0) {
    if (level >= 5)
      break;
    level++;
    streamval /= 1024.0;
  }
  snprintf(chrs, 15, "%.2f %cB", streamval, units[level]);
  return {chrs};
}

std::string subInfoToMessage(const std::string &subinfo) {
  using ull = unsigned long long;
  const auto fields = parseSubscriptionUserInfoFields(subinfo);
  std::string retdata, useddata = "N/A", totaldata = "N/A", expirydata = "N/A";
  ull used = to_number<ull>(fields.upload, 0) + to_number<ull>(fields.download, 0),
      tot = to_number<ull>(fields.total, 0);
  auto expiry = to_number<time_t>(fields.expire, 0);
  if (used != 0)
    useddata = intToStream(used);
  if (tot != 0)
    totaldata = intToStream(tot);
  if (expiry != 0) {
    char buffer[30];
    struct tm dt;
    if (localtime_r(&expiry, &dt) &&
        strftime(buffer, sizeof(buffer), "%Y-%m-%d %H:%M", &dt))
      expirydata.assign(buffer);
  }
  if (useddata == "N/A" && totaldata == "N/A" && expirydata == "N/A")
    retdata = "不可用";
  else
    retdata += "已用流量：" + useddata + " 总流量：" + totaldata +
               " 到期时间：" + expirydata;
  return retdata;
}

int generateArtifacts(bool policy) {
  writeLog(LOG_LEVEL_INFO, "正在读取生成器配置...");
  const std::string config = fileGet("generate.ini");
  if (config.empty()) {
    writeLog(LOG_LEVEL_ERROR, "未找到生成器配置，或配置为空！");
    return -1;
  }

  INIReader ini;
  if (ini.parse(config) != INIREADER_EXCEPTION_NONE) {
    writeLog(LOG_LEVEL_ERROR, "GENERATOR_CONFIG_PARSE_FAILED detail=" +
                    summarizeSensitiveTextForLog(ini.get_last_error()));
    return -2;
  }
  writeLog(LOG_LEVEL_INFO, "生成器配置读取完成。\n");

  string_array sections = ini.get_section_names();
  if (policy && sections.empty()) {
    writeLog(LOG_LEVEL_ERROR, "生成器配置中没有生成项。");
    return -2;
  }
  // Validate the entire selection before replacing any output files.
  // A later misspelled section must not leave a partially updated batch.
  if (!global.generateProfiles.empty()) {
    writeLog(LOG_LEVEL_INFO,
             "正在按指定生成项生成：\"" + global.generateProfiles + "\"...");
    auto targets = split(global.generateProfiles, ",");
    for (std::string &x : targets) {
      x = trim(x);
      if (std::find(sections.cbegin(), sections.cend(), x) == sections.cend()) {
        writeLog(LOG_LEVEL_ERROR, "生成器设置中未找到生成项：\"" + x + "\"！");
        return -3;
      }
    }
    sections = std::move(targets);
  } else
    writeLog(LOG_LEVEL_INFO, "正在生成所有生成项...");

  ProxyPolicy proxy = parseProxy(global.proxySubscription, global.proxyBypass);
  bool failed = false;
  for (const auto &x : sections) {
    Response response;
    writeLog(LOG_LEVEL_INFO, "正在生成生成项：'" + x + "'。");
    ini.enter_section(x);
    const auto path = ini.get("path");
    if (path.empty()) {
      writeLog(LOG_LEVEL_ERROR, "生成项 '" + x + "' 缺少输出路径，跳过。");
      failed = true;
      continue;
    }
    if (policy && !validPolicyOptions(ini, x)) {
      failed = true;
      continue;
    }
    const bool profile = ini.item_exist("profile");
    const bool direct = !profile && ini.get_bool("direct");
    std::string content;
    if (direct) {
      content = fetchFile(ini.get("url"), proxy, global.cacheSubscription);
      if (content.empty()) {
        writeLog(LOG_LEVEL_ERROR, "生成项 '" + x + "' 下载失败，保留原文件。");
        failed = true;
        continue;
      }
      content.insert(0, "\xEF\xBB\xBF");
    } else {
      Request request;
      if (profile) {
        if (!loadGeneratorProfile(ini.get("profile"), request.argument, policy)) {
          writeLog(LOG_LEVEL_ERROR, "生成项 '" + x + "' 无法加载配置档。");
          failed = true;
          continue;
        }
      } else {
        ini.get_items(request.argument);
        request.argument.erase("path");
      }
      request.argument.emplace("expand", "true");
      if (policy) {
        request.url = subscription::kPolicyRoute;
        try {
          content = subconverter(request, response);
        } catch (...) {
          // Parser exceptions can include untrusted input.
          writeLog(LOG_LEVEL_ERROR, "生成项 '" + x + "' 转换异常，保留原文件。");
          if (offline_generation::blocked())
            return -1;
          failed = true;
          continue;
        }
        if (offline_generation::blocked()) {
          writeLog(LOG_LEVEL_ERROR, "离线生成不允许网络请求、域名解析或执行脚本，已停止生成并保留当前项原文件。");
          return -1;
        }
      } else {
        content = subconverter(request, response);
      }
      if (response.status_code != 200) {
        writeLog(LOG_LEVEL_ERROR, "生成项 '" + x + "' 生成失败！" +
                     (policy ? "status=" + std::to_string(response.status_code)
                             : "原因：" + content));
        failed = true;
        continue;
      }
    }
    const int write_result = fileWrite(path, content, true);
    if (fileCommitFailed(write_result)) {
      writeLog(LOG_LEVEL_ERROR,
               "生成项 '" + x + "' 写入失败：'" + path + "'。" +
                   (fileCommitTemporaryRemaining(write_result)
                        ? " temporary_file_remaining=true"
                        : " temporary_file_remaining=false"));
      failed = true;
      continue;
    }
    // The rename is already visible even if the directory sync failed.
    if (fileCommitDurabilityUnconfirmed(write_result)) {
      writeLog(LOG_LEVEL_WARNING,
               "ARTIFACT_WRITE_VISIBLE target=" + x +
                   " new_file_visible=true durability=unconfirmed "
                   "action=continue");
    }
    if (direct)
      continue;
    const auto iter = response.headers.find("Subscription-UserInfo");
    if (!policy && iter != response.headers.end())
      writeLog(LOG_LEVEL_INFO,
               "生成项 '" + x + "' 的用户信息：" + subInfoToMessage(iter->second));
    writeLog(LOG_LEVEL_INFO, "生成项 '" + x + "' 生成成功！\n");
  }
  if (failed) {
    writeLog(LOG_LEVEL_ERROR, "存在失败的生成项，正在以失败状态退出...");
    return -1;
  }
  writeLog(LOG_LEVEL_INFO, "所有生成项已生成，正在退出...");
  return 0;
}

} // namespace

int simpleGenerator() { return generateArtifacts(false); }

int simplePolicyGenerator() {
  // Keep the CLI request out of Surge/Surfboard update URLs, even when
  // write_managed_config is enabled in the shared HTTP preferences.
  auto settings = std::make_shared<Settings>(*captureEffectiveSettingsSnapshot());
  settings->writeManagedConfig = false;
  ScopedSettingsView scope(std::move(settings));
  return generateArtifacts(true);
}
