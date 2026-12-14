#include <algorithm>
#include <iostream>
#include <libcron/Cron.h>
#include <memory>
#include <stdexcept>
#include <string>

#include "config/crontask.h"
#include "handler/multithread.h"
#include "handler/settings.h"
#include "handler/settings_view.h"
#include "script_quickjs.h"
#include "utils/logger.h"
#include "utils/system.h"

struct CronSchedule {
  libcron::Cron<> timer;
};

struct script_info {
  std::string name;
  time_t begin_time = 0;
  time_t timeout = 0;
};

int timeout_checker(JSRuntime *rt, void *opaque) {
  script_info info = *static_cast<script_info *>(opaque);
  if (info.timeout != 0 &&
      time(NULL) >= info.begin_time + info.timeout) /// timeout reached
  {
    writeLog(LOG_LEVEL_WARNING,
             "脚本 '" + info.name + "' 已超过超时时间 " +
                 std::to_string(info.timeout) + " 秒，正在终止。");
    return 1;
  }
  return 0;
}

void prepareSchedule(Settings &next, const Settings &previous) {
  if (next.cronTasks.empty())
    return;

  // A CFW reload can happen on every request. Preserve the next run time
  // without touching the live timer from a request thread.
  if (std::equal(next.cronTasks.begin(), next.cronTasks.end(),
                 previous.cronTasks.begin(), previous.cronTasks.end(),
                 [](const CronTaskConfig &a, const CronTaskConfig &b) {
                   return a.Name == b.Name && a.CronExp == b.CronExp &&
                          a.Path == b.Path && a.Timeout == b.Timeout;
                 })) {
    next.cronSchedule = previous.cronSchedule;
    return;
  }
  next.cronSchedule = std::make_shared<CronSchedule>();
  for (const CronTaskConfig &x : next.cronTasks) {
    const bool added = next.cronSchedule->timer.add_schedule(x.Name, x.CronExp, [x](auto &) {
      qjs::Runtime runtime;
      qjs::Context context(runtime);
      try {
        script_runtime_init(runtime);
        script_context_init(context);
        defer(script_cleanup(context);)
        const Settings &settings = effectiveSettings();
        ProxyPolicy proxy = parseProxy(settings.proxyConfig, settings.proxyBypass);
        std::string script = fetchFile(x.Path, proxy, settings.cacheConfig);
        if (script.empty()) {
          writeLog(LOG_LEVEL_WARNING,
                   "脚本 '" + x.Name + "' 运行失败：文件为空或不存在！");
          return;
        }
        script_info info;
        if (x.Timeout > 0) {
          info.begin_time = time(NULL);
          info.timeout = x.Timeout;
          info.name = x.Name;
          JS_SetInterruptHandler(JS_GetRuntime(context.ctx), timeout_checker,
                                 &info);
        }
        context.eval(script);
      } catch (const qjs::exception &) {
        script_print_stack(context);
      }
    });
    if (!added) {
      if (previous.configGeneration != 0)
        throw std::invalid_argument("定时任务表达式无效。");
      writeLog(LOG_LEVEL_WARNING, "已忽略无效的定时任务表达式。");
    }
  }
}

void cron_tick() {
  auto settings = captureSettingsSnapshot();
  if (settings->cronSchedule) {
    ScopedSettingsView scope(settings);
    settings->cronSchedule->timer.tick();
  }
}
