#include "interfaces.h"

#include <future>
#include <limits>
#include <utility>

#include "config/binding.h"
#include "conversion_dispatch.h"
#include "generator/config/ruleconvert.h"
#include "ruleset_output.h"
#include "settings_view.h"
#include "utils/base64/base64.h"
#include "utils/bounded_executor.h"
#include "utils/string.h"

extern string_array ClashRuleTypes, SurgeRuleTypes, QuanXRuleTypes;

std::string getRuleset(RESPONSE_CALLBACK_ARGS) {
  ScopedSettingsView settings_scope(captureEffectiveSettingsSnapshot());
  const auto &argument = request.argument;
  /// type: 1 for Surge, 2 for Quantumult X, 3 for Clash domain rule-provider, 4
  /// for Clash ipcidr rule-provider, 5 for Surge DOMAIN-SET, 6 for Clash
  /// classical ruleset
  std::string url = urlSafeBase64Decode(getUrlArg(argument, "url")),
              group = urlSafeBase64Decode(getUrlArg(argument, "group"));
  std::string output_content;
  const int type_int = to_int(getUrlArg(argument, "type"), 0);

  if (url.empty() || (type_int == 2 && group.empty()) ||
      (type_int < 1 || type_int > 6)) {
    response.status_code = 400;
    return "Invalid request: missing or invalid ruleset parameters.\n"
           "无效请求：规则集参数缺失或无效。\n"
           "Required: url and type=1..6; group is required when type=2.\n"
           "必须提供 url 和 type=1..6；当 type=2 时还必须提供 group。";
  }

  string_array sources = split(url, "|");
  for (std::string &x : sources)
    x.insert(0, "ruleset,");
  std::vector<RulesetContent> rulesets;
  RulesetConfigs configs = INIBinding::from<RulesetConfig>::from_ini(sources);
  refreshRulesets(configs, rulesets, FetchContext::PublicRequest);
  bool has_content = false;
  for (RulesetContent &x : rulesets) {
    std::string content;
    try {
      content = waitWithoutCpuPermit([&] { return x.rule_content.get(); });
    } catch (const ExecutorSubmitError &error) {
      if (error.status() == ExecutorSubmitStatus::Accepted)
        throw;
      return subscription::rulesetFailure(request.context, error.status())
          .applyTo(response);
    } catch (const std::future_error &) {
      return subscription::rulesetFailure(request.context, ExecutorSubmitStatus::Stopping)
          .applyTo(response);
    }
    const bool native_domains = type_int == 3 && x.rule_type == RULESET_CLASH_DOMAIN;
    try {
      content = convertRulesetSource(x, content, std::numeric_limits<size_t>::max(),
                                    {.domain_regex = type_int == 4 || type_int == 6,
                                     .native_domains = native_domains});
      if (content.empty()) continue;
      has_content = true;
      appendRulesetOutput(output_content, std::move(content), type_int, group,
                          {ClashRuleTypes, SurgeRuleTypes, QuanXRuleTypes}, native_domains);
    } catch (const RulesetConversionError &error) {
      response.status_code = 400;
      return std::string("Cannot convert ruleset / 无法转换规则集：") + error.what();
    }
  }

  if (!has_content) {
    response.status_code = 400;
    return "Invalid request: no valid rules were found in the supplied "
           "ruleset source.\n"
           "无效请求：提供的规则集来源中未找到有效规则。\n"
           "Please check whether the URL is reachable and the ruleset type "
           "matches the content.\n"
           "请检查链接是否可访问，以及规则集类型是否与内容匹配。";
  }

  return finishRulesetOutput(std::move(output_content), type_int);
}

namespace {

void convertAsync(Request request, bool track, async_response_completion completion) {
  defaultConversionService().convertSubscriptionAsync(
      std::move(request), track,
      [completion = std::move(completion)](ConversionResult result) {
        Response response;
        auto body = std::move(result).applyTo(response);
        completion(std::move(response), std::move(body));
      });
}

} // namespace

std::string subconverter(RESPONSE_CALLBACK_ARGS) {
  return defaultConversionService().convertSubscription(request, false)
      .applyTo(response);
}

std::string subconverterTracked(RESPONSE_CALLBACK_ARGS) {
  return defaultConversionService().convertSubscription(request, true)
      .applyTo(response);
}

void subconverterAsync(Request request, async_response_completion completion) {
  convertAsync(std::move(request), false, std::move(completion));
}

void subconverterTrackedAsync(Request request, async_response_completion completion) {
  convertAsync(std::move(request), true, std::move(completion));
}
