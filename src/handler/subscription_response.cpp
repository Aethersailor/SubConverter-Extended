#include "subscription_flow.h"
#include "subscription_route.h"

#include "conversion_request.h"
#include "interfaces.h"
#include "parser/mihomo_bridge.h"
#include "statistics.h"
#include "sub_request_key.h"
#include "utils/bounded_output.h"
#include "utils/string.h"
#include "utils/urlencode.h"

namespace subscription {

static void applyExplainPrivacyHeaders(Response &response) {
  response.headers["Cache-Control"] = "private, no-store, max-age=0";
  response.headers["Pragma"] = "no-cache";
}

static AgeResponseContext consumeAgeResponseContext(Request &request) {
  AgeResponseContext context;
  auto iter = request.headers.find("X-Age-Public-Key");
  if (iter == request.headers.end())
    return context;

  context.requested = true;
  std::string supplied_key = std::move(iter->second);
  request.headers.erase(iter);
  try {
    mihomo::AgeRecipient resolved = mihomo::resolveAgeRecipient(supplied_key);
    context.recipient = std::move(resolved.recipient);
    context.fingerprint = std::move(resolved.fingerprint);
  } catch (...) {
    context.valid = false;
  }
  std::fill(supplied_key.begin(), supplied_key.end(), '\0');
  supplied_key.clear();
  return context;
}

static std::string rejectAgeRequest(Response &response,
                                    const std::string &message) {
  response.status_code = 400;
  response.content_type = "text/plain; charset=utf-8";
  response.headers["Cache-Control"] = "private, no-store";
  response.headers["X-SCE-Age"] = "rejected";
  appendVaryHeader(response, "X-Age-Public-Key");
  return message;
}

std::string finalizeSubResponse(const Request &request, Response &response,
                                std::string body, const AgeResponseContext &age,
                                size_t max_output_bytes) {
  RequestStageTimer serialize_timer(request.context, RequestStage::Serialize);
  if (isTruthyRequestValue(getUrlArg(request.argument, "explain")))
    applyExplainPrivacyHeaders(response);
  // User-Agent can select target=auto and affects subscription/provider
  // request headers. Separate every /sub representation in shared caches.
  appendVaryHeader(response, "User-Agent");
  // Every /sub representation varies on this header, including the plaintext
  // variant, so shared caches cannot serve plaintext to an encrypted request.
  appendVaryHeader(response, "X-Age-Public-Key");
  if (!age.requested)
    return body;

  response.headers["Cache-Control"] = "private, no-store";
  response.headers["X-SCE-Age-Recipient"] = age.fingerprint;
  if (response.status_code < 200 || response.status_code >= 300) {
    response.headers["X-SCE-Age"] = "error-not-encrypted";
    return body;
  }
  if (request.method == "HEAD" ||
      isTruthyRequestValue(getUrlArg(request.argument, "explain"))) {
    response.headers["X-SCE-Age"] = "diagnostic-not-encrypted";
    return body;
  }

  try {
    const size_t fixed_overhead = checkedBoundedOutputSize(
        8192, age.recipient.size(), std::numeric_limits<size_t>::max());
    const size_t doubled_body = checkedBoundedOutputSize(
        body.size(), body.size(), std::numeric_limits<size_t>::max());
    const size_t encrypted_upper_bound = checkedBoundedOutputSize(
        doubled_body, fixed_overhead, std::numeric_limits<size_t>::max());
    if (body.capacity() > max_output_bytes ||
        encrypted_upper_bound > max_output_bytes - body.capacity())
      throw BoundedOutputExceeded();
    reserveBoundedOutputBytes(checkedBoundedOutputSize(
        encrypted_upper_bound, encrypted_upper_bound,
        std::numeric_limits<size_t>::max()));
    body = mihomo::encryptAgeArmored(body, age.recipient);
    if (body.size() > encrypted_upper_bound ||
        body.capacity() > max_output_bytes)
      throw BoundedOutputExceeded();
    response.headers.erase("ETag");
    response.headers.erase("Content-MD5");
    response.headers.erase("Digest");
    response.headers["X-SCE-Age"] = "encrypted";
    return body;
  } catch (const BoundedOutputExceeded &) {
    throw;
  } catch (...) {
    response.status_code = 500;
    response.content_type = "text/plain; charset=utf-8";
    response.headers.erase("Subscription-UserInfo");
    response.headers.erase("Content-Disposition");
    response.headers["X-SCE-Age"] = "encryption-failed";
    return "Internal error: Age response encryption failed.\n"
           "内部错误：Age 响应加密失败。";
  }
}

static bool shouldCoalesceSubRequest(const Request &request,
                                     const Settings &settings) {
  if (!settings.enableRequestCoalescing)
    return false;
  if (request.method != "GET" ||
      (request.url != kLegacyRoute && request.url != kPolicyRoute))
    return false;
  if (isTruthyRequestValue(getUrlArg(request.argument, "upload")))
    return false;
  return true;
}

shared_response_body tryMakeRetainedResponseBody(
    std::string body, OwnerAdmissionLease *working) noexcept {
  const uint64_t content_bytes = static_cast<uint64_t>(body.capacity());
  RetainedResponseByteLease lease;
  if (!(working ? working->transferRetainedBytes(content_bytes, lease)
                : lease.acquire(content_bytes)))
    return {};
  try {
    auto result = std::make_shared<ImmutableResponseBody>();
    result->content = std::move(body);
    result->retained_bytes = std::move(lease);
    return result;
  } catch (...) {
    std::string().swap(body);
    return {};
  }
}

void recordTrackedSubRequest(bool track, const Request &request,
                                    const Response &response,
                                    uint64_t rule_conversions) {
  if (!track)
    return;
  if (response.status_code < 200 || response.status_code >= 300)
    return;
  statistics::recordSubscriptionConversion(request, rule_conversions);
}

static SettingsSnapshot captureSettingsForSubRequest(Request &request) {
  SettingsSnapshot current = captureEffectiveSettingsSnapshot();
  if (!current->reloadConfOnRequest || !current->CFWChildProcess ||
      current->generatorMode)
    return current;

  std::string target = getUrlArg(request.argument, "target");
  if (target == "auto") {
    tribool clash_new_field;
    int surge_version =
        to_int(getUrlArg(request.argument, "ver"), 3);
    matchUserAgent(request.headers["User-Agent"], target, clash_new_field,
                   surge_version);
  }
  if (findTargetDescriptor(target)) {
    readConf();
    return captureSettingsSnapshot();
  }
  return current;
}

PreparedSubRequest prepareSubRequest(Request &request,
                                            Response &response,
                                            std::string &early_body) {
  PreparedSubRequest prepared;
  // Early validation failures do not pass through finalizeSubResponse.
  appendVaryHeader(response, "User-Agent");
  prepared.explain_request =
      isTruthyRequestValue(getUrlArg(request.argument, "explain"));
  if (prepared.explain_request)
    applyExplainPrivacyHeaders(response);
  prepared.age = consumeAgeResponseContext(request);
  if (prepared.age.requested && !prepared.age.valid) {
    early_body = rejectAgeRequest(
        response,
        "Invalid X-Age-Public-Key: expected one Mihomo-supported Age public "
        "or secret key.\n"
        "X-Age-Public-Key 无效：应提供一个 Mihomo 支持的 Age 公钥或私钥。");
    prepared.early_complete = true;
    return prepared;
  }
  if (prepared.age.requested &&
      getUrlArg(request.argument, "target") != "clash") {
    early_body = rejectAgeRequest(
        response,
        "Invalid request: Age response encryption is supported only for "
        "target=clash.\n"
        "无效请求：Age 响应加密仅支持 target=clash。");
    prepared.early_complete = true;
    return prepared;
  }

  // CFW's compatibility reload remains after target validation, matching the
  // legacy control flow. Capture the view only after that transaction ends.
  prepared.settings = captureSettingsForSubRequest(request);
  ScopedSettingsView settings_scope(prepared.settings);
  const Settings &settings = *prepared.settings;
  prepared.coalesce = shouldCoalesceSubRequest(request, settings);
  if (prepared.coalesce) {
    prepared.key = buildSubRequestKey(
        request, prepared.age.fingerprint, settings.configGeneration,
        settings.managedConfigPrefix);
    prepared.coalesce = !prepared.key.empty();
  }
  return prepared;
}

} // namespace subscription
