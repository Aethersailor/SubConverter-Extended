#ifndef SUBCONVERTER_SUBSCRIPTION_FLOW_H
#define SUBCONVERTER_SUBSCRIPTION_FLOW_H

#include <cstdint>
#include <functional>
#include <limits>
#include <memory>
#include <string>

#include "handler/settings_view.h"
#include "runtime/conversion_flow.h"
#include "runtime/owner_admission.h"
#include "server/webserver.h"

namespace subscription {

struct AgeResponseContext {
  bool requested = false;
  bool valid = true;
  std::string recipient;
  std::string fingerprint;
};

struct PreparedSubRequest {
  SettingsSnapshot settings;
  AgeResponseContext age;
  std::string key;
  bool explain_request = false;
  bool coalesce = false;
  bool early_complete = false;
};

struct ForceMaxFlowOutput {
  Response response;
  std::string body;
  uint64_t rule_conversions = 0;
  bool capacity_rejected = false;
};

using ForceMaxFlowCompletion =
    std::function<void(ForceMaxFlowOutput, ConversionFlowTerminal)>;

PreparedSubRequest prepareSubRequest(Request &request, Response &response,
                                     std::string &early_body);
std::string finalizeSubResponse(
    const Request &request, Response &response, std::string body,
    const AgeResponseContext &age,
    size_t max_output_bytes = std::numeric_limits<size_t>::max());
shared_response_body tryMakeRetainedResponseBody(
    std::string body, OwnerAdmissionLease *working = nullptr) noexcept;
void recordTrackedSubRequest(bool track, const Request &request,
                             const Response &response, uint64_t rule_conversions);

bool startForceMaxFlow(
    Request request, std::shared_ptr<const PreparedSubRequest> prepared,
    bool track_statistics, bool record_direct_statistics,
    ForceMaxFlowCompletion completion, OwnerAdmissionLease admission);

} // namespace subscription

#endif
