#ifndef SUBCONVERTER_CONVERSION_DISPATCH_H
#define SUBCONVERTER_CONVERSION_DISPATCH_H

#include "conversion_service.h"
#include "subscription_flow.h"

enum class ExecutorSubmitStatus;

namespace subscription {

struct ConversionLoad {
  RequestCostClass cost;
  uint64_t bytes;
};

using DispatchResult = SchedulerAsyncResult<ConversionOutput>;
using DispatchCompletion = std::function<void(DispatchResult)>;

bool conversionShutdownRequested() noexcept;
ConversionLoad estimateConversionLoad(const Request &request);
ConversionResult schedulerFailure(const std::shared_ptr<RequestContext> &context,
                                  SchedulerSubmitStatus status);
ConversionResult rulesetFailure(const std::shared_ptr<RequestContext> &context,
                                ExecutorSubmitStatus status);
ConversionResult cancellationResult(RequestCancellationResponse cancellation);

ConversionOutput dispatchSync(Request &request, const PreparedSubRequest &prepared,
                              bool track, const std::shared_ptr<RequestContext> &client,
                              Response response = {});
void dispatchAsync(Request request,
                   std::shared_ptr<const PreparedSubRequest> prepared,
                   bool track, ConversionLoad load,
                   std::shared_ptr<RequestContext> client,
                   DispatchCompletion completion);

} // namespace subscription

#endif
