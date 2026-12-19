#ifndef SUBCONVERTER_POLICY_EXPLAIN_H
#define SUBCONVERTER_POLICY_EXPLAIN_H

#include <rapidjson/writer.h>

#include "utils/bounded_output.h"

namespace subscription {

struct PolicyOutcomes;
struct TargetPlan;

void writePolicyPlan(rapidjson::Writer<BoundedOutputSink> &writer,
                     const TargetPlan &target, const PolicyOutcomes &outcomes);

} // namespace subscription

#endif
