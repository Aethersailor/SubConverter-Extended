#ifndef SUBCONVERTER_POLICY_ANALYSIS_H
#define SUBCONVERTER_POLICY_ANALYSIS_H

#include <string>

struct Request;
struct Response;

namespace subscription {

std::string policyEditor(Request &request, Response &response);
std::string analyzePolicy(Request &request, Response &response);
int analyzePolicyStdin(bool envelope);

} // namespace subscription
#endif
