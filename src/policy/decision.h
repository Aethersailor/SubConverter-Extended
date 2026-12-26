#ifndef SUBCONVERTER_POLICY_DECISION_H
#define SUBCONVERTER_POLICY_DECISION_H

#include <cstdint>

namespace subscription {

// Fidelity and delivery are distinct from the action actually taken. For
// example, an unsupported group may be skipped or reject the whole request.
enum class Decision : uint8_t { Native, ServerSide, Equivalent, Approximate, Unsupported };

constexpr const char *decisionName(Decision decision) noexcept {
  switch (decision) {
  case Decision::Native: return "native";
  case Decision::ServerSide: return "server-side";
  case Decision::Equivalent: return "equivalent";
  case Decision::Approximate: return "approximate";
  case Decision::Unsupported: return "unsupported";
  }
  return "unsupported";
}

} // namespace subscription

#endif
