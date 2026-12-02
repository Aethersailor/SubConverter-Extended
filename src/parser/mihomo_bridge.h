#ifndef MIHOMO_BRIDGE_H
#define MIHOMO_BRIDGE_H

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>


namespace mihomo {

enum class MrsBehavior { Domain, IPCidr };

std::string decodeMrsRuleset(const std::string &content, MrsBehavior behavior,
                             std::size_t max_output_bytes, uint64_t workspace_bytes);

/**
 * @brief Proxy node structure parsed from subscription links
 */
struct ProxyNode {
  std::string name;
  std::string type;
  std::string server;
  int port;
  // Complete JSON object returned by Mihomo. Keeping one canonical document
  // avoids the lossy string map/type sidecar split used by the old bridge.
  std::string canonical_json;
};

/**
 * @brief Parse subscription content using mihomo's parser
 *
 * @param subscription Base64-encoded or plain-text subscription data
 * @return Vector of parsed proxy nodes
 * @throws std::runtime_error if parsing fails
 */
std::vector<ProxyNode> parseSubscription(const std::string &subscription);

/**
 * @brief Check if mihomo parser is available
 * @return true if the Go library is properly linked
 */
bool isMihomoParserAvailable();

struct AgeRecipient {
  std::string recipient;
  std::string fingerprint;
  std::string source;
};

/**
 * @brief Resolve one Age public or secret key to a public recipient.
 * @throws std::runtime_error when the key is invalid.
 */
AgeRecipient resolveAgeRecipient(const std::string &key);

/**
 * @brief Encrypt text using Mihomo's official Age ASCII armor implementation.
 * @throws std::runtime_error when encryption fails.
 */
std::string encryptAgeArmored(const std::string &data,
                              const std::string &recipient);

} // namespace mihomo

#endif // MIHOMO_BRIDGE_H
