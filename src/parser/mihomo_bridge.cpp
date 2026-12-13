#include "mihomo_bridge.h"
#include <nlohmann/json.hpp>
#include <chrono>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <utility>
#include <cstring>
#include "parser/config/proxy_utils.h"
#include "utils/parser_memory.h"
#include "utils/string.h"

#ifdef USE_MIHOMO_PARSER
#include "libmihomo.h"
#endif

// Go library functions (generated from libconvert.h)
extern "C" {
char *ConvertSubscription(char *data);
char *ResolveAgeRecipient(char *key);
char *EncryptAgeArmored(char *data, char *recipient);
void ReleaseUnusedMemory();
void FreeString(char *s);
}

namespace {

constexpr size_t kLargeSubscriptionThreshold = 256 * 1024;
constexpr auto kGoMemoryReleaseInterval = std::chrono::seconds(30);

void releaseGoMemoryAfterLargeParse(size_t subscription_size) noexcept {
  if (subscription_size < kLargeSubscriptionThreshold)
    return;

  try {
    static std::mutex release_mutex;
    static std::chrono::steady_clock::time_point last_release;
    static bool released_once = false;

    std::unique_lock<std::mutex> lock(release_mutex, std::try_to_lock);
    if (!lock.owns_lock())
      return;

    auto now = std::chrono::steady_clock::now();
    if (released_once && now - last_release < kGoMemoryReleaseInterval)
      return;

    ReleaseUnusedMemory();
    last_release = now;
    released_once = true;
  } catch (...) {
    // Memory reclamation is opportunistic and must never fail a conversion.
  }
}

class LargeParseMemoryGuard {
public:
  explicit LargeParseMemoryGuard(size_t subscription_size)
      : subscription_size_(subscription_size) {}

  ~LargeParseMemoryGuard() {
    releaseGoMemoryAfterLargeParse(subscription_size_);
  }

private:
  size_t subscription_size_;
};

// Extract the fields used by filters, scripts and target overrides while the
// bridge JSON is already parsed. Keep the complete mapping for Clash output.
void projectProxyOptions(const nlohmann::json &canonical, Proxy &node) {
  const bool is_vless = node.Type == ProxyType::VLESS;
  const bool is_hysteria2 = node.Type == ProxyType::Hysteria2;

  for (auto it = canonical.begin(); it != canonical.end(); ++it) {
    const std::string &key = it.key();
    if (!it->is_string() && !it->is_boolean() && !it->is_number())
      continue;

    std::string value;
    if (it->is_string())
      value = it->get<std::string>();
    else if (it->is_boolean())
      value = it->get<bool>() ? "true" : "false";
    else
      value = it->dump();

    if (key == "password")
      node.Password = value;
    else if (key == "cipher" || key == "method")
      node.EncryptMethod = value;
    else if (key == "uuid")
      node.UserId = value;
    else if (key == "alterId")
      node.AlterId = std::stoi(value);
    else if (key == "udp") {
      // The Go bridge also accepts 0/1 and strconv.ParseBool spellings.
      node.UDP = value == "true" || value == "1" || value == "True" ||
                 value == "TRUE" || value == "t" || value == "T";
    } else if (is_hysteria2 && key == "skip-cert-verify")
      node.AllowInsecure = (value == "true");
    else if (key == "tls")
      node.TLSStr = is_vless && value == "true" ? "tls" : value;
    else if (key == "sni" || key == "servername")
      node.ServerName = value;
    else if (key == "network")
      node.TransferProtocol = value;
    else if (is_vless && key == "flow")
      node.Flow = value;
    else if (is_vless &&
             (key == "client-fingerprint" || key == "fingerprint"))
      node.Fingerprint = value;
    else if (is_vless && key == "packet-encoding")
      node.PacketEncoding = value;
    else if (is_hysteria2 && key == "obfs")
      node.OBFSParam = value;
    else if (is_hysteria2 && key == "obfs-password")
      node.OBFSPassword = value;
    else if (is_hysteria2 && key == "ports")
      node.Ports = value;
  }

  if (!is_vless)
    return;

  if (const auto ws = canonical.find("ws-opts");
      ws != canonical.end() && ws->is_object()) {
    node.Path = ws->value("path", std::string());
    if (const auto headers = ws->find("headers");
        headers != ws->end() && headers->is_object()) {
      node.Host = headers->value("Host", headers->value("host", std::string()));
      node.Edge = headers->value("Edge", headers->value("edge", std::string()));
    }
  }

  if (const auto grpc = canonical.find("grpc-opts");
      grpc != canonical.end() && grpc->is_object() && !grpc->empty()) {
    node.GRPCServiceName = grpc->value("grpc-service-name", std::string());
    node.Path = node.GRPCServiceName;
    node.GRPCMode = grpc->value("grpc-mode", std::string());
  }

  if (const auto reality = canonical.find("reality-opts");
      reality != canonical.end() && reality->is_object()) {
    node.PublicKey = reality->value("public-key", std::string());
    node.ShortId = reality->value("short-id", std::string());
  }

  auto alpn = canonical.find("alpn");
  if (alpn != canonical.end()) {
    if (alpn->is_array()) {
      for (const auto &value : *alpn) {
        if (value.is_string())
          node.AlpnList.emplace_back(value.get<std::string>());
      }
    } else if (alpn->is_string()) {
      node.AlpnList.emplace_back(alpn->get<std::string>());
    }
  }
}

} // namespace

namespace mihomo {

std::string decodeMrsRuleset(const std::string &content, MrsBehavior behavior,
                             std::size_t max_output_bytes, uint64_t workspace_bytes) {
#ifdef USE_MIHOMO_PARSER
  LargeParseMemoryGuard memory_guard(content.size());
  char *raw_text = nullptr;
  std::size_t text_size = 0;
  const auto decode_limit = static_cast<std::size_t>(std::min<uint64_t>(workspace_bytes / 8, SIZE_MAX));
  const auto text_limit = static_cast<std::size_t>(std::min<uint64_t>(workspace_bytes / 4, max_output_bytes));
  const auto status = DecodeMrsRulesetWithBudget(
      const_cast<char *>(content.data()), content.size(),
      behavior == MrsBehavior::IPCidr, text_limit, decode_limit,
      &raw_text, &text_size);
  if (status == MRS_DECODE_LIMIT || (status == MRS_OUTPUT_LIMIT && text_limit < max_output_bytes))
    throw std::invalid_argument("MRS ruleset exceeds the decoder memory budget.");
  if (status == MRS_OUTPUT_LIMIT)
    throw BoundedOutputExceeded();
  if (status != MRS_OK)
    throw std::invalid_argument("Invalid MRS ruleset or mismatched behavior.");
  std::unique_ptr<char, decltype(&FreeString)> text(raw_text, &FreeString);
  reserveBoundedOutputBytes(text_size);
  return std::string(text.get(), text_size);
#else
  (void)content;
  (void)behavior;
  (void)max_output_bytes;
  (void)workspace_bytes;
  throw std::runtime_error("MRS expansion requires the Mihomo bridge.");
#endif
}

std::vector<Proxy> parseSubscription(const std::string &subscription) {
  reserveSubscriptionParseMemory(subscription);
  std::vector<Proxy> nodes;
  LargeParseMemoryGuard memory_guard(subscription.size());

  // Call Go function
  char *raw_result =
      ConvertSubscription(const_cast<char *>(subscription.c_str()));
  if (!raw_result) {
    throw std::runtime_error("调用 Go ConvertSubscription 函数失败");
  }
  std::unique_ptr<char, decltype(&FreeString)> result(raw_result, &FreeString);
  const uint64_t json_bytes = std::strlen(result.get());
  if (json_bytes > UINT64_MAX / 4) throw BoundedOutputExceeded();
  reserveBoundedOutputBytes(json_bytes * 4);

  // Parse JSON result
  try {
    auto json_result = nlohmann::json::parse(result.get());
    result.reset();

    // Check for error
    if (json_result.contains("error")) {
      std::string error = json_result["error"];
      throw std::runtime_error("Mihomo 解析器错误：" + error);
    }

    nodes.reserve(json_result.size());
    for (auto &item : json_result) {
      auto &node = nodes.emplace_back();
      node.Remark = item.value("name", "");
      node.Type = getProxyTypeFromString(item.value("type", ""));
      node.Hostname = item.value("server", "");
      if (const auto port = item.find("port"); port != item.end()) {
        if (port->is_number())
          node.Port = port->get<int>();
        else if (port->is_string())
          node.Port = to_int(port->get_ref<const std::string &>(), 0);
      }
      node.CanonicalProxyJson = item.dump();
      projectProxyOptions(item, node);
      // Release each mapping as its compact representation takes ownership.
      item = nullptr;
    }
  } catch (const nlohmann::json::exception &e) {
    throw std::runtime_error(std::string("JSON 解析错误：") + e.what());
  }

  return nodes;
}

bool isMihomoParserAvailable() {
  // Simple check: try to call the function with empty input
  try {
    char empty[] = "";
    char *result = ConvertSubscription(empty);
    if (result) {
      FreeString(result);
      return true;
    }
  } catch (...) {
    return false;
  }
  return false;
}

AgeRecipient resolveAgeRecipient(const std::string &key) {
  char *result =
      ResolveAgeRecipient(const_cast<char *>(key.c_str()));
  if (!result)
    throw std::runtime_error("Age 密钥解析失败");

  std::string payload(result);
  FreeString(result);
  auto parsed = nlohmann::json::parse(payload);
  if (parsed.contains("error"))
    throw std::runtime_error(parsed.value("error", "invalid age key"));

  AgeRecipient resolved;
  resolved.recipient = parsed.value("recipient", "");
  resolved.fingerprint = parsed.value("fingerprint", "");
  resolved.source = parsed.value("source", "");
  if (resolved.recipient.empty() || resolved.fingerprint.size() != 64)
    throw std::runtime_error("Age 密钥解析结果无效");
  return resolved;
}

std::string encryptAgeArmored(const std::string &data,
                              const std::string &recipient) {
  char *result = EncryptAgeArmored(const_cast<char *>(data.c_str()),
                                   const_cast<char *>(recipient.c_str()));
  if (!result)
    throw std::runtime_error("Age 加密失败");

  std::string payload(result);
  FreeString(result);
  if (payload.rfind("OK\n", 0) != 0)
    throw std::runtime_error("Age 加密失败");
  return payload.substr(3);
}

} // namespace mihomo
