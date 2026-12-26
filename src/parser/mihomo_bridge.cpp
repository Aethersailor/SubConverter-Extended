#include "mihomo_bridge.h"
#include <nlohmann/json.hpp>
#include <chrono>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <utility>
#include <cstring>
#include "parser/config/canonical_proxy.h"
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

using Value = CanonicalProxy::Value;

const Value *field(const Value &object, const char *key) {
  const auto it = object.FindMember(key);
  return it == object.MemberEnd() ? nullptr : &it->value;
}

const Value *objectField(const Value &object, const char *key) {
  const auto *value = field(object, key);
  return value && value->IsObject() ? value : nullptr;
}

std::string stringField(const Value &object, const char *key,
                        std::string fallback = {}) {
  const auto *value = field(object, key);
  if (!value)
    return fallback;
  if (!value->IsString())
    throw std::runtime_error(std::string("Invalid Mihomo string field: ") + key);
  return std::string(CanonicalProxy::text(*value));
}

std::string scalarText(const Value &value) {
  if (value.IsString())
    return std::string(CanonicalProxy::text(value));
  if (value.IsBool())
    return value.GetBool() ? "true" : "false";
  if (value.IsUint64())
    return std::to_string(value.GetUint64());
  if (value.IsInt64())
    return std::to_string(value.GetInt64());
  return nlohmann::json(value.GetDouble()).dump();
}

void projectProxyOptions(const Value &canonical, Proxy &node) {
  const bool is_vless = node.Type == ProxyType::VLESS;
  const bool is_hysteria2 = node.Type == ProxyType::Hysteria2;

  for (const auto &item : canonical.GetObject()) {
    const auto key = CanonicalProxy::text(item.name);
    const auto &value = item.value;
    if (!value.IsString() && !value.IsBool() && !value.IsNumber())
      continue;
    if (key == "password")
      node.Password = scalarText(value);
    else if (key == "cipher" || key == "method")
      node.EncryptMethod = scalarText(value);
    else if (key == "uuid")
      node.UserId = scalarText(value);
    else if (key == "alterId")
      node.AlterId = std::stoi(scalarText(value));
    else if (key == "udp") {
      const auto flag = scalarText(value);
      node.UDP = flag == "true" || flag == "1" || flag == "True" ||
                 flag == "TRUE" || flag == "t" || flag == "T";
    } else if (is_hysteria2 && key == "skip-cert-verify")
      node.AllowInsecure = scalarText(value) == "true";
    else if (key == "tls") {
      node.TLSStr = scalarText(value);
      if (is_vless && node.TLSStr == "true")
        node.TLSStr = "tls";
    } else if (key == "sni" || key == "servername")
      node.ServerName = scalarText(value);
    else if (key == "network")
      node.TransferProtocol = scalarText(value);
    else if (is_vless && key == "flow")
      node.Flow = scalarText(value);
    else if (is_vless && (key == "client-fingerprint" || key == "fingerprint"))
      node.Fingerprint = scalarText(value);
    else if (is_vless && key == "packet-encoding")
      node.PacketEncoding = scalarText(value);
    else if (is_hysteria2 && key == "obfs")
      node.OBFSParam = scalarText(value);
    else if (is_hysteria2 && key == "obfs-password")
      node.OBFSPassword = scalarText(value);
    else if (is_hysteria2 && key == "ports")
      node.Ports = scalarText(value);
  }

  if (!is_vless)
    return;
  if (const auto *ws = objectField(canonical, "ws-opts")) {
    node.Path = stringField(*ws, "path");
    if (const auto *headers = objectField(*ws, "headers")) {
      node.Host = stringField(*headers, "Host", stringField(*headers, "host"));
      node.Edge = stringField(*headers, "Edge", stringField(*headers, "edge"));
    }
  }
  if (const auto *grpc = objectField(canonical, "grpc-opts");
      grpc && grpc->MemberCount()) {
    node.GRPCServiceName = stringField(*grpc, "grpc-service-name");
    node.Path = node.GRPCServiceName;
    node.GRPCMode = stringField(*grpc, "grpc-mode");
  }
  if (const auto *reality = objectField(canonical, "reality-opts")) {
    node.PublicKey = stringField(*reality, "public-key");
    node.ShortId = stringField(*reality, "short-id");
  }
  if (const auto *alpn = field(canonical, "alpn")) {
    if (alpn->IsArray()) {
      for (const auto &item : alpn->GetArray())
        if (item.IsString())
          node.AlpnList.emplace_back(CanonicalProxy::text(item));
    } else if (alpn->IsString()) {
      node.AlpnList.emplace_back(CanonicalProxy::text(*alpn));
    }
  }
}

} // namespace

namespace mihomo {

#ifdef USE_MIHOMO_PARSER
bool matchesFactoryCopy(std::string &content, std::string &digest, bool legacy) {
  return PortableResourceMatches(content.data(), content.size(), digest.data(), legacy) != 0;
}
#endif

void waitForRuntime() noexcept {
#ifdef USE_MIHOMO_PARSER
  // Every cgo entry waits for package initialization. FreeString delegates
  // to free(3), so a null argument synchronizes with the existing bridge
  // without allocating, parsing input or requiring a new exported symbol.
  FreeString(nullptr);
#endif
}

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

  // Go marshals maps in sorted key order. Move each independently owned
  // mapping into the node instead of serializing it again for the exporter.
  CanonicalProxy::Document document;
  document.Parse<rapidjson::kParseFullPrecisionFlag |
                 rapidjson::kParseValidateEncodingFlag>(result.get(), json_bytes);
  result.reset();
  if (document.HasParseError())
    throw std::runtime_error("Invalid Mihomo JSON result");
  if (document.IsObject() && document.HasMember("error"))
    throw std::runtime_error("Mihomo 解析器错误：" + stringField(document, "error"));
  if (!document.IsArray())
    throw std::runtime_error("Expected a Mihomo proxy array");

  nodes.reserve(document.Size());
  for (auto &item : document.GetArray()) {
    if (!item.IsObject())
      throw std::runtime_error("Expected a Mihomo proxy mapping");
    auto &node = nodes.emplace_back();
    node.Remark = stringField(item, "name");
    node.Type = getProxyTypeFromString(stringField(item, "type"));
    node.Hostname = stringField(item, "server");
    if (const auto *port = field(item, "port")) {
      if (port->IsNumber())
        node.Port = static_cast<uint16_t>(port->GetDouble());
      else if (port->IsString())
        node.Port = to_int(port->GetString(), 0);
    }
    projectProxyOptions(item, node);
    node.Canonical = std::make_shared<const CanonicalProxy>(std::move(item));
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
