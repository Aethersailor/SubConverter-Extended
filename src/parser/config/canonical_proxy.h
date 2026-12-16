#ifndef CANONICAL_PROXY_H_INCLUDED
#define CANONICAL_PROXY_H_INCLUDED

#include <cstdint>
#include <string_view>
#include <utility>

#include <rapidjson/document.h>

// Each value owns its allocations, so discarding one node also releases its
// nested fields. A document-wide memory pool would pin a filtered subscription.
struct CanonicalProxy {
  using Value = rapidjson::GenericValue<rapidjson::UTF8<>, rapidjson::CrtAllocator>;
  using Document = rapidjson::GenericDocument<rapidjson::UTF8<>, rapidjson::CrtAllocator>;

  explicit CanonicalProxy(Value &&object) : mapping(std::move(object)) {}

  static std::string_view text(const Value &value) {
    return {value.GetString(), value.GetStringLength()};
  }

  uint64_t retainedBytes() const noexcept {
    return sizeof(CanonicalProxy) + storage(mapping);
  }

  Value mapping;

private:
  // Parsed arrays and maps have exact capacity. Count even inline string
  // payloads conservatively when estimating the generation working set.
  static uint64_t storage(const Value &value) noexcept {
    if (value.IsString())
      return static_cast<uint64_t>(value.GetStringLength()) + 1;
    uint64_t bytes = 0;
    if (value.IsArray()) {
      bytes = static_cast<uint64_t>(value.Capacity()) * sizeof(Value);
      for (const auto &item : value.GetArray())
        bytes += storage(item);
    } else if (value.IsObject()) {
      bytes = static_cast<uint64_t>(value.MemberCount()) * sizeof(Value::Member);
      for (const auto &item : value.GetObject())
        bytes += storage(item.name) + storage(item.value);
    }
    return bytes;
  }
};

#endif // CANONICAL_PROXY_H_INCLUDED
