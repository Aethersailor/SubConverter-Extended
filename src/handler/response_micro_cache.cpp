#include "response_micro_cache.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <map>
#include <mutex>
#include <string>

#include "conversion_service.h"
#include "settings.h"
#include "subscription_flow.h"
#include "utils/force_max_memory.h"
#include "utils/string.h"
#include "utils/system.h"

namespace {

using Clock = std::chrono::steady_clock;
using subscription::SharedConversion;

struct Entry {
  SharedConversion result;
  Clock::time_point expires_at;
  uint64_t bytes;
  uint64_t sequence;
};

struct ResponseCache {
  std::mutex mutex;
  std::map<std::string, Entry> entries;
  Clock::time_point next_expiry = Clock::time_point::max();
  uint64_t bytes = 0;
  uint64_t sequence = 0;
  uint64_t configured_limit = 0;
  std::atomic<bool> frozen{false};

  uint64_t limit() const {
    if (configured_limit)
      return configured_limit;
    static const uint64_t fallback = []() -> uint64_t {
      constexpr uint64_t default_limit = 8 * 1024 * 1024;
      const auto value = getEnv("SUBCONVERTER_RESPONSE_CACHE_MAX_BYTES");
      if (value.empty())
        return default_limit;
      try {
        return std::clamp<unsigned long long>(std::stoull(value), 1024,
                                              64 * 1024 * 1024);
      } catch (...) {
        return default_limit;
      }
    }();
    return fallback;
  }

  auto erase(std::map<std::string, Entry>::iterator it) {
    bytes -= it->second.bytes;
    return entries.erase(it);
  }

  void prune(Clock::time_point now) {
    if (now < next_expiry)
      return;
    next_expiry = Clock::time_point::max();
    for (auto it = entries.begin(); it != entries.end();) {
      if (it->second.expires_at <= now) {
        it = erase(it);
      } else {
        next_expiry = std::min(next_expiry, it->second.expires_at);
        ++it;
      }
    }
  }

  void evictOldest() {
    erase(std::min_element(entries.begin(), entries.end(),
                           [](const auto &left, const auto &right) {
                             return left.second.sequence < right.second.sequence;
                           }));
  }
};

ResponseCache cache;

uint64_t responseBytes(const subscription::ConversionOutput &result) {
  const Response &response = result.response;
  uint64_t bytes = response.content_type.capacity() +
                   (response.shared_body ? response.shared_body->content.capacity()
                                         : result.body.capacity());
  for (const auto &[name, value] : response.headers)
    bytes += name.capacity() + value.capacity();
  return bytes;
}

bool cacheable(const subscription::PreparedSubRequest &prepared) {
  return prepared.coalesce && !prepared.age.requested &&
         !prepared.explain_request && prepared.settings->responseCacheTtl > 0;
}

} // namespace

namespace subscription {

SharedConversion findCachedResponse(const PreparedSubRequest &prepared) {
  if (!cacheable(prepared))
    return {};
  std::lock_guard lock(cache.mutex);
  auto it = cache.entries.find(prepared.key);
  if (it == cache.entries.end())
    return {};
  if (it->second.expires_at <= Clock::now()) {
    cache.erase(it);
    return {};
  }
  it->second.sequence = ++cache.sequence;
  return it->second.result;
}

void cacheResponse(const PreparedSubRequest &prepared,
                   const SharedConversion &result) {
  const Response &response = result->response;
  if (!cacheable(prepared) || response.status_code != 200 ||
      cache.frozen.load(std::memory_order_acquire))
    return;
  const auto control = response.headers.find("Cache-Control");
  if (control != response.headers.end() &&
      toLower(control->second).find("no-store") != std::string::npos)
    return;

  const uint64_t bytes = responseBytes(*result);
  const auto ttl = std::chrono::seconds(std::min(prepared.settings->responseCacheTtl, 5));
  const auto now = Clock::now();
  std::lock_guard lock(cache.mutex);
  if (cache.frozen.load(std::memory_order_acquire))
    return;
  cache.prune(now);
  const uint64_t limit = cache.limit();
  if (bytes > limit)
    return;
  if (auto it = cache.entries.find(prepared.key); it != cache.entries.end())
    cache.erase(it);
  const bool legacy = force_max_memory::limit.load(std::memory_order_acquire) == 0;
  while ((legacy && cache.entries.size() >= 2048) || cache.bytes > limit - bytes)
    cache.evictOldest();
  cache.entries.emplace(prepared.key, Entry{result, now + ttl, bytes, ++cache.sequence});
  cache.next_expiry = std::min(cache.next_expiry, now + ttl);
  cache.bytes += bytes;
}

} // namespace subscription

ResponseMicroCacheSnapshot responseMicroCacheSnapshot() {
  std::lock_guard lock(cache.mutex);
  cache.prune(Clock::now());
  return {static_cast<uint64_t>(cache.entries.size()), cache.bytes, cache.limit()};
}

void configureResponseMicroCacheLimit(uint64_t max_bytes) noexcept {
  std::lock_guard lock(cache.mutex);
  cache.configured_limit = std::max<uint64_t>(1, max_bytes);
  while (cache.bytes > max_bytes)
    cache.evictOldest();
}

void clearResponseMicroCache() noexcept {
  std::lock_guard lock(cache.mutex);
  cache.entries.clear();
  cache.bytes = 0;
  cache.next_expiry = Clock::time_point::max();
}

void setResponseMicroCacheGrowthFrozen(bool frozen) noexcept {
  cache.frozen.store(frozen, std::memory_order_release);
}
