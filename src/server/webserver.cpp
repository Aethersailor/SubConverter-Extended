#include "webserver.h"

#include <algorithm>
#include <charconv>
#include <iterator>
#include <set>
#include <string_view>

#include <boost/nowide/utf/utf.hpp>

#include "runtime/transport_admission.h"

namespace {

class RequestAdmissionController {
public:
  bool tryAcquire(uint64_t bytes) noexcept {
    const uint64_t max_entries =
        max_entries_.load(std::memory_order_acquire);
    const uint64_t max_bytes = max_bytes_.load(std::memory_order_acquire);
    const uint64_t previous_entries =
        active_entries_.fetch_add(1, std::memory_order_acq_rel);
    if (previous_entries >= max_entries) {
      active_entries_.fetch_sub(1, std::memory_order_acq_rel);
      rejected_.fetch_add(1, std::memory_order_relaxed);
      return false;
    }
    uint64_t current = active_bytes_.load(std::memory_order_acquire);
    while (bytes <= max_bytes && current <= max_bytes - bytes) {
      if (active_bytes_.compare_exchange_weak(
              current, current + bytes, std::memory_order_acq_rel,
              std::memory_order_acquire)) {
        accepted_.fetch_add(1, std::memory_order_relaxed);
        return true;
      }
    }
    active_entries_.fetch_sub(1, std::memory_order_acq_rel);
    rejected_.fetch_add(1, std::memory_order_relaxed);
    return false;
  }

  void release(uint64_t bytes) noexcept {
    active_bytes_.fetch_sub(bytes, std::memory_order_acq_rel);
    active_entries_.fetch_sub(1, std::memory_order_acq_rel);
  }

  RequestAdmissionSnapshot snapshot() const noexcept {
    return {active_entries_.load(std::memory_order_relaxed),
            active_bytes_.load(std::memory_order_relaxed),
            accepted_.load(std::memory_order_relaxed),
            rejected_.load(std::memory_order_relaxed),
            max_entries_.load(std::memory_order_relaxed),
            max_bytes_.load(std::memory_order_relaxed)};
  }

  void configure(uint64_t max_entries, uint64_t max_bytes) noexcept {
    max_entries_.store(std::max<uint64_t>(1, max_entries),
                       std::memory_order_release);
    max_bytes_.store(std::max<uint64_t>(1, max_bytes),
                     std::memory_order_release);
  }

private:
  std::atomic<uint64_t> max_entries_{2048};
  std::atomic<uint64_t> max_bytes_{UINT64_C(64) * 1024 * 1024};
  std::atomic<uint64_t> active_entries_{0};
  std::atomic<uint64_t> active_bytes_{0};
  std::atomic<uint64_t> accepted_{0};
  std::atomic<uint64_t> rejected_{0};
};

RequestAdmissionController request_admission;

std::string decodeTargetComponent(std::string_view text, bool query) {
  std::string decoded;
  decoded.reserve(text.size());
  while (!text.empty()) {
    const char ch = text.front();
    text.remove_prefix(1);
    if (ch != '%') {
      decoded += query && ch == '+' ? ' ' : ch;
      continue;
    }

    // Legacy paths accept %uXXXX. Query strings only decode %XX and '+'.
    const bool unicode = !query && text.starts_with('u');
    const std::size_t length = unicode ? 5 : 2;
    if (text.size() >= length) {
      const char *end = text.data() + length;
      unsigned int value;
      const auto parsed = std::from_chars(text.data() + (unicode ? 1 : 0),
                                          end, value, 16);
      if (parsed.ptr == end && (value < 0xd800 || value > 0xdfff)) {
        if (unicode)
          boost::nowide::utf::utf_traits<char>::encode(
              value, std::back_inserter(decoded));
        else
          decoded += static_cast<char>(value);
        text.remove_prefix(length);
        continue;
      }
    }
    decoded += '%';
  }
  return decoded;
}

} // namespace

bool requestCancellationResponse(
    const std::shared_ptr<RequestContext> &context,
    RequestCancellationResponse &response) noexcept {
  if (!context)
    return false;
  RequestCancellationReason reason = context->cancellationToken().reason();
  if (reason == RequestCancellationReason::None &&
      context->deadlineExceeded()) {
    context->requestCancellation(RequestCancellationReason::Deadline);
    reason = context->cancellationToken().reason();
  }
  response.headers = {{"Cache-Control", "private, no-store"}};
  switch (reason) {
  case RequestCancellationReason::Deadline:
    context->suggestFailure(RequestFailureAttribution::Client);
    response.status_code = 504;
    response.body = "Gateway timeout: request deadline exceeded.\n"
                    "网关超时：请求已超过截止时间。\n";
    return true;
  case RequestCancellationReason::ClientDisconnected:
  case RequestCancellationReason::NoConsumers:
    context->suggestFailure(RequestFailureAttribution::Client);
    response.status_code = 499;
    response.body = "Client closed request.\n客户端已关闭请求。\n";
    return true;
  case RequestCancellationReason::Shutdown:
    context->suggestFailure(RequestFailureAttribution::Server);
    response.status_code = 503;
    response.body = "Service is shutting down.\n服务正在关闭。\n";
    return true;
  case RequestCancellationReason::None:
    return false;
  }
  return false;
}

RequestAdmissionSnapshot requestAdmissionSnapshot() noexcept {
  const OwnerAdmissionSnapshot waitable =
      globalTransportAdmissionSnapshot();
  if (waitable.ready) {
    RequestAdmissionSnapshot result;
    result.active_entries = waitable.active_entries;
    result.active_bytes = waitable.active_bytes;
    result.accepted = waitable.accepted_total;
    result.rejected = waitable.rejected_total;
    result.max_entries = waitable.max_active_entries;
    result.max_bytes = waitable.max_active_bytes;
    result.source = "force_max_waitable";
    result.waiting_entries = waitable.waiting_entries;
    result.waiting_bytes = waitable.waiting_bytes;
    result.cancelled = waitable.cancelled_total;
    result.deadline = waitable.deadline_total;
    result.shutdown = waitable.shutdown_total;
    result.max_wait_entries = waitable.max_wait_entries;
    result.max_wait_bytes = waitable.max_wait_bytes;
    return result;
  }
  return request_admission.snapshot();
}

void configureRequestAdmissionLimits(uint64_t max_entries,
                                     uint64_t max_bytes) noexcept {
  request_admission.configure(max_entries, max_bytes);
}

bool tryRequestAdmission(uint64_t bytes) noexcept {
  return request_admission.tryAcquire(bytes);
}

void releaseRequestAdmission(uint64_t bytes) noexcept {
  request_admission.release(bytes);
}

const responseRoute *findResponseRoute(
    const std::vector<responseRoute> &routes, const std::string &method,
    const std::string &path) noexcept {
  for (const auto &route : routes) {
    if (route.path == path &&
        (route.method == method ||
         (method == "HEAD" && route.method == "GET")))
      return &route;
  }
  return nullptr;
}

std::string invokeResponseRoute(const responseRoute &route, Request &request,
                                Response &response) {
  std::string content = route.rc(request, response);
  if (response.content_type.empty())
    response.content_type = route.content_type;
  return content;
}

std::size_t forceMaxRequestBodyLimit(uint64_t transport_active_bytes,
                                     std::size_t compatibility_limit) noexcept {
  constexpr uint64_t kRequestMetadataReserve =
      UINT64_C(2) * 819200 + 1024;
  const uint64_t body_bytes = transport_active_bytes > kRequestMetadataReserve
                                  ? transport_active_bytes - kRequestMetadataReserve
                                  : 1;
  return static_cast<std::size_t>(std::min<uint64_t>(
      body_bytes, std::min<uint64_t>(compatibility_limit, SIZE_MAX)));
}

void parseHttpTarget(std::string_view target, std::string &path,
                     string_multimap &arguments) {
  target = target.substr(0, target.find('#'));
  const auto separator = target.find('?');
  path = decodeTargetComponent(target.substr(0, separator), false);
  if (separator == std::string_view::npos)
    return;

  // Drop identical wire pairs only. Distinct spellings can decode to the same
  // key and value, and callers depend on the order of repeated parameters.
  std::set<std::string_view> seen;
  auto query = target.substr(separator + 1);
  while (!query.empty()) {
    auto pair = query.substr(0, query.find('&'));
    query.remove_prefix(pair.size());
    if (!query.empty())
      query.remove_prefix(1);
    const auto first = pair.find_first_not_of(" \t");
    if (first == std::string_view::npos)
      continue;
    pair = pair.substr(first, pair.find_last_not_of(" \t") - first + 1);
    const auto equals = pair.find('=');
    if (equals == 0 || !seen.insert(pair).second)
      continue;
    const auto value = equals == std::string_view::npos
                           ? std::string_view{}
                           : pair.substr(equals + 1);
    arguments.emplace(decodeTargetComponent(pair.substr(0, equals), true),
                      decodeTargetComponent(value, true));
  }
}

std::string httpStaticContentType(const std::string &path) {
  static constexpr std::pair<std::string_view, const char *> types[] = {
      {"7z", "application/x-7z-compressed"}, {"apng", "image/apng"},
      {"atom", "application/atom+xml"}, {"avif", "image/avif"},
      {"bmp", "image/bmp"}, {"css", "text/css"}, {"csv", "text/csv"},
      {"gif", "image/gif"}, {"gz", "application/gzip"},
      {"htm", "text/html"}, {"html", "text/html"}, {"ico", "image/x-icon"},
      {"jpeg", "image/jpeg"}, {"jpg", "image/jpeg"},
      {"js", "text/javascript"}, {"json", "application/json"},
      {"mjs", "text/javascript"}, {"mp3", "audio/mp3"}, {"mp4", "video/mp4"},
      {"mpeg", "video/mpeg"}, {"mpga", "audio/mpeg"}, {"otf", "font/otf"},
      {"pdf", "application/pdf"}, {"png", "image/png"},
      {"rss", "application/rss+xml"}, {"svg", "image/svg+xml"},
      {"tar", "application/x-tar"}, {"tif", "image/tiff"},
      {"tiff", "image/tiff"}, {"ttf", "font/ttf"}, {"txt", "text/plain"},
      {"vtt", "text/vtt"}, {"wasm", "application/wasm"}, {"wav", "audio/wave"},
      {"weba", "audio/webm"}, {"webm", "video/webm"}, {"webp", "image/webp"},
      {"woff", "font/woff"}, {"woff2", "font/woff2"},
      {"xht", "application/xhtml+xml"}, {"xhtml", "application/xhtml+xml"},
      {"xml", "application/xml"}, {"xslt", "application/xslt+xml"},
      {"zip", "application/zip"}};
  const auto dot = path.rfind('.');
  if (dot != std::string::npos) {
    const auto extension = toLower(path.substr(dot + 1));
    for (const auto &[suffix, type] : types)
      if (extension == suffix)
        return type;
  }
  return "application/octet-stream";
}

void WebServer::stop_web_server() { SERVER_EXIT_FLAG = true; }

void WebServer::set_client_ip_policy(const client_ip::Policy &policy) {
  std::lock_guard<std::mutex> lock(client_ip_policy_mutex_);
  client_ip_policy_ = policy;
}

client_ip::Policy WebServer::client_ip_policy() const {
  std::lock_guard<std::mutex> lock(client_ip_policy_mutex_);
  return client_ip_policy_;
}
