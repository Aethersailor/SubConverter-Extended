#ifndef MULTITHREAD_H_INCLUDED
#define MULTITHREAD_H_INCLUDED

#include <mutex>
#include <future>
#include <cstddef>

#include <yaml-cpp/yaml.h>

#include "handler/fetch_context.h"
#include "handler/proxy_policy.h"
#include "utils/ini_reader/ini_reader.h"
#include "utils/string.h"

using guarded_mutex = std::lock_guard<std::mutex>;

std::shared_future<std::string> makeReadyStringFuture(std::string value);
size_t rulesetExecutorWorkerCount();
size_t rulesetExecutorQueueCapacity();
void requestRulesetExecutorShutdown();
void shutdownRulesetExecutor();
std::shared_future<std::string> fetchFileAsync(
    const std::string &path, const ProxyPolicy &proxy, int cache_ttl,
    bool find_local = true, bool async = false,
    FetchContext context = FetchContext::TrustedConfig);
std::string fetchFile(const std::string &path, const ProxyPolicy &proxy,
                      int cache_ttl, bool find_local = true,
                      FetchContext context = FetchContext::TrustedConfig);

#endif // MULTITHREAD_H_INCLUDED
