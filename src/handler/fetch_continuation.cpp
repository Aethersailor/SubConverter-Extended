#include "handler/webget.h"

#include <atomic>
#include <condition_variable>
#include <mutex>

#include "runtime/compute_executor.h"

namespace
{
struct OwnedWebGetContinuationRuntime
{
    std::mutex mutex;
    std::condition_variable condition;
    OwnedWebGetContinuationBudget budget;
    bool initialized = false;
    bool stopping = false;
    bool joining = false;
    bool joined = false;
    std::atomic<uint64_t> completion_exception_total{0};
};

OwnedWebGetContinuationRuntime continuations;

struct CompletionState
{
    explicit CompletionState(
        OwnedWebGetContinuationCompletion callback)
        : completion(std::move(callback)) {}

    OwnedWebGetContinuationCompletion completion;
    std::atomic<bool> completed{false};
};

constexpr uint64_t kOwnedWebGetContinuationMetadataBytes = 256;

std::exception_ptr continuationStatusError(
    SchedulerSubmitStatus status) noexcept
{
    try
    {
        return std::make_exception_ptr(SchedulerSubmitError(status));
    }
    catch(...)
    {
        return std::current_exception();
    }
}

void invokeCompletion(const OwnedWebGetContinuationCompletion &completion,
                      SchedulerSubmitStatus status, std::exception_ptr error) noexcept
{
    if(!completion)
        return;
    try
    {
        completion(status, std::move(error));
    }
    catch(...)
    {
        continuations.completion_exception_total.fetch_add(
            1, std::memory_order_relaxed);
    }
}

void completeOnce(
    const std::shared_ptr<CompletionState> &state,
    SchedulerSubmitStatus status, std::exception_ptr error) noexcept
{
    if(!state->completed.exchange(true, std::memory_order_acq_rel))
        invokeCompletion(state->completion, status, std::move(error));
}
} // namespace

bool publishOwnedWebGetContinuationRuntime(
    OwnedWebGetContinuationBudget budget) noexcept
{
    if(budget.workers == 0 || budget.max_entries == 0 ||
       budget.max_bytes < kOwnedWebGetContinuationMetadataBytes ||
       !globalComputeExecutor())
        return false;
    std::lock_guard<std::mutex> lock(continuations.mutex);
    if(continuations.initialized ||
       continuations.stopping ||
       continuations.joining ||
       continuations.joined)
        return false;
    continuations.budget = budget;
    continuations.initialized = true;
    return true;
}

bool resetOwnedWebGetContinuationRuntime() noexcept
{
    std::lock_guard<std::mutex> lock(continuations.mutex);
    if(continuations.initialized &&
       !continuations.joined)
        return false;
    continuations.budget = {};
    continuations.initialized = false;
    continuations.stopping = false;
    continuations.joining = false;
    continuations.joined = false;
    continuations.completion_exception_total.store(
        0, std::memory_order_relaxed);
    return true;
}

SchedulerSubmitStatus submitOwnedWebGetContinuation(
    RequestCostClass cost, uint64_t bytes,
    std::chrono::steady_clock::time_point deadline,
    RequestCancellationToken cancellation,
    OwnedWebGetContinuation continuation,
    OwnedWebGetContinuationCompletion completion)
{
    std::shared_ptr<CompletionState> completion_state;
    try
    {
        completion_state =
            std::make_shared<CompletionState>(
                std::move(completion));
    }
    catch(...)
    {
        invokeCompletion(completion, SchedulerSubmitStatus::Stopping, std::current_exception());
        return SchedulerSubmitStatus::Stopping;
    }
    bool available = false;
    {
        std::lock_guard<std::mutex> lock(continuations.mutex);
        available = continuations.initialized &&
                    !continuations.stopping;
    }
    ComputeExecutor *executor =
        available ? globalComputeExecutor() : nullptr;
    if(!executor)
    {
        completeOnce(
            completion_state, SchedulerSubmitStatus::Stopping,
            continuationStatusError(SchedulerSubmitStatus::Stopping));
        return SchedulerSubmitStatus::Stopping;
    }
    const uint64_t charged_bytes =
        bytes > UINT64_MAX - kOwnedWebGetContinuationMetadataBytes
            ? UINT64_MAX
            : bytes + kOwnedWebGetContinuationMetadataBytes;
    try
    {
        ComputeTaskOptions options;
        options.cost = cost;
        options.bytes = charged_bytes;
        options.deadline = deadline;
        options.cancellation = std::move(cancellation);
        return executor->submitContinuation(
            std::move(options), std::move(continuation),
            [completion_state](SchedulerSubmitStatus status,
                               std::exception_ptr error) mutable {
                completeOnce(
                    completion_state, status, std::move(error));
            });
    }
    catch(...)
    {
        completeOnce(
            completion_state, SchedulerSubmitStatus::Stopping,
            std::current_exception());
        return SchedulerSubmitStatus::Stopping;
    }
}

OwnedWebGetContinuationRuntimeSnapshot
ownedWebGetContinuationRuntimeSnapshot()
{
    OwnedWebGetContinuationRuntimeSnapshot snapshot;
    {
        std::lock_guard lock(continuations.mutex);
        snapshot.initialized = continuations.initialized;
        snapshot.stopping = continuations.stopping;
        snapshot.joining = continuations.joining;
        snapshot.joined = continuations.joined;
        snapshot.completion_exception_total =
            continuations.completion_exception_total.load(std::memory_order_relaxed);
        if(!snapshot.initialized)
            return snapshot;
        snapshot.workers = continuations.budget.workers;
        snapshot.max_entries = continuations.budget.max_entries;
        snapshot.max_bytes = continuations.budget.max_bytes;
    }
    const auto compute = globalComputeExecutorSnapshot();
    snapshot.deadline_total = compute.deadline_total;
    snapshot.shutdown_total = compute.shutdown_total;
    auto &scheduler = snapshot.scheduler;
    scheduler.queued_entries = compute.queued_entries;
    scheduler.queued_bytes = compute.queued_bytes;
    scheduler.active = compute.active_workers;
    scheduler.accepted = compute.accepted_total;
    scheduler.rejected = compute.rejected_total;
    scheduler.cancelled = compute.cancelled_total;
    scheduler.oldest_queued_age_ms = compute.oldest_queue_age_ms;
    return snapshot;
}

void requestOwnedWebGetContinuationShutdown() noexcept
{
    std::lock_guard lock(continuations.mutex);
    continuations.stopping = true;
}

bool joinOwnedWebGetContinuationRuntime(bool shutdown_compute) noexcept
{
    ComputeExecutor *executor = globalComputeExecutor();
    {
        std::unique_lock<std::mutex> lock(continuations.mutex);
        if(executor && executor->isCurrentWorkerThread())
        {
            continuations.stopping = true;
            lock.unlock();
            if(shutdown_compute)
                requestGlobalComputeExecutorShutdown(true);
            return false;
        }
        while(continuations.joining &&
              !continuations.joined)
            continuations.condition.wait(lock);
        if(continuations.joined)
            return true;
        continuations.stopping = true;
        if(!continuations.initialized || !executor)
        {
            continuations.joined = true;
            continuations.condition.notify_all();
            return true;
        }
        continuations.joining = true;
    }
    bool joined = true;
    if(shutdown_compute)
    {
        requestGlobalComputeExecutorShutdown(true);
        joined = joinGlobalComputeExecutor();
    }
    {
        std::lock_guard<std::mutex> lock(continuations.mutex);
        continuations.joining = false;
        continuations.joined = joined;
    }
    continuations.condition.notify_all();
    return joined;
}
