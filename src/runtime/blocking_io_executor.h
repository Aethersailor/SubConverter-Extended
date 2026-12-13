#ifndef BLOCKING_IO_EXECUTOR_H_INCLUDED
#define BLOCKING_IO_EXECUTOR_H_INCLUDED

#include <functional>
#include <memory>

#include "runtime/compute_executor.h"

bool publishBlockingIoExecutor(
    std::unique_ptr<ComputeExecutor> executor) noexcept;
bool resetBlockingIoExecutor() noexcept;
SchedulerSubmitStatus submitBlockingIo(
    ComputeTaskOptions options, std::function<void()> work,
    std::function<void(SchedulerSubmitStatus, std::exception_ptr)>
        completion = {});
ComputeExecutorSnapshot blockingIoExecutorSnapshot() noexcept;
void requestBlockingIoExecutorShutdown() noexcept;
bool joinBlockingIoExecutor() noexcept;

#endif // BLOCKING_IO_EXECUTOR_H_INCLUDED
