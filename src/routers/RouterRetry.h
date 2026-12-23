#pragma once
#include "AdapterOperation.h"
#include <functional>
namespace netraxis {
bool retryRouterRead(AdapterOperation operation, const Error &error, int attempts);
Status waitRouterRetry(const TaskContext &task, int attempts);
template <class T>
Result<T> runRouterRead(AdapterOperation operation, const TaskContext &task,
                        const std::function<Result<T>()> &read) {
    for (int attempt = 0;; ++attempt) {
        auto ready = task.check();
        if (!ready)
            return Result<T>::failure(ready.error());
        auto result = read();
        if (result || !retryRouterRead(operation, result.error(), attempt))
            return result;
        ready = waitRouterRetry(task, attempt);
        if (!ready)
            return Result<T>::failure(ready.error());
    }
}
} // namespace netraxis
