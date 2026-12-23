#include "RouterRetry.h"
#include <QElapsedTimer>
#include <thread>
#include <chrono>
namespace netraxis {
bool retryRouterRead(AdapterOperation operation, const Error &error, int attempts) {
    return attempts >= 0 && attempts < 2 &&
           (operation == AdapterOperation::Identity || operation == AdapterOperation::List ||
            operation == AdapterOperation::Read || operation == AdapterOperation::Probe) &&
           error.retryable && (error.code == ErrorCode::Network || error.code == ErrorCode::Timeout);
}
Status waitRouterRetry(const TaskContext &task, int attempts) {
    if (attempts < 0 || attempts > 1)
        return Status::failure({ErrorCode::InvalidInput, "Invalid retry attempt.", false, "router_retry"});
    QElapsedTimer elapsed;
    elapsed.start();
    const auto delay = 150 * (1 << attempts);
    while (elapsed.elapsed() < delay) {
        auto ready = task.check();
        if (!ready)
            return ready;
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    return task.check();
}
} // namespace netraxis
