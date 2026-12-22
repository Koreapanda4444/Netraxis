#pragma once
#include "NetworkPlatform.h"
namespace netraxis {
enum class EchoOutcome { Responded, NoReply, Unreachable };
struct EchoSample {
    EchoOutcome outcome = EchoOutcome::NoReply;
    QDateTime measuredAt;
    std::optional<double> roundTripMs;
    QString detail, source;
};
Result<EchoSample> nativeEcho(const IpAddress &source, const IpAddress &destination, quint32 interfaceIndex,
                              int timeoutMs, const TaskContext &context);
} // namespace netraxis
