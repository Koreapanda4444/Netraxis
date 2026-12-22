#pragma once
#include "NetworkPlatform.h"
#include "domain/LanSnapshot.h"
namespace netraxis {
Result<EchoSample> nativeEcho(const IpAddress &source, const IpAddress &destination, quint32 interfaceIndex,
                              int timeoutMs, const TaskContext &context);
} // namespace netraxis
