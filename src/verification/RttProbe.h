#pragma once
#include "NetworkDiagnostics.h"
namespace netraxis {
Result<QJsonObject> rttStatistics(const QVector<ProbeSample> &);
ProbeResult verifyRtt(const ProbeSpec &, const PlatformSnapshot &, const TaskContext &);
} // namespace netraxis
