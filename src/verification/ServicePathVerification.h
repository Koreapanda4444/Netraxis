#pragma once
#include "SocketProbes.h"
#include "services/ServiceReachability.h"
namespace netraxis {
Result<DiagnosticRun> verifyServicePaths(const ListeningService &, const PlatformSnapshot &,
                                         const ProbeSpec &, const TaskContext &);
} // namespace netraxis
