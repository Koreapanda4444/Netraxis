#pragma once
#include "ProbeModels.h"
#include "topology/RoutePath.h"
namespace netraxis {
const Observation<NetworkInterface> *probeInterface(const ProbeSpec &, const PlatformSnapshot &);
Status validateProbeSource(const ProbeSpec &, const PlatformSnapshot &);
ProbeResult diagnoseLink(const ProbeSpec &, const PlatformSnapshot &);
ProbeResult diagnoseAddress(const ProbeSpec &, const PlatformSnapshot &);
ProbeResult diagnoseRoute(const ProbeSpec &, const PlatformSnapshot &);
ProbeResult diagnoseGateway(const ProbeSpec &, const PlatformSnapshot &, const TaskContext &);
ProbeOutcome probeErrorOutcome(const Error &);
} // namespace netraxis
