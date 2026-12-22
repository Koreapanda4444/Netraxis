#pragma once
#include "LanCollector.h"
#include "domain/DhcpModels.h"
namespace netraxis {
Result<LanCollection> mergeReportedLeases(LanCollection collection, const QVector<ReportedDhcpLease> &leases,
                                          const WorkspaceContext &current);
}
