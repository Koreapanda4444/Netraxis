#pragma once
#include "ServiceEndpoint.h"
#include "platform/base/PlatformCoordinator.h"
namespace netraxis {
struct ServiceInventory {
    QVector<ListeningService> services;
    FeatureState state;
    QDateTime capturedAt;
    QStringList limitations;
};
Result<ServiceInventory> buildServiceInventory(const PlatformSnapshot &);
} // namespace netraxis
