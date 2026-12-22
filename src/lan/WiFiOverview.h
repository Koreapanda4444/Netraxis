#pragma once
#include "platform/base/PlatformCoordinator.h"
namespace netraxis {
struct WiFiLink {
    QString interfaceName, nativeInterfaceId;
    WiFiObservation association;
    Evidence evidence;
    FeatureState state;
};
struct WiFiOverview {
    QVector<WiFiLink> links;
    FeatureState state;
};
WiFiOverview summarizeWiFi(const PlatformSnapshot &snapshot);
QString wifiBand(std::optional<quint32> frequencyMHz);
QString wifiSignal(std::optional<int> signalDbm);
} // namespace netraxis
