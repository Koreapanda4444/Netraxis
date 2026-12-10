#pragma once
#include "NetworkPlatform.h"
namespace netraxis {
struct NativeAddressRecord {
    QString address;
    int prefix = -1;
    AddressOrigin origin = AddressOrigin::Unknown;
    QDateTime preferredUntil, validUntil;
};
struct NativeInterfaceRecord {
    QString nativeId, name, hardwareAddress;
    InterfaceKind kind = InterfaceKind::Unknown;
    std::optional<bool> running;
    std::optional<quint32> mtu;
    QVector<NativeAddressRecord> addresses;
    QString source;
};
struct NormalizationIssue {
    QString field;
    Error error;
};
struct NormalizedInterface {
    Observation<NetworkInterface> observation;
    QVector<NormalizationIssue> issues;
};
class NativeNormalization final {
  public:
    static QUuid hostId(const QString &host);
    static Result<NormalizedInterface> normalizeInterface(const NativeInterfaceRecord &native,
                                                          const PlatformDescriptor &platform,
                                                          const QDateTime &at);
};
} // namespace netraxis
