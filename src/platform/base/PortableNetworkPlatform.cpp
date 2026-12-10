#include "PortableNetworkPlatform.h"
#include "NativeNormalization.h"
#include <QNetworkInterface>
namespace netraxis {
namespace {
Error unsupported() {
    return {ErrorCode::Unsupported, "This native provider is not implemented in this build.", false,
            "platform"};
}
InterfaceKind kind(QNetworkInterface::InterfaceType type) {
    switch (type) {
    case QNetworkInterface::Ethernet:
        return InterfaceKind::Ethernet;
    case QNetworkInterface::Wifi:
        return InterfaceKind::Wireless;
    case QNetworkInterface::Loopback:
        return InterfaceKind::Loopback;
    case QNetworkInterface::Virtual:
        return InterfaceKind::Virtual;
    case QNetworkInterface::Ppp:
        return InterfaceKind::Tunnel;
    default:
        return InterfaceKind::Unknown;
    }
}
} // namespace
FeatureState PortableNetworkPlatform::featureState(PlatformFeature feature) const {
    if (feature == PlatformFeature::Interfaces || feature == PlatformFeature::Addresses)
        return {Availability::ReadOnly, Verification::Unverified,
                "Available through Qt's native interface provider. Configuration writes are unavailable."};
    return {Availability::Unsupported, Verification::Unverified, unsupported().message};
}
Result<QVector<Observation<NetworkInterface>>>
PortableNetworkPlatform::interfaces(const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<QVector<Observation<NetworkInterface>>>::failure(ready.error());
    const auto native = QNetworkInterface::allInterfaces();
    if (native.isEmpty())
        return Result<QVector<Observation<NetworkInterface>>>::failure(
            {ErrorCode::Network,
             "The native interface inventory is unavailable or access was denied. An empty result does not "
             "verify network state.",
             true, "platform"});
    QVector<Observation<NetworkInterface>> result;
    const auto now = QDateTime::currentDateTimeUtc();
    for (const auto &nic : native) {
        ready = context.check();
        if (!ready)
            return Result<QVector<Observation<NetworkInterface>>>::failure(ready.error());
        if (!nic.isValid())
            continue;
        NativeInterfaceRecord record;
        record.nativeId = QString::number(nic.index());
        record.name = nic.humanReadableName().isEmpty() ? nic.name() : nic.humanReadableName();
        record.kind = kind(nic.type());
        record.running = nic.flags().testFlag(QNetworkInterface::IsRunning);
        if (nic.maximumTransmissionUnit() > 0)
            record.mtu = quint32(nic.maximumTransmissionUnit());
        record.hardwareAddress = nic.hardwareAddress();
        record.source = "Qt.QNetworkInterface";
        for (const auto &entry : nic.addressEntries())
            record.addresses.push_back(
                {entry.ip().toString(), entry.prefixLength(), AddressOrigin::Unknown, {}, {}});
        auto normalized = NativeNormalization::normalizeInterface(record, descriptor_, now);
        if (!normalized)
            return Result<QVector<Observation<NetworkInterface>>>::failure(normalized.error());
        result.push_back(std::move(normalized.value().observation));
    }
    ready = context.check();
    return ready ? Result<QVector<Observation<NetworkInterface>>>::success(result)
                 : Result<QVector<Observation<NetworkInterface>>>::failure(ready.error());
}
Result<QVector<Observation<InterfaceAddress>>>
PortableNetworkPlatform::addresses(const QString &nativeId, const TaskContext &context) {
    auto values = interfaces(context);
    if (!values)
        return Result<QVector<Observation<InterfaceAddress>>>::failure(values.error());
    for (const auto &nic : values.value())
        if (nic.value.nativeId == nativeId) {
            QVector<Observation<InterfaceAddress>> result;
            for (const auto &address : nic.value.addresses)
                result.push_back({address, nic.evidence});
            return Result<QVector<Observation<InterfaceAddress>>>::success(result);
        }
    return Result<QVector<Observation<InterfaceAddress>>>::failure(
        {ErrorCode::Conflict, "The requested interface no longer exists.", true, "platform"});
}
Result<QVector<Observation<Route>>> PortableNetworkPlatform::routes(const TaskContext &context) {
    auto ready = context.check();
    return Result<QVector<Observation<Route>>>::failure(ready ? unsupported() : ready.error());
}
Result<QVector<Observation<ResolverConfiguration>>>
PortableNetworkPlatform::resolvers(const TaskContext &context) {
    auto ready = context.check();
    return Result<QVector<Observation<ResolverConfiguration>>>::failure(ready ? unsupported()
                                                                              : ready.error());
}
Status PortableNetworkPlatform::apply(const PlatformChange &change, const PrivilegePermit &,
                                      const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return ready;
    auto valid = change.validate();
    return valid ? Status::failure(unsupported()) : valid;
}
} // namespace netraxis
