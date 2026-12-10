#include "NetworkManager.h"
#include "LinuxPlatform.h"
#include "LinuxChanges.h"
#include "LinuxFirewall.h"
#include "platform/base/PrivilegeBroker.h"
#include <arpa/inet.h>
namespace netraxis {
QDBusArgument &operator<<(QDBusArgument &a, const NetworkManagerSettings &s) {
    a.beginMap(QMetaType::QString, qMetaTypeId<QVariantMap>());
    for (auto i = s.cbegin(); i != s.cend(); ++i) {
        a.beginMapEntry();
        a << i.key() << i.value();
        a.endMapEntry();
    }
    a.endMap();
    return a;
}
const QDBusArgument &operator>>(const QDBusArgument &a, NetworkManagerSettings &s) {
    s.clear();
    a.beginMap();
    while (!a.atEnd()) {
        QString key;
        QVariantMap value;
        a.beginMapEntry();
        a >> key >> value;
        a.endMapEntry();
        s.insert(key, value);
    }
    a.endMap();
    return a;
}
namespace {
struct Applied {
    QString device;
    NetworkManagerSettings settings;
    quint64 version = 0;
};
Result<Applied> applied(LinuxPlatform &platform, const QString &id, const TaskContext &context) {
    static const auto type = qDBusRegisterMetaType<NetworkManagerSettings>();
    Q_UNUSED(type);
    auto nics = platform.interfaces(context);
    if (!nics)
        return Result<Applied>::failure(nics.error());
    QString name;
    for (const auto &nic : nics.value())
        if (nic.value.nativeId == id)
            name = nic.value.name;
    if (name.isEmpty())
        return Result<Applied>::failure(linuxError(ENODEV, "NetworkManager interface"));
    auto devices = linuxBusCall("org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager",
                                "org.freedesktop.NetworkManager", "GetDevices", {}, context);
    if (!devices)
        return Result<Applied>::failure(devices.error());
    if (devices.value().arguments().size() != 1)
        return Result<Applied>::failure(linuxError(EBADMSG, "NetworkManager device list"));
    for (const auto &device : qdbus_cast<QList<QDBusObjectPath>>(devices.value().arguments()[0])) {
        auto properties = linuxBusProperties("org.freedesktop.NetworkManager", device.path(),
                                             "org.freedesktop.NetworkManager.Device", context);
        if (!properties)
            return Result<Applied>::failure(properties.error());
        auto values = properties.value();
        if (unwrapBusValue(values.value("Interface")).toString() != name &&
            unwrapBusValue(values.value("IpInterface")).toString() != name)
            continue;
        if (!unwrapBusValue(values.value("Managed")).toBool())
            return Result<Applied>::failure({ErrorCode::Unsupported,
                                             "NetworkManager does not manage this interface.", false,
                                             "networkmanager"});
        auto reply = linuxBusCall("org.freedesktop.NetworkManager", device.path(),
                                  "org.freedesktop.NetworkManager.Device", "GetAppliedConnection",
                                  {quint32(0)}, context);
        if (!reply)
            return Result<Applied>::failure(reply.error());
        if (reply.value().arguments().size() != 2)
            return Result<Applied>::failure(linuxError(EBADMSG, "Applied NetworkManager connection"));
        Applied result;
        result.device = device.path();
        result.settings = qdbus_cast<NetworkManagerSettings>(reply.value().arguments()[0]);
        result.version = reply.value().arguments()[1].toULongLong();
        if (result.settings.isEmpty() || !result.version)
            return Result<Applied>::failure(linuxError(EBADMSG, "NetworkManager settings version"));
        return Result<Applied>::success(result);
    }
    return Result<Applied>::failure(linuxError(ENODEV, "NetworkManager device"));
}
Result<ResolverSettings> dns(const Applied &applied, const QString &id) {
    const auto ipv4 = applied.settings.value("ipv4");
    if (ipv4.isEmpty())
        return Result<ResolverSettings>::failure({ErrorCode::Unsupported,
                                                  "The applied connection has no IPv4 settings.", false,
                                                  "networkmanager"});
    ResolverSettings value{id, {}, {}, {}};
    if (ipv4.contains("dns-data")) {
        for (const auto &text : qdbus_cast<QStringList>(unwrapBusValue(ipv4.value("dns-data")))) {
            auto server = IpAddress::parse(text);
            if (!server || !server.value().isV4())
                return Result<ResolverSettings>::failure(
                    {ErrorCode::Unsupported, "The applied DNS server syntax cannot be represented safely.",
                     false, "networkmanager"});
            value.servers.push_back(server.value());
        }
    } else if (ipv4.contains("dns")) {
        for (auto address : qdbus_cast<QList<quint32>>(unwrapBusValue(ipv4.value("dns"))))
            value.servers.push_back(IpAddress::parse(QHostAddress(ntohl(address)).toString()).value());
    }
    value.searchDomains = qdbus_cast<QStringList>(unwrapBusValue(ipv4.value("dns-search")));
    value.useAutomatic = !unwrapBusValue(ipv4.value("ignore-auto-dns")).toBool();
    return Result<ResolverSettings>::success(value);
}
} // namespace
Result<PlatformChangeValue> networkManagerConfiguration(LinuxPlatform &platform, const QString &id,
                                                        const TaskContext &context) {
    auto connection = applied(platform, id, context);
    if (!connection)
        return Result<PlatformChangeValue>::failure(connection.error());
    auto value = dns(connection.value(), id);
    return value ? Result<PlatformChangeValue>::success(value.value())
                 : Result<PlatformChangeValue>::failure(value.error());
}
Status networkManagerApply(LinuxPlatform &platform, const PlatformChange &change,
                           const PrivilegePermit &permit, const TaskContext &context) {
    const auto &desired = std::get<ResolverSettings>(change.value);
    auto properties = linuxBusProperties("org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager",
                                         "org.freedesktop.NetworkManager", context);
    if (!properties)
        return Status::failure(properties.error());
    auto version = unwrapBusValue(properties.value().value("Version")).toString().split('.');
    if (version.size() < 2 || (version[0].toInt() == 1 && version[1].toInt() < 42) || version[0].toInt() < 1)
        return Status::failure({ErrorCode::Unsupported,
                                "NetworkManager 1.42 or newer is required to preserve externally added "
                                "addresses during DNS reapply.",
                                false, "networkmanager"});
    auto connection = applied(platform, desired.interfaceNativeId, context);
    if (!connection)
        return Status::failure(connection.error());
    auto before = dns(connection.value(), desired.interfaceNativeId);
    if (!before)
        return Status::failure(before.error());
    auto settings = connection.value().settings;
    auto ipv4 = settings.value("ipv4");
    QList<quint32> servers;
    for (const auto &server : desired.servers) {
        if (!server.isV4())
            return Status::failure(
                {ErrorCode::Unsupported,
                 "This NetworkManager editor changes IPv4 DNS only; IPv6 configuration is preserved.", false,
                 "networkmanager"});
        servers.push_back(htonl(server.native().toIPv4Address()));
    }
    ipv4.remove("dns-data");
    ipv4.insert("dns", QVariant::fromValue(servers));
    ipv4.insert("dns-search", desired.searchDomains);
    ipv4.insert("ignore-auto-dns", !desired.useAutomatic.value_or(desired.servers.isEmpty()));
    settings.insert("ipv4", ipv4);
    auto ready = context.check();
    if (!ready)
        return ready;
    auto approved = permit.consume(change, platform.descriptor().hostIdentity);
    if (!approved)
        return approved;
    auto result = linuxBusCall(
        "org.freedesktop.NetworkManager", connection.value().device, "org.freedesktop.NetworkManager.Device",
        "Reapply",
        {QVariant::fromValue(settings), QVariant::fromValue(connection.value().version), quint32(1)},
        context);
    return result ? success() : Status::failure(result.error());
}
Result<PlatformChangeValue> LinuxPlatform::configuration(PlatformFeature feature, const QString &id,
                                                         const TaskContext &context) {
    if (feature == PlatformFeature::FirewallWrite)
        return linuxFirewallConfiguration(*this, id, context);
    if (feature == PlatformFeature::AddressWrite || feature == PlatformFeature::RouteWrite)
        return linuxKernelConfiguration(*this, feature, id, context);
    if (feature == PlatformFeature::ResolverWrite)
        return networkManagerConfiguration(*this, id, context);
    return INetworkPlatform::configuration(feature, id, context);
}
Status LinuxPlatform::apply(const PlatformChange &change, const PrivilegePermit &permit,
                            const TaskContext &context) {
    auto valid = change.validate();
    if (!valid)
        return valid;
    auto capability =
        evaluateCapability(change.feature(), featureState(change.feature()), currentPermissions());
    if (!capability.canWrite)
        return Status::failure({ErrorCode::PermissionDenied, capability.state.reason, false, "linux"});
    if (change.feature() == PlatformFeature::FirewallWrite)
        return linuxApplyFirewall(*this, change, permit, context);
    if (change.feature() == PlatformFeature::AddressWrite || change.feature() == PlatformFeature::RouteWrite)
        return linuxApplyKernel(*this, change, permit, context);
    if (change.feature() == PlatformFeature::ResolverWrite)
        return networkManagerApply(*this, change, permit, context);
    return PortableNetworkPlatform::apply(change, permit, context);
}
} // namespace netraxis
