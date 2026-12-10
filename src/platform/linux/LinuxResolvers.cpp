#include "LinuxPlatform.h"
#include "LinuxBus.h"
#include "platform/base/NativeSupport.h"
#include "LinuxAddresses.h"
#include <QFile>
#include <QFileInfo>
#include <QRegularExpression>
namespace netraxis {
Result<QVector<Observation<ResolverConfiguration>>> LinuxPlatform::resolvers(const TaskContext &context) {
    QVector<Observation<ResolverConfiguration>> result;
    if (linuxServicePresent("org.freedesktop.resolve1")) {
        auto nics = interfaces(context);
        if (!nics)
            return Result<QVector<Observation<ResolverConfiguration>>>::failure(nics.error());
        for (const auto &nic : nics.value()) {
            auto reply = linuxBusCall("org.freedesktop.resolve1", "/org/freedesktop/resolve1",
                                      "org.freedesktop.resolve1.Manager", "GetLink",
                                      {nic.value.nativeId.toInt()}, context);
            if (!reply)
                continue;
            if (reply.value().arguments().size() != 1)
                continue;
            auto path = qdbus_cast<QDBusObjectPath>(reply.value().arguments()[0]).path();
            auto properties = linuxBusProperties("org.freedesktop.resolve1", path,
                                                 "org.freedesktop.resolve1.Link", context);
            if (!properties)
                continue;
            ResolverConfiguration value;
            value.interfaceId = nic.value.id;
            value.source = ConfigurationSource::System;
            QVector<IpAddress> servers;
            auto dns = unwrapBusValue(properties.value().value("DNS"));
            if (dns.metaType() == QMetaType::fromType<QDBusArgument>()) {
                const auto argument = dns.value<QDBusArgument>();
                argument.beginArray();
                while (!argument.atEnd()) {
                    int family = 0;
                    QByteArray bytes;
                    argument.beginStructure();
                    argument >> family >> bytes;
                    argument.endStructure();
                    auto address = linuxIp(family, bytes, nic.value.nativeId.toInt());
                    if (address)
                        servers.push_back(address.value());
                }
                argument.endArray();
            }
            value.servers.observed = servers;
            auto domains = unwrapBusValue(properties.value().value("Domains"));
            if (domains.metaType() == QMetaType::fromType<QDBusArgument>()) {
                const auto argument = domains.value<QDBusArgument>();
                argument.beginArray();
                while (!argument.atEnd()) {
                    QString domain;
                    bool routeOnly = false;
                    argument.beginStructure();
                    argument >> domain >> routeOnly;
                    argument.endStructure();
                    if (!routeOnly && !domain.isEmpty())
                        value.searchDomains.push_back(domain);
                }
                argument.endArray();
            }
            std::optional<ErrorCode> partial;
            if (!value.validate()) {
                value.searchDomains.clear();
                partial = ErrorCode::InvalidInput;
            }
            if (!servers.isEmpty())
                result.push_back(nativeObservation(value, descriptor(), "dns/" + nic.value.nativeId,
                                                   "Linux.systemd-resolved.DBus", partial));
        }
        if (!result.isEmpty())
            return Result<QVector<Observation<ResolverConfiguration>>>::success(result);
    }
    auto ready = context.check();
    if (!ready)
        return Result<QVector<Observation<ResolverConfiguration>>>::failure(ready.error());
    QFile file("/etc/resolv.conf");
    if (!file.open(QIODevice::ReadOnly) || file.size() > 256 * 1024)
        return Result<QVector<Observation<ResolverConfiguration>>>::failure(
            {ErrorCode::PermissionDenied, "Cannot read the system resolver configuration.", true, "linux"});
    auto bytes = file.read(256 * 1024 + 1);
    if (bytes.size() > 256 * 1024)
        return Result<QVector<Observation<ResolverConfiguration>>>::failure(
            linuxError(EOVERFLOW, "Resolver file size"));
    ResolverConfiguration value;
    value.interfaceId = nativeIdentity(descriptor(), "resolver/global");
    value.source = ConfigurationSource::System;
    QVector<IpAddress> servers;
    std::optional<ErrorCode> partial;
    for (auto line : QString::fromUtf8(bytes).split('\n')) {
        line = line.section('#', 0, 0).section(';', 0, 0);
        auto tokens = line.split(QRegularExpression("\\s+"), Qt::SkipEmptyParts);
        if (tokens.isEmpty())
            continue;
        if (tokens[0] == "nameserver" && tokens.size() > 1) {
            auto address = IpAddress::parse(tokens[1]);
            if (address)
                servers.push_back(address.value());
            else
                partial = ErrorCode::InvalidInput;
        } else if (tokens[0] == "search" || tokens[0] == "domain")
            value.searchDomains = tokens.mid(1);
    }
    value.servers.configured = servers;
    if (!value.validate()) {
        value.searchDomains.clear();
        partial = ErrorCode::InvalidInput;
    }
    result.push_back(nativeObservation(value, descriptor(), "dns/global", "Linux./etc/resolv.conf", partial));
    return Result<QVector<Observation<ResolverConfiguration>>>::success(result);
}
Result<QVector<NetworkOwnership>> LinuxPlatform::ownership(const TaskContext &context) {
    auto nics = interfaces(context);
    if (!nics)
        return Result<QVector<NetworkOwnership>>::failure(nics.error());
    QHash<QString, bool> nm;
    if (linuxServicePresent("org.freedesktop.NetworkManager")) {
        auto reply = linuxBusCall("org.freedesktop.NetworkManager", "/org/freedesktop/NetworkManager",
                                  "org.freedesktop.NetworkManager", "GetDevices", {}, context);
        if (!reply)
            return Result<QVector<NetworkOwnership>>::failure(reply.error());
        if (reply.value().arguments().size() == 1) {
            const auto devices = qdbus_cast<QList<QDBusObjectPath>>(reply.value().arguments()[0]);
            for (const auto &device : devices) {
                auto props = linuxBusProperties("org.freedesktop.NetworkManager", device.path(),
                                                "org.freedesktop.NetworkManager.Device", context);
                if (!props)
                    return Result<QVector<NetworkOwnership>>::failure(props.error());
                nm.insert(unwrapBusValue(props.value().value("Interface")).toString(),
                          unwrapBusValue(props.value().value("Managed")).toBool());
            }
        }
    }
    QFile ifstate("/run/network/ifstate");
    QString state;
    if (ifstate.open(QIODevice::ReadOnly))
        state = QString::fromUtf8(ifstate.read(256 * 1024));
    QVector<NetworkOwnership> result;
    for (const auto &nic : nics.value()) {
        NetworkOwnership owner{nic.value.nativeId, "unmanaged", false, false};
        if (nm.contains(nic.value.name)) {
            owner.manager = "NetworkManager";
            owner.managed = nm.value(nic.value.name);
            owner.canPersist = owner.managed;
        } else if (QFileInfo::exists("/run/systemd/netif/links/" + nic.value.nativeId)) {
            QFile status("/run/systemd/netif/links/" + nic.value.nativeId);
            QString text;
            if (status.open(QIODevice::ReadOnly))
                text = QString::fromUtf8(status.read(65536));
            if (!text.contains("ADMIN_STATE=unmanaged")) {
                owner.manager = "systemd-networkd";
                owner.managed = true;
            }
        } else if (state.contains(
                       QRegularExpression("(^|\\n)" + QRegularExpression::escape(nic.value.name) + "="))) {
            owner.manager = "ifupdown";
            owner.managed = true;
        } else if (QFileInfo::exists("/run/dhcpcd.pid") || QFileInfo::exists("/run/dhclient.pid") ||
                   QFileInfo::exists("/run/dhclient." + nic.value.name + ".pid")) {
            owner.manager = "DHCP client";
            owner.managed = true;
        } else if (linuxServicePresent("org.freedesktop.connman")) {
            owner.manager = "unknown / ConnMan";
            owner.managed = true;
        }
        result.push_back(owner);
    }
    return Result<QVector<NetworkOwnership>>::success(result);
}
} // namespace netraxis
