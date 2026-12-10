#include "WindowsNative.h"
#include "WindowsPlatform.h"
namespace netraxis {
Result<QVector<Observation<ResolverConfiguration>>> WindowsPlatform::resolvers(const TaskContext &context) {
    auto nics = interfaces(context);
    if (!nics)
        return Result<QVector<Observation<ResolverConfiguration>>>::failure(nics.error());
    QHash<QString, QUuid> ids;
    for (const auto &nic : nics.value())
        ids.insert(nic.value.nativeId, nic.value.id);
    auto buffer = windowsAdapters(context);
    if (!buffer)
        return Result<QVector<Observation<ResolverConfiguration>>>::failure(buffer.error());
    QVector<Observation<ResolverConfiguration>> result;
    for (auto *adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buffer.value().data()); adapter;
         adapter = adapter->Next) {
        auto ready = context.check();
        if (!ready)
            return Result<QVector<Observation<ResolverConfiguration>>>::failure(ready.error());
        auto key = windowsNativeId(*adapter);
        if (!ids.contains(key))
            continue;
        ResolverConfiguration value;
        value.interfaceId = ids.value(key);
        value.source = ConfigurationSource::System;
        QVector<IpAddress> servers;
        for (auto *entry = adapter->FirstDnsServerAddress; entry; entry = entry->Next) {
            auto address = windowsAddress(entry->Address.lpSockaddr);
            if (address)
                servers.push_back(address.value());
        }
        value.servers.observed = servers;
        auto suffix = QString::fromWCharArray(adapter->DnsSuffix ? adapter->DnsSuffix : L"");
        if (!suffix.isEmpty())
            value.searchDomains.push_back(suffix);
        std::optional<ErrorCode> error;
        if (!value.validate()) {
            value.searchDomains.clear();
            error = ErrorCode::InvalidInput;
        }
        auto observation =
            nativeObservation(value, descriptor(), "resolver/" + key, "Windows.GetAdaptersAddresses", error);
        observation.evidence.subjectId = value.interfaceId;
        result.push_back(observation);
    }
    return Result<QVector<Observation<ResolverConfiguration>>>::success(result);
}
Result<QVector<Observation<DhcpLease>>> WindowsPlatform::leases(const TaskContext &context) {
    auto nics = interfaces(context);
    if (!nics)
        return Result<QVector<Observation<DhcpLease>>>::failure(nics.error());
    QHash<QString, QUuid> ids;
    for (const auto &nic : nics.value())
        ids.insert(nic.value.nativeId, nic.value.id);
    auto buffer = windowsAdapters(context);
    if (!buffer)
        return Result<QVector<Observation<DhcpLease>>>::failure(buffer.error());
    QVector<Observation<DhcpLease>> result;
    for (auto *adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buffer.value().data()); adapter;
         adapter = adapter->Next) {
        auto ready = context.check();
        if (!ready)
            return Result<QVector<Observation<DhcpLease>>>::failure(ready.error());
        auto key = windowsNativeId(*adapter);
        if (!ids.contains(key))
            continue;
        for (auto *entry = adapter->FirstUnicastAddress; entry; entry = entry->Next) {
            if (entry->PrefixOrigin != IpPrefixOriginDhcp && entry->SuffixOrigin != IpSuffixOriginDhcp)
                continue;
            auto address = windowsAddress(entry->Address.lpSockaddr);
            if (!address)
                continue;
            DhcpLease value;
            value.interfaceId = ids.value(key);
            value.address = address.value();
            const auto &server = address.value().isV4() ? adapter->Dhcpv4Server : adapter->Dhcpv6Server;
            if (server.iSockaddrLength > 0) {
                auto parsed = windowsAddress(server.lpSockaddr);
                if (parsed)
                    value.server = parsed.value();
            }
            auto observation =
                nativeObservation(value, descriptor(), "dhcp/" + key + "/" + address.value().text(),
                                  "Windows.GetAdaptersAddresses");
            observation.evidence.subjectId = value.interfaceId;
            result.push_back(observation);
        }
    }
    return Result<QVector<Observation<DhcpLease>>>::success(result);
}
} // namespace netraxis
