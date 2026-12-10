#include "WindowsNative.h"
#include "WindowsPlatform.h"
#include "WindowsAddressDns.h"
namespace netraxis {
FeatureState WindowsPlatform::featureState(PlatformFeature feature) const {
    if (feature == PlatformFeature::Interfaces || feature == PlatformFeature::Addresses ||
        feature == PlatformFeature::Routes || feature == PlatformFeature::Resolvers ||
        feature == PlatformFeature::Dhcp || feature == PlatformFeature::Neighbors ||
        feature == PlatformFeature::WiFi || feature == PlatformFeature::Sockets ||
        feature == PlatformFeature::Processes || feature == PlatformFeature::Firewall ||
        feature == PlatformFeature::Traffic || feature == PlatformFeature::Events)
        return {Availability::ReadOnly, Verification::Unverified, "Available through Windows IP Helper."};
    if (feature == PlatformFeature::RouteWrite)
        return {
            Availability::RequiresElevation, Verification::Unverified,
            "Approved active manual routes and route metrics only; system and DHCP routes are preserved."};
    if (feature == PlatformFeature::AddressWrite)
        return {Availability::RequiresElevation, Verification::Unverified,
                "Approved changes to manual static addresses only; dynamic addresses are preserved."};
    if (feature == PlatformFeature::ResolverWrite)
        return {
            WindowsDnsApi().available() ? Availability::RequiresElevation : Availability::Unsupported,
            Verification::Unverified,
            "IPv4 adapter DNS settings require the native Windows 10 DNS configuration API and approval."};
    if (feature == PlatformFeature::FirewallWrite)
        return {Availability::RequiresElevation, Verification::Unverified,
                "Only explicitly approved Netraxis-owned firewall rule sets can be modified."};
    return PortableNetworkPlatform::featureState(feature);
}
Result<QVector<Observation<NetworkInterface>>> WindowsPlatform::interfaces(const TaskContext &context) {
    auto buffer = windowsAdapters(context);
    if (!buffer)
        return Result<QVector<Observation<NetworkInterface>>>::failure(buffer.error());
    QVector<Observation<NetworkInterface>> result;
    for (auto *adapter = reinterpret_cast<IP_ADAPTER_ADDRESSES *>(buffer.value().data()); adapter;
         adapter = adapter->Next) {
        auto ready = context.check();
        if (!ready)
            return Result<QVector<Observation<NetworkInterface>>>::failure(ready.error());
        NativeInterfaceRecord raw;
        raw.nativeId = windowsNativeId(*adapter);
        raw.name = QString::fromWCharArray(adapter->FriendlyName ? adapter->FriendlyName : L"");
        if (raw.name.isEmpty())
            raw.name = QString::fromLatin1(adapter->AdapterName);
        raw.kind = windowsKind(adapter->IfType);
        raw.running = adapter->OperStatus == IfOperStatusUp;
        raw.mtu = adapter->Mtu;
        raw.hardwareAddress =
            QString::fromLatin1(QByteArray(reinterpret_cast<const char *>(adapter->PhysicalAddress),
                                           int(adapter->PhysicalAddressLength))
                                    .toHex());
        raw.source = "Windows.GetAdaptersAddresses";
        const auto now = QDateTime::currentDateTimeUtc();
        for (auto *entry = adapter->FirstUnicastAddress; entry; entry = entry->Next) {
            auto address = windowsAddress(entry->Address.lpSockaddr);
            if (!address)
                continue;
            AddressOrigin origin = AddressOrigin::Unknown;
            if (entry->PrefixOrigin == IpPrefixOriginDhcp || entry->SuffixOrigin == IpSuffixOriginDhcp)
                origin = AddressOrigin::Dhcp;
            else if (entry->PrefixOrigin == IpPrefixOriginRouterAdvertisement)
                origin = AddressOrigin::Slaac;
            else if (entry->PrefixOrigin == IpPrefixOriginManual)
                origin = AddressOrigin::Static;
            raw.addresses.push_back(
                {address.value().text(), int(entry->OnLinkPrefixLength), origin,
                 entry->PreferredLifetime == 0xffffffffu ? QDateTime()
                                                         : now.addSecs(entry->PreferredLifetime),
                 entry->ValidLifetime == 0xffffffffu ? QDateTime() : now.addSecs(entry->ValidLifetime)});
        }
        auto normalized =
            NativeNormalization::normalizeInterface(raw, descriptor(), QDateTime::currentDateTimeUtc());
        if (!normalized)
            return Result<QVector<Observation<NetworkInterface>>>::failure(normalized.error());
        result.push_back(std::move(normalized.value().observation));
    }
    return Result<QVector<Observation<NetworkInterface>>>::success(result);
}
} // namespace netraxis
