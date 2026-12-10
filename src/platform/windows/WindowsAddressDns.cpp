#include "WindowsAddressDns.h"
#include "WindowsPlatform.h"
#include "platform/base/PrivilegeBroker.h"
#include <QRegularExpression>
#include <QSet>
namespace netraxis {
namespace {
Result<NET_IFINDEX> indexFor(const QString &id) {
    bool ok = false;
    auto index = id.toUInt(&ok);
    return ok && index
               ? Result<NET_IFINDEX>::success(index)
               : Result<NET_IFINDEX>::failure(windowsError(ERROR_INVALID_PARAMETER, "Native interface ID"));
}
Result<GUID> guidFor(const QString &id) {
    auto index = indexFor(id);
    if (!index)
        return Result<GUID>::failure(index.error());
    NET_LUID luid{};
    GUID guid{};
    auto code = ConvertInterfaceIndexToLuid(index.value(), &luid);
    if (code == NO_ERROR)
        code = ConvertInterfaceLuidToGuid(&luid, &guid);
    return code == NO_ERROR ? Result<GUID>::success(guid)
                            : Result<GUID>::failure(windowsError(code, "Native interface GUID"));
}
Result<QVector<MIB_UNICASTIPADDRESS_ROW>> manualAddresses(const QString &id, const TaskContext &context) {
    auto index = indexFor(id);
    if (!index)
        return Result<QVector<MIB_UNICASTIPADDRESS_ROW>>::failure(index.error());
    MIB_UNICASTIPADDRESS_TABLE *raw = nullptr;
    auto code = GetUnicastIpAddressTable(AF_UNSPEC, &raw);
    if (code != NO_ERROR)
        return Result<QVector<MIB_UNICASTIPADDRESS_ROW>>::failure(
            windowsError(code, "Static address inventory"));
    std::unique_ptr<MIB_UNICASTIPADDRESS_TABLE, decltype(&FreeMibTable)> table(raw, FreeMibTable);
    QVector<MIB_UNICASTIPADDRESS_ROW> result;
    for (ULONG i = 0; i < raw->NumEntries; ++i) {
        auto ready = context.check();
        if (!ready)
            return Result<QVector<MIB_UNICASTIPADDRESS_ROW>>::failure(ready.error());
        const auto &r = raw->Table[i];
        if (r.InterfaceIndex == index.value() && r.PrefixOrigin == IpPrefixOriginManual &&
            r.SuffixOrigin == IpSuffixOriginManual) {
            if (r.ValidLifetime != 0xffffffffu || r.PreferredLifetime != 0xffffffffu)
                return Result<QVector<MIB_UNICASTIPADDRESS_ROW>>::failure(
                    {ErrorCode::Unsupported,
                     "Finite-lifetime manual addresses cannot be restored by this editor.", false,
                     "windows"});
            result.push_back(r);
        }
    }
    return Result<QVector<MIB_UNICASTIPADDRESS_ROW>>::success(result);
}
Result<ResolverSettings> dnsBaseline(const QString &id) {
    WindowsDnsApi api;
    if (!api.available())
        return Result<ResolverSettings>::failure(windowsError(ERROR_NOT_SUPPORTED, "DNS configuration API"));
    auto guid = guidFor(id);
    if (!guid)
        return Result<ResolverSettings>::failure(guid.error());
    WindowsDnsSettings settings{};
    settings.Version = 1;
    auto code = api.get(guid.value(), &settings);
    if (code != NO_ERROR)
        return Result<ResolverSettings>::failure(windowsError(code, "Read configured DNS"));
    struct Cleanup {
        WindowsDnsApi &api;
        WindowsDnsSettings &s;
        ~Cleanup() { api.free(&s); }
    } cleanup{api, settings};
    ResolverSettings result{id, {}, {}};
    for (const auto &text : QString::fromWCharArray(settings.NameServer ? settings.NameServer : L"")
                                .split(QRegularExpression("[,\\s]+"), Qt::SkipEmptyParts)) {
        auto server = IpAddress::parse(text);
        if (!server || !server.value().isV4())
            return Result<ResolverSettings>::failure(
                {ErrorCode::Unsupported, "The IPv4 adapter DNS configuration cannot be represented safely.",
                 false, "windows"});
        result.servers.push_back(server.value());
    }
    result.searchDomains = QString::fromWCharArray(settings.SearchList ? settings.SearchList : L"")
                               .split(QRegularExpression("[,\\s]+"), Qt::SkipEmptyParts);
    return Result<ResolverSettings>::success(result);
}
} // namespace
Result<PlatformChangeValue> windowsAddressDnsConfiguration(WindowsPlatform &platform, PlatformFeature feature,
                                                           const QString &id, const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<PlatformChangeValue>::failure(ready.error());
    if (feature == PlatformFeature::ResolverWrite) {
        auto value = dnsBaseline(id);
        return value ? Result<PlatformChangeValue>::success(value.value())
                     : Result<PlatformChangeValue>::failure(value.error());
    }
    if (feature == PlatformFeature::AddressWrite) {
        auto nics = platform.interfaces(context);
        if (!nics)
            return Result<PlatformChangeValue>::failure(nics.error());
        bool exists = false;
        for (const auto &nic : nics.value())
            if (nic.value.nativeId == id) {
                exists = true;
                if (nic.value.kind == InterfaceKind::Loopback)
                    return Result<PlatformChangeValue>::failure(
                        {ErrorCode::Unsupported, "Loopback configuration changes are not supported.", false,
                         "windows"});
            }
        if (!exists)
            return Result<PlatformChangeValue>::failure(windowsError(ERROR_NOT_FOUND, "Target interface"));
        auto rows = manualAddresses(id, context);
        if (!rows)
            return Result<PlatformChangeValue>::failure(rows.error());
        AddressConfiguration value{id, {}};
        for (const auto &row : rows.value()) {
            auto address = windowsAddress(reinterpret_cast<const SOCKADDR *>(&row.Address));
            if (!address)
                return Result<PlatformChangeValue>::failure(address.error());
            value.addresses.push_back(
                {address.value(), int(row.OnLinkPrefixLength), AddressOrigin::Static, {}, {}});
        }
        return Result<PlatformChangeValue>::success(value);
    }
    return platform.INetworkPlatform::configuration(feature, id, context);
}
Status windowsApplyAddressDns(WindowsPlatform &platform, const PlatformChange &change,
                              const PrivilegePermit &permit, const TaskContext &context) {
    auto before =
        windowsAddressDnsConfiguration(platform, change.feature(), change.interfaceNativeId(), context);
    if (!before)
        return Status::failure(before.error());
    auto ready = context.check();
    if (!ready)
        return ready;
    if (change.feature() == PlatformFeature::ResolverWrite) {
        const auto &desired = std::get<ResolverSettings>(change.value);
        QStringList servers;
        if (desired.useAutomatic.value_or(desired.servers.isEmpty()) && !desired.servers.isEmpty())
            return Status::failure(
                windowsError(ERROR_NOT_SUPPORTED, "Mixed automatic and static adapter DNS"));
        for (const auto &server : desired.servers) {
            if (!server.isV4())
                return Status::failure(
                    {ErrorCode::Unsupported,
                     "This adapter editor changes IPv4 DNS settings only; IPv6 DNS is preserved.", false,
                     "windows"});
            servers.push_back(server.text());
        }
        auto guid = guidFor(desired.interfaceNativeId);
        if (!guid)
            return Status::failure(guid.error());
        WindowsDnsApi api;
        auto names = servers.join(',').toStdWString();
        auto domains = desired.searchDomains.join(',').toStdWString();
        WindowsDnsSettings settings{};
        settings.Version = 1;
        settings.Flags = 0x0002 | 0x0004;
        settings.NameServer = names.data();
        settings.SearchList = domains.data();
        auto approved = permit.consume(change, platform.descriptor().hostIdentity);
        if (!approved)
            return approved;
        auto code = api.set(guid.value(), &settings);
        return code == NO_ERROR ? success() : Status::failure(windowsError(code, "Apply adapter DNS"));
    }
    if (change.feature() != PlatformFeature::AddressWrite)
        return Status::failure(windowsError(ERROR_NOT_SUPPORTED, "Native configuration write"));
    const auto &desired = std::get<AddressConfiguration>(change.value);
    auto index = indexFor(desired.interfaceNativeId);
    if (!index)
        return Status::failure(index.error());
    auto old = manualAddresses(desired.interfaceNativeId, context);
    if (!old)
        return Status::failure(old.error());
    for (const auto &address : desired.addresses)
        if (address.origin != AddressOrigin::Static || address.preferredUntil.isValid() ||
            address.validUntil.isValid() || address.address->native().isLoopback() ||
            address.address->native().isMulticast() || address.address->native().isLinkLocal())
            return Status::failure({ErrorCode::Unsupported,
                                    "Only infinite-lifetime, non-link-local static addresses can be changed.",
                                    false, "windows"});
    auto approved = permit.consume(change, platform.descriptor().hostIdentity);
    if (!approved)
        return approved;
    QSet<QString> keep;
    for (const auto &address : desired.addresses) {
        ready = context.check();
        if (!ready)
            return ready;
        auto native = windowsSockaddr(*address.address);
        if (!native)
            return Status::failure(native.error());
        bool present = false;
        for (const auto &existing : old.value()) {
            auto parsed = windowsAddress(reinterpret_cast<const SOCKADDR *>(&existing.Address));
            if (parsed && parsed.value() == *address.address) {
                if (existing.OnLinkPrefixLength == address.prefix)
                    present = true;
                else {
                    auto code = DeleteUnicastIpAddressEntry(&existing);
                    if (code != NO_ERROR)
                        return Status::failure(windowsError(code, "Replace static prefix"));
                }
            }
        }
        if (!present) {
            MIB_UNICASTIPADDRESS_ROW row;
            InitializeUnicastIpAddressEntry(&row);
            row.InterfaceIndex = index.value();
            row.Address = native.value();
            row.OnLinkPrefixLength = UCHAR(address.prefix);
            row.PrefixOrigin = IpPrefixOriginManual;
            row.SuffixOrigin = IpSuffixOriginManual;
            row.ValidLifetime = row.PreferredLifetime = 0xffffffffu;
            auto code = CreateUnicastIpAddressEntry(&row);
            if (code != NO_ERROR)
                return Status::failure(windowsError(code, "Add static address"));
        }
        keep.insert(address.address->text());
    }
    for (const auto &existing : old.value()) {
        ready = context.check();
        if (!ready)
            return ready;
        auto parsed = windowsAddress(reinterpret_cast<const SOCKADDR *>(&existing.Address));
        if (parsed && !keep.contains(parsed.value().text())) {
            auto code = DeleteUnicastIpAddressEntry(&existing);
            if (code != NO_ERROR)
                return Status::failure(windowsError(code, "Remove static address"));
        }
    }
    return success();
}
} // namespace netraxis
