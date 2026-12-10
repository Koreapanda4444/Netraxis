#include "MacPlatform.h"
#include "MacNative.h"
#include "platform/base/PrivilegeBroker.h"
#include <unistd.h>
#include <QSet>
namespace netraxis {
namespace {
Error restricted(const QString &message) {
    return {ErrorCode::Unsupported, message, false, "macos_configuration"};
}
Result<SCNetworkServiceRef> currentService(SCPreferencesRef prefs, const QString &nativeId) {
    if (QUuid(nativeId).isNull())
        return Result<SCNetworkServiceRef>::failure(
            restricted("macOS changes must target an explicit current network service UUID."));
    CFHandle<SCNetworkSetRef> set(SCNetworkSetCopyCurrent(prefs));
    if (!set)
        return Result<SCNetworkServiceRef>::failure(macError("Read current network location"));
    CFHandle<CFArrayRef> services(SCNetworkSetCopyServices(set.get()));
    if (!services)
        return Result<SCNetworkServiceRef>::failure(macError("Read current network services"));
    for (CFIndex i = 0; i < CFArrayGetCount(services.get()); ++i) {
        auto service =
            static_cast<SCNetworkServiceRef>(const_cast<void *>(CFArrayGetValueAtIndex(services.get(), i)));
        if (macString(SCNetworkServiceGetServiceID(service)).compare(nativeId, Qt::CaseInsensitive))
            continue;
        if (!SCNetworkServiceGetEnabled(service))
            return Result<SCNetworkServiceRef>::failure(
                restricted("The selected network service is disabled."));
        auto nic = SCNetworkServiceGetInterface(service);
        auto type = nic ? SCNetworkInterfaceGetInterfaceType(nic) : nullptr;
        if (!type || (!CFEqual(type, kSCNetworkInterfaceTypeEthernet) &&
                      !CFEqual(type, kSCNetworkInterfaceTypeIEEE80211)))
            return Result<SCNetworkServiceRef>::failure(
                restricted("Only Ethernet and Wi-Fi services support these guarded settings."));
        return Result<SCNetworkServiceRef>::success(
            static_cast<SCNetworkServiceRef>(const_cast<void *>(CFRetain(service))));
    }
    return Result<SCNetworkServiceRef>::failure(
        {ErrorCode::Conflict, "The selected service is no longer in the current network location.", false,
         "macos_configuration"});
}
Result<PlatformChangeValue> readConfiguration(PlatformFeature feature, const QString &id,
                                              CFDictionaryRef config) {
    if (feature == PlatformFeature::ResolverWrite) {
        ResolverSettings value;
        value.interfaceNativeId = id;
        if (config) {
            for (const auto &text : macStrings(CFDictionaryGetValue(config, kSCPropNetDNSServerAddresses))) {
                auto ip = IpAddress::parse(text);
                if (!ip)
                    return Result<PlatformChangeValue>::failure(ip.error());
                value.servers.push_back(ip.value());
            }
            value.searchDomains = macStrings(CFDictionaryGetValue(config, kSCPropNetDNSSearchDomains));
        }
        value.useAutomatic = value.servers.isEmpty();
        return Result<PlatformChangeValue>::success(value);
    }
    if (!config)
        return Result<PlatformChangeValue>::failure(
            restricted("An existing manual IPv4 configuration is required."));
    auto method = CFDictionaryGetValue(config, kSCPropNetIPv4ConfigMethod);
    if (!method || !CFEqual(method, kSCValNetIPv4ConfigMethodManual))
        return Result<PlatformChangeValue>::failure(
            restricted("DHCP, automatic and link-local address methods are preserved. Only existing manual "
                       "IPv4 settings can be changed."));
    AddressConfiguration value;
    value.interfaceNativeId = id;
    auto addresses = macStrings(CFDictionaryGetValue(config, kSCPropNetIPv4Addresses));
    auto masks = macStrings(CFDictionaryGetValue(config, kSCPropNetIPv4SubnetMasks));
    if (addresses.isEmpty() || addresses.size() != masks.size())
        return Result<PlatformChangeValue>::failure(
            restricted("Manual addresses and subnet masks cannot be restored reliably."));
    for (int i = 0; i < addresses.size(); ++i) {
        auto ip = IpAddress::parse(addresses[i]);
        auto mask = IpAddress::parse(masks[i]);
        if (!ip || !mask || !ip.value().isV4() || !mask.value().isV4())
            return Result<PlatformChangeValue>::failure(
                restricted("The manual service contains unsupported IPv4 data."));
        quint32 bits = mask.value().native().toIPv4Address();
        int prefix = 0;
        bool ended = false;
        for (int bit = 31; bit >= 0; --bit) {
            if (bits & (1u << bit)) {
                if (ended)
                    return Result<PlatformChangeValue>::failure(
                        restricted("The service contains a noncontiguous IPv4 mask."));
                ++prefix;
            } else
                ended = true;
        }
        value.addresses.push_back({ip.value(), prefix, AddressOrigin::Static, {}, {}});
    }
    return Result<PlatformChangeValue>::success(value);
}
CFStringRef protocolType(PlatformFeature feature) {
    return feature == PlatformFeature::AddressWrite ? kSCNetworkProtocolTypeIPv4 : kSCNetworkProtocolTypeDNS;
}
} // namespace
Result<PlatformChangeValue> MacPlatform::configuration(PlatformFeature feature, const QString &id,
                                                       const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<PlatformChangeValue>::failure(ready.error());
    if (feature != PlatformFeature::AddressWrite && feature != PlatformFeature::ResolverWrite)
        return Result<PlatformChangeValue>::failure(
            restricted("This macOS setting has no guarded configuration adapter."));
    CFHandle<SCPreferencesRef> prefs(
        SCPreferencesCreate(nullptr, CFSTR("Netraxis configuration review"), nullptr));
    if (!prefs)
        return Result<PlatformChangeValue>::failure(macError("Read preferences"));
    auto selected = currentService(prefs.get(), id);
    if (!selected)
        return Result<PlatformChangeValue>::failure(selected.error());
    CFHandle<SCNetworkServiceRef> service(selected.value());
    CFHandle<SCNetworkProtocolRef> protocol(
        SCNetworkServiceCopyProtocol(service.get(), protocolType(feature)));
    if (!protocol)
        return Result<PlatformChangeValue>::failure(restricted(
            "The requested protocol is absent; creating or removing service protocols is not supported."));
    return readConfiguration(feature, id, SCNetworkProtocolGetConfiguration(protocol.get()));
}
Status MacPlatform::apply(const PlatformChange &change, const PrivilegePermit &permit,
                          const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return ready;
    auto valid = change.validate();
    if (!valid)
        return valid;
    valid = permit.check(change, descriptor().hostIdentity);
    if (!valid)
        return valid;
    if (geteuid() != 0)
        return Status::failure(
            {ErrorCode::PermissionDenied,
             "macOS system network changes require an administrator process and explicit approval.", false,
             "macos_configuration"});
    auto feature = change.feature();
    if (feature != PlatformFeature::AddressWrite && feature != PlatformFeature::ResolverWrite)
        return Status::failure(restricted("Route, firewall and VPN writes are unavailable in this adapter."));
    CFHandle<SCPreferencesRef> prefs(
        SCPreferencesCreate(nullptr, CFSTR("Netraxis approved change"), nullptr));
    if (!prefs)
        return Status::failure(macError("Open preferences"));
    if (!SCPreferencesLock(prefs.get(), false))
        return Status::failure(macError("Lock network preferences"));
    struct Unlock {
        SCPreferencesRef value;
        ~Unlock() { SCPreferencesUnlock(value); }
    } unlock{prefs.get()};
    auto selected = currentService(prefs.get(), change.interfaceNativeId());
    if (!selected)
        return Status::failure(selected.error());
    CFHandle<SCNetworkServiceRef> service(selected.value());
    CFHandle<SCNetworkProtocolRef> protocol(
        SCNetworkServiceCopyProtocol(service.get(), protocolType(feature)));
    if (!protocol)
        return Status::failure(restricted("The requested service protocol is absent."));
    auto original = SCNetworkProtocolGetConfiguration(protocol.get());
    CFHandle<CFDictionaryRef> before(original ? CFDictionaryCreateCopy(nullptr, original) : nullptr);
    auto baseline = readConfiguration(feature, change.interfaceNativeId(), original);
    if (!baseline)
        return Status::failure(baseline.error());
    CFHandle<CFMutableDictionaryRef> next(
        original ? CFDictionaryCreateMutableCopy(nullptr, 0, original)
                 : CFDictionaryCreateMutable(nullptr, 0, &kCFTypeDictionaryKeyCallBacks,
                                             &kCFTypeDictionaryValueCallBacks));
    if (!next)
        return Status::failure(macError("Copy service configuration"));
    if (feature == PlatformFeature::AddressWrite) {
        const auto &addresses = std::get<AddressConfiguration>(change.value).addresses;
        if (addresses.isEmpty())
            return Status::failure(restricted(
                "Removing the final manual address or changing the address method is unsupported."));
        CFHandle<CFMutableArrayRef> ips(CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks)),
            masks(CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks));
        for (const auto &address : addresses) {
            if (!address.address || !address.address->isV4() || address.origin != AddressOrigin::Static ||
                address.preferredUntil.isValid() || address.validUntil.isValid() ||
                address.address->native().isLoopback() || address.address->native().isLinkLocal())
                return Status::failure(restricted("Only permanent static IPv4 addresses are supported; IPv6 "
                                                  "and automatic state are preserved."));
            CFHandle<CFStringRef> ip(macCFString(address.address->text()));
            quint32 mask = address.prefix ? 0xffffffffu << (32 - address.prefix) : 0;
            CFHandle<CFStringRef> text(macCFString(QHostAddress(mask).toString()));
            CFArrayAppendValue(ips.get(), ip.get());
            CFArrayAppendValue(masks.get(), text.get());
        }
        auto rawRouter = CFDictionaryGetValue(next.get(), kSCPropNetIPv4Router);
        if (rawRouter && CFGetTypeID(rawRouter) == CFStringGetTypeID()) {
            auto router = IpAddress::parse(macString(static_cast<CFStringRef>(rawRouter)));
            bool reachable = false;
            if (router)
                for (const auto &address : addresses) {
                    auto subnet =
                        IpSubnet::parse(address.address->text() + "/" + QString::number(address.prefix));
                    if (subnet && subnet.value().contains(router.value()))
                        reachable = true;
                }
            if (!reachable)
                return Status::failure(restricted(
                    "The preserved service gateway must remain reachable within a requested subnet."));
        }
        CFDictionarySetValue(next.get(), kSCPropNetIPv4Addresses, ips.get());
        CFDictionarySetValue(next.get(), kSCPropNetIPv4SubnetMasks, masks.get());
    } else {
        const auto &dns = std::get<ResolverSettings>(change.value);
        if (dns.useAutomatic && *dns.useAutomatic != dns.servers.isEmpty())
            return Status::failure(restricted(
                "macOS custom DNS overrides cannot represent disabling automatically learned resolvers."));
        CFHandle<CFMutableArrayRef> servers(CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks)),
            domains(CFArrayCreateMutable(nullptr, 0, &kCFTypeArrayCallBacks));
        for (const auto &ip : dns.servers) {
            CFHandle<CFStringRef> text(macCFString(ip.text()));
            CFArrayAppendValue(servers.get(), text.get());
        }
        for (const auto &domain : dns.searchDomains) {
            CFHandle<CFStringRef> text(macCFString(domain));
            CFArrayAppendValue(domains.get(), text.get());
        }
        if (dns.servers.isEmpty())
            CFDictionaryRemoveValue(next.get(), kSCPropNetDNSServerAddresses);
        else
            CFDictionarySetValue(next.get(), kSCPropNetDNSServerAddresses, servers.get());
        if (dns.searchDomains.isEmpty())
            CFDictionaryRemoveValue(next.get(), kSCPropNetDNSSearchDomains);
        else
            CFDictionarySetValue(next.get(), kSCPropNetDNSSearchDomains, domains.get());
    }
    ready = context.check();
    if (!ready)
        return ready;
    valid = permit.consume(change, descriptor().hostIdentity);
    if (!valid)
        return valid;
    if (!SCNetworkProtocolSetConfiguration(protocol.get(), next.get()))
        return Status::failure(macError("Stage approved service configuration"));
    if (!SCPreferencesCommitChanges(prefs.get()))
        return Status::failure(macError("Commit approved service configuration"));
    if (!SCPreferencesApplyChanges(prefs.get())) {
        auto error = macError("Activate approved service configuration");
        bool restored = SCNetworkProtocolSetConfiguration(protocol.get(), before.get()) &&
                        SCPreferencesCommitChanges(prefs.get()) && SCPreferencesApplyChanges(prefs.get());
        if (!restored)
            return Status::failure(
                {ErrorCode::Conflict,
                 "Activation and immediate service restoration failed; verify the service before retrying.",
                 false, "macos_configuration"});
        return Status::failure(error);
    }
    return context.check();
}
} // namespace netraxis
