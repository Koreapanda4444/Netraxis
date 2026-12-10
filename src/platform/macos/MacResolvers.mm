#include "MacPlatform.h"
#include "MacServices.h"
#include <net/if.h>
#include <QHash>
namespace netraxis {
namespace {
Result<QVector<IpAddress>> servers(CFDictionaryRef dictionary) {
    QVector<IpAddress> result;
    if (dictionary)
        for (const auto &text : macStrings(CFDictionaryGetValue(dictionary, kSCPropNetDNSServerAddresses))) {
            auto ip = IpAddress::parse(text);
            if (!ip)
                return Result<QVector<IpAddress>>::failure(ip.error());
            if (!result.contains(ip.value()))
                result.push_back(ip.value());
        }
    return Result<QVector<IpAddress>>::success(result);
}
} // namespace
Result<QVector<Observation<ResolverConfiguration>>> MacPlatform::resolvers(const TaskContext &context) {
    auto services = macServices(context);
    if (!services)
        return Result<QVector<Observation<ResolverConfiguration>>>::failure(services.error());
    auto nics = interfaces(context);
    if (!nics)
        return Result<QVector<Observation<ResolverConfiguration>>>::failure(nics.error());
    QHash<QString, QUuid> ids;
    for (const auto &nic : nics.value())
        ids.insert(nic.value.nativeId, nic.value.id);
    CFHandle<SCDynamicStoreRef> store(SCDynamicStoreCreate(nullptr, CFSTR("Netraxis DNS"), nullptr, nullptr));
    if (!store)
        return Result<QVector<Observation<ResolverConfiguration>>>::failure(
            macError("Open dynamic DNS store"));
    CFHandle<SCPreferencesRef> prefs(SCPreferencesCreate(nullptr, CFSTR("Netraxis DNS"), nullptr));
    if (!prefs)
        return Result<QVector<Observation<ResolverConfiguration>>>::failure(macError("Read configured DNS"));
    QVector<Observation<ResolverConfiguration>> result;
    for (const auto &service : services.value()) {
        auto ready = context.check();
        if (!ready)
            return Result<QVector<Observation<ResolverConfiguration>>>::failure(ready.error());
        if (!service.enabled || !ids.contains(service.nativeInterfaceId))
            continue;
        CFHandle<CFStringRef> serviceId(macCFString(service.id));
        CFHandle<SCNetworkServiceRef> native(SCNetworkServiceCopy(prefs.get(), serviceId.get()));
        if (!native)
            continue;
        CFHandle<SCNetworkProtocolRef> protocol(
            SCNetworkServiceCopyProtocol(native.get(), kSCNetworkProtocolTypeDNS));
        auto configured = protocol ? SCNetworkProtocolGetConfiguration(protocol.get()) : nullptr;
        CFHandle<CFStringRef> key(SCDynamicStoreKeyCreateNetworkServiceEntity(
            nullptr, kSCDynamicStoreDomainState, serviceId.get(), kSCEntNetDNS));
        CFHandle<CFPropertyListRef> state(SCDynamicStoreCopyValue(store.get(), key.get()));
        auto observed = macAsDictionary(state.get());
        if (!configured && !observed)
            continue;
        ResolverConfiguration value;
        value.interfaceId = ids.value(service.nativeInterfaceId);
        value.source = ConfigurationSource::System;
        if (configured) {
            auto parsed = servers(configured);
            if (!parsed)
                return Result<QVector<Observation<ResolverConfiguration>>>::failure(parsed.error());
            value.servers.configured = parsed.value();
        }
        if (observed) {
            auto parsed = servers(observed);
            if (!parsed)
                return Result<QVector<Observation<ResolverConfiguration>>>::failure(parsed.error());
            value.servers.observed = parsed.value();
        }
        value.searchDomains =
            macStrings(CFDictionaryGetValue(observed ? observed : configured, kSCPropNetDNSSearchDomains));
        auto valid = value.validate();
        if (!valid)
            return Result<QVector<Observation<ResolverConfiguration>>>::failure(valid.error());
        auto record = nativeObservation(value, descriptor(), "resolver/" + service.id,
                                        "macOS.SystemConfiguration.service.DNS");
        record.evidence.subjectId = value.interfaceId;
        result.push_back(record);
    }
    CFHandle<CFStringRef> globalKey(
        SCDynamicStoreKeyCreateNetworkGlobalEntity(nullptr, kSCDynamicStoreDomainState, kSCEntNetDNS));
    CFHandle<CFPropertyListRef> global(SCDynamicStoreCopyValue(store.get(), globalKey.get()));
    auto dictionary = macAsDictionary(global.get());
    if (dictionary) {
        ResolverConfiguration value;
        value.interfaceId = nativeIdentity(descriptor(), "resolver/global");
        value.source = ConfigurationSource::System;
        auto parsed = servers(dictionary);
        if (!parsed)
            return Result<QVector<Observation<ResolverConfiguration>>>::failure(parsed.error());
        value.servers.observed = parsed.value();
        value.searchDomains = macStrings(CFDictionaryGetValue(dictionary, kSCPropNetDNSSearchDomains));
        result.push_back(nativeObservation(value, descriptor(), "resolver/global",
                                           "macOS.SystemConfiguration.global.DNS"));
    }
    return Result<QVector<Observation<ResolverConfiguration>>>::success(result);
}
Result<Observation<ProxyObservation>> MacPlatform::proxy(const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<Observation<ProxyObservation>>::failure(ready.error());
    CFHandle<CFDictionaryRef> value(SCDynamicStoreCopyProxies(nullptr));
    if (!value)
        return Result<Observation<ProxyObservation>>::failure(macError("Read system proxy"));
    return Result<Observation<ProxyObservation>>::success(
        nativeObservation(ProxyObservation{"macOS.SystemConfiguration", macDictionary(value.get())},
                          descriptor(), "proxy/global", "macOS.SCDynamicStoreCopyProxies"));
}
} // namespace netraxis
