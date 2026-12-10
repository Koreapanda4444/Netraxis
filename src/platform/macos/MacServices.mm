#include "MacServices.h"
#include "MacPlatform.h"
#include <sys/sysctl.h>
#include <net/if.h>
namespace netraxis {
Result<QByteArray> macSysctl(QVector<int> mib, const TaskContext &context) {
    for (int attempt = 0; attempt < 4; ++attempt) {
        auto ready = context.check();
        if (!ready)
            return Result<QByteArray>::failure(ready.error());
        size_t length = 0;
        if (sysctl(mib.data(), mib.size(), nullptr, &length, nullptr, 0))
            return Result<QByteArray>::failure(macPosixError("sysctl inventory size", errno));
        if (length > 64 * 1024 * 1024)
            return Result<QByteArray>::failure(macPosixError("sysctl inventory limit", EOVERFLOW));
        QByteArray data(length, Qt::Uninitialized);
        if (!length)
            return Result<QByteArray>::success(data);
        if (!sysctl(mib.data(), mib.size(), data.data(), &length, nullptr, 0)) {
            data.resize(length);
            return Result<QByteArray>::success(data);
        }
        if (errno != ENOMEM)
            return Result<QByteArray>::failure(macPosixError("sysctl inventory", errno));
    }
    return Result<QByteArray>::failure({ErrorCode::Conflict,
                                        "Native inventory changed repeatedly during collection.", true,
                                        "macos_native"});
}
Result<QVector<MacService>> macServices(const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<QVector<MacService>>::failure(ready.error());
    CFHandle<SCPreferencesRef> prefs(SCPreferencesCreate(nullptr, CFSTR("Netraxis"), nullptr));
    if (!prefs)
        return Result<QVector<MacService>>::failure(macError("Read network preferences"));
    CFHandle<CFArrayRef> services(SCNetworkServiceCopyAll(prefs.get()));
    if (!services)
        return Result<QVector<MacService>>::failure(macError("Read network services"));
    QVector<MacService> result;
    for (CFIndex i = 0; i < CFArrayGetCount(services.get()); ++i) {
        ready = context.check();
        if (!ready)
            return Result<QVector<MacService>>::failure(ready.error());
        auto service =
            static_cast<SCNetworkServiceRef>(const_cast<void *>(CFArrayGetValueAtIndex(services.get(), i)));
        auto nic = SCNetworkServiceGetInterface(service);
        if (!nic)
            continue;
        MacService value;
        value.id = macString(SCNetworkServiceGetServiceID(service));
        value.name = macString(SCNetworkServiceGetName(service));
        value.bsdName = macString(SCNetworkInterfaceGetBSDName(nic));
        auto index = if_nametoindex(value.bsdName.toUtf8().constData());
        if (index)
            value.nativeInterfaceId = QString::number(index);
        value.enabled = SCNetworkServiceGetEnabled(service);
        CFHandle<SCNetworkProtocolRef> ipv4(
            SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeIPv4));
        CFHandle<SCNetworkProtocolRef> ipv6(
            SCNetworkServiceCopyProtocol(service, kSCNetworkProtocolTypeIPv6));
        if (ipv4)
            value.ipv4 = macDictionary(SCNetworkProtocolGetConfiguration(ipv4.get()));
        if (ipv6)
            value.ipv6 = macDictionary(SCNetworkProtocolGetConfiguration(ipv6.get()));
        result.push_back(value);
    }
    return Result<QVector<MacService>>::success(result);
}
Result<QVector<NetworkOwnership>> MacPlatform::ownership(const TaskContext &context) {
    auto services = macServices(context);
    if (!services)
        return Result<QVector<NetworkOwnership>>::failure(services.error());
    QVector<NetworkOwnership> result;
    for (const auto &service : services.value())
        if (!service.nativeInterfaceId.isEmpty())
            result.push_back({service.nativeInterfaceId,
                              "SystemConfiguration/" + service.id + " (" + service.name + ")",
                              service.enabled, true});
    return Result<QVector<NetworkOwnership>>::success(result);
}
} // namespace netraxis
