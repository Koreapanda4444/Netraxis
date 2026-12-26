#include "ServiceInventory.h"
#include "platform/base/NativeNormalization.h"
#include <QFileInfo>
#include <QSet>
namespace netraxis {
Result<ServiceInventory> buildServiceInventory(const PlatformSnapshot &s) {
    ServiceInventory out;
    out.state = s.sockets.state;
    out.capturedAt = s.completedAt;
    if (!s.sockets.observations)
        return Result<ServiceInventory>::failure(s.sockets.error.value_or(
            Error{ErrorCode::Unsupported, "Native socket inventory is unavailable.", false, "services"}));
    if (s.sockets.observations->size() > 100000)
        return Result<ServiceInventory>::failure(
            {ErrorCode::Conflict, "Native socket inventory exceeds the record limit.", false, "services"});
    QUuid host = NativeNormalization::hostId(s.capabilities.platform.hostIdentity);
    QSet<QUuid> hosts;
    if (s.interfaces.observations)
        for (const auto &i : *s.interfaces.observations)
            hosts << i.value.hostId;
    if (hosts.size() > 1)
        return Result<ServiceInventory>::failure(
            {ErrorCode::Conflict, "Native observations refer to multiple hosts.", false, "services"});
    if (hosts.size() == 1)
        host = *hosts.begin();
    QMap<QString, ListeningService> groups;
    int omitted = 0;
    for (const auto &o : *s.sockets.observations) {
        const auto &v = o.value;
        const auto state = v.state.toUpper();
        bool listening = v.transport == Transport::Tcp ? state == "LISTEN" : state == "BOUND";
        if (!listening || !v.localAddress || !v.localPort)
            continue;
        if (o.evidence.freshness() != Freshness::Fresh || o.evidence.kind != EvidenceKind::Observed) {
            ++omitted;
            continue;
        }
        ServiceEndpoint e;
        e.hostId = host;
        e.processId = v.processId;
        e.processVisible = v.processVisible;
        e.executable = v.processVisible ? v.executable : QString{};
        e.address = v.localAddress->text();
        e.port = v.localPort;
        e.transport = v.transport;
        e.evidence = o.evidence;
        const auto &ip = v.localAddress->native();
        e.binding = ip.isLoopback() ? ListenerBinding::Loopback
                    : (ip == QHostAddress(QHostAddress::AnyIPv4) || ip == QHostAddress(QHostAddress::AnyIPv6))
                        ? ListenerBinding::Wildcard
                        : ListenerBinding::SpecificAddress;
        QString key = QString::number(v.processId) + "/" + e.executable + "/" +
                      QString::number(int(e.transport)) + "/" + QString::number(e.port);
        e.id = QUuid::createUuidV5(host, (key + "/" + e.address).toUtf8());
        if (!e.validate()) {
            ++omitted;
            continue;
        }
        if (!groups.contains(key)) {
            ListeningService service;
            service.id = QUuid::createUuidV5(host, key.toUtf8());
            service.hostId = host;
            service.name = (e.executable.isEmpty()
                                ? "Process " + (v.processId ? QString::number(v.processId) : "unavailable")
                                : QFileInfo(e.executable).fileName()) +
                           " · " + (e.transport == Transport::Tcp ? "TCP " : "UDP ") +
                           QString::number(e.port);
            if (!e.processVisible)
                service.limitations << "Process attribution is unavailable; endpoint groups may represent "
                                       "multiple processes.";
            if (e.transport == Transport::Udp)
                service.limitations << "UDP bound socket is not proof of a responding service.";
            groups.insert(key, service);
        }
        auto &service = groups[key];
        if (service.listeners.size() < 256 && std::none_of(service.listeners.begin(), service.listeners.end(),
                                                           [&](const auto &a) { return a.id == e.id; }))
            service.listeners << e;
        if (groups.size() > 4096)
            return Result<ServiceInventory>::failure({ErrorCode::Conflict,
                                                      "Service inventory exceeds its bounded group limit.",
                                                      false, "services"});
    }
    for (const auto &service : groups)
        out.services << service;
    out.limitations << "Socket tables are a momentary observation; process identity can change and "
                       "application readiness requires a probe.";
    if (omitted) {
        out.state.verification = Verification::Degraded;
        out.limitations << QString::number(omitted) + " stale or malformed listener records were omitted.";
    }
    return Result<ServiceInventory>::success(out);
}
} // namespace netraxis
