#include "DiagnosticRunner.h"
#include "SocketProbes.h"
#include "RttProbe.h"
#include "ServicePathVerification.h"
#include "platform/base/PlatformFactory.h"
#include "workspaces/NetworkFingerprintBuilder.h"
#include "storage/Schema.h"
#include <QCryptographicHash>
#include <QJsonDocument>
#include <QSqlQuery>
namespace netraxis {
QByteArray diagnosticNetworkSignature(const PlatformSnapshot &s) {
    auto networks = NetworkFingerprintBuilder::build(s);
    if (networks && !networks.value().isEmpty()) {
        QStringList keys;
        for (const auto &n : networks.value())
            keys << n.nativeInterfaceId + "/" + QString::fromLatin1(n.digest());
        keys.sort();
        return QCryptographicHash::hash(keys.join('\n').toUtf8(), QCryptographicHash::Sha256).toHex();
    }
    QJsonArray interfaces, routes;
    if (s.interfaces.observations)
        for (const auto &o : *s.interfaces.observations) {
            QJsonArray a;
            for (const auto &ip : o.value.addresses)
                if (ip.address)
                    a << ip.address->text() + "/" + QString::number(ip.prefix);
            interfaces << QJsonObject{{"native", o.value.nativeId},
                                      {"operational", o.value.operational ? QJsonValue(*o.value.operational)
                                                                          : QJsonValue(QJsonValue::Null)},
                                      {"addresses", a}};
        }
    if (s.routes.observations)
        for (const auto &o : *s.routes.observations)
            routes << QJsonObject{
                {"interface", o.value.interfaceId.toString()},
                {"destination", o.value.destination ? o.value.destination->text() : QString{}},
                {"gateway", o.value.gateway ? o.value.gateway->text() : QString{}}};
    return publicationDigest({{"host", s.capabilities.platform.hostIdentity},
                              {"interfaces", interfaces},
                              {"routes", routes},
                              {"mode", "diagnostic snapshot only; not a change authorization"}});
}
Result<DiagnosticRun> runDiagnostics(const DiagnosticRequest &request, const TaskContext &task) {
    if (request.assertion && !request.serviceId.isNull())
        return Result<DiagnosticRun>::failure({ErrorCode::InvalidInput,
                                               "Select either an assertion or a service path, not both.",
                                               false, "diagnostic_runner"});
    if (!request.alive || !request.alive->load())
        return Result<DiagnosticRun>::failure(
            {ErrorCode::Cancelled, "Diagnostic context was cancelled.", false, "diagnostic_runner"});
    auto platform = createNetworkPlatform();
    if (!platform)
        return Result<DiagnosticRun>::failure(platform.error());
    auto snapshot = readPlatformSnapshot(*platform.value(), task);
    auto spec = request.spec;
    auto actualSignature = diagnosticNetworkSignature(snapshot);
    bool changed = request.recognizedContext && actualSignature != spec.context.environmentSignature;
    spec.context.environmentSignature = actualSignature;
    if (changed || !request.recognizedContext)
        spec.context.manual = true;
    if (!spec.context.generation)
        spec.context.generation = 1;
    if (request.assertion) {
        auto a = assertionProbe(*request.assertion, spec.context);
        a.id = spec.id;
        a.sourceAddress = spec.sourceAddress;
        a.interfaceId = spec.interfaceId;
        a.timeoutMs = spec.timeoutMs;
        a.sampleIntervalMs = spec.sampleIntervalMs;
        a.udpPayload = spec.udpPayload;
        spec = a;
    }
    std::optional<ListeningService> service;
    if (!request.serviceId.isNull()) {
        auto inventory = buildServiceInventory(snapshot);
        if (!inventory)
            return Result<DiagnosticRun>::failure(inventory.error());
        for (const auto &s : inventory.value().services)
            if (s.id == request.serviceId)
                service = s;
        if (!service)
            return Result<DiagnosticRun>::failure(
                {ErrorCode::Conflict, "The selected native listener changed; refresh service inventory.",
                 false, "diagnostic_runner"});
        spec.kind = ProbeKind::ServiceLocal;
        spec.port = service->listeners.first().port;
        spec.target = spec.ipv6 ? "::1" : "127.0.0.1";
        spec.sourceAddress.clear();
        spec.interfaceId = {};
        for (const auto &t : localServiceReachability(*service, snapshot).targets) {
            auto ip = IpAddress::parse(t.address);
            if (ip && ip.value().isV4() != spec.ipv6) {
                spec.target = t.address;
                spec.port = t.port;
                break;
            }
        }
    }
    auto valid = spec.validate();
    if (!valid)
        return Result<DiagnosticRun>::failure(valid.error());
    auto callback = [&](const VerificationNode &node, const TaskContext &t) -> ProbeResult {
        auto scope = spec;
        if (spec.kind == ProbeKind::Dns && !spec.resolverAddress.isEmpty()) {
            scope.target = spec.resolverAddress;
            scope.ipv6 = !IpAddress::parse(scope.target).value().isV4();
        }
        bool passive =
            node.kind == ProbeKind::Link || node.kind == ProbeKind::Address || node.kind == ProbeKind::Route;
        if ((!request.alive->load() || changed) && !passive) {
            auto r = probeResult(spec, node.kind, "Context revocation guard");
            finishProbe(r, ProbeOutcome::Cancelled,
                        "Native network context changed or was cancelled; no active probe was sent.",
                        Error{ErrorCode::Cancelled, "Context changed.", false, "diagnostic_runner"});
            return r;
        }
        if (node.kind == ProbeKind::Link)
            return diagnoseLink(scope, snapshot);
        if (node.kind == ProbeKind::Address)
            return diagnoseAddress(scope, snapshot);
        if (node.kind == ProbeKind::Route)
            return diagnoseRoute(scope, snapshot);
        if (node.kind == ProbeKind::Gateway)
            return diagnoseGateway(scope, snapshot, t);
        auto guarded = spec.kind == ProbeKind::Dns && spec.resolverAddress.isEmpty()
                           ? success()
                           : validateProbeSource(scope, snapshot);
        if (!guarded) {
            auto r = probeResult(spec, node.kind, "Source / target validation guard");
            finishProbe(r, ProbeOutcome::Inconclusive,
                        "The current source or target could not be validated; no active probe was sent.",
                        guarded.error());
            return r;
        }
        if (node.kind == ProbeKind::Dns)
            return verifyDns(spec, t);
        if (node.kind == ProbeKind::Tcp)
            return verifyTcp(spec, t);
        if (node.kind == ProbeKind::Udp)
            return verifyUdp(spec, t);
        if (node.kind == ProbeKind::Rtt)
            return verifyRtt(spec, snapshot, t);
        auto r = probeResult(spec, node.kind, "Unavailable probe contract");
        finishProbe(r, ProbeOutcome::Unsupported, "This probe kind has no active provider.");
        return r;
    };
    Result<DiagnosticRun> measured = Result<DiagnosticRun>::failure(
        {ErrorCode::Internal, "No diagnostic provider selected.", false, "diagnostic_runner"});
    if (service && !changed && request.alive->load())
        measured = verifyServicePaths(*service, snapshot, spec, task);
    else if (request.assertion && !request.assertion->enabled) {
        DiagnosticRun run;
        run.context = spec.context;
        run.startedAt = QDateTime::currentDateTimeUtc();
        auto r = probeResult(spec, spec.kind, "Disabled user assertion");
        r.evidence.kind = EvidenceKind::Inferred;
        finishProbe(r, ProbeOutcome::Skipped, "Assertion disabled; no active probe sent.");
        run.results = {r};
        run.completedAt = r.completedAt;
        measured = Result<DiagnosticRun>::success(run);
    } else
        measured = executeVerificationGraph(spec, networkVerificationGraph(spec), callback, task);
    if (!measured)
        return measured;
    auto run = measured.value();
    run.metadata = {{"contextMode", request.recognizedContext && !changed ? "recognized workspace"
                                                                          : "manual diagnostic snapshot"},
                    {"recognizedNetworkChanged", changed},
                    {"contextRevoked", !request.alive->load()},
                    {"request", spec.publicJson()},
                    {"historyRequested", request.saveHistory},
                    {"udpPayloadStored", false}};
    if (request.assertion) {
        auto evaluation = evaluateAssertion(*request.assertion, run);
        run.assertionResults << evaluation.toJson(*request.assertion);
    }
    valid = run.validate();
    if (!valid)
        return Result<DiagnosticRun>::failure(valid.error());
    if (request.saveHistory) {
        SqliteStore db;
        auto opened = db.open(request.databasePath);
        if (!opened)
            return Result<DiagnosticRun>::failure(opened.error());
        QSqlQuery version(db.database());
        if (!version.exec("PRAGMA user_version") || !version.next() ||
            version.value(0).toInt() != Schema::Version)
            return Result<DiagnosticRun>::failure(
                {ErrorCode::Conflict, "Diagnostic history schema changed; reopen the application.", false,
                 "diagnostic_runner"});
        auto saved = DiagnosticStore(db).save(run);
        if (!saved)
            return Result<DiagnosticRun>::failure(saved.error());
    }
    return Result<DiagnosticRun>::success(run);
}
} // namespace netraxis
