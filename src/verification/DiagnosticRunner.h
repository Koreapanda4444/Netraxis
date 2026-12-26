#pragma once
#include "DiagnosticStore.h"
#include "NetworkAssertion.h"
#include "VerificationGraph.h"
namespace netraxis {
struct DiagnosticRequest {
    ProbeSpec spec;
    QString databasePath;
    bool saveHistory = false, recognizedContext = false;
    QUuid serviceId;
    std::optional<NetworkAssertion> assertion;
    std::shared_ptr<std::atomic_bool> alive;
};
QByteArray diagnosticNetworkSignature(const PlatformSnapshot &);
Result<DiagnosticRun> runDiagnostics(const DiagnosticRequest &, const TaskContext &);
} // namespace netraxis
