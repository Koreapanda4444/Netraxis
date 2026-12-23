#include "IpTimeSupport.h"
namespace netraxis {
namespace {
bool label(const QString &value) {
    if (value.isEmpty() || value.size() > 128)
        return false;
    for (const auto &c : value)
        if (c.isNull() || c.category() == QChar::Other_Control)
            return false;
    return value.trimmed() == value;
}
IpTimeSupportDecision unsupported(const QString &model = {}, const QString &firmware = {}) {
    return {
        {Availability::Unsupported, Verification::Unverified, IpTimeSupportCatalog::unavailable().message},
        model,
        firmware,
        {},
        "No model/firmware API documentation or owner-device test evidence was supplied.",
        {}};
}
} // namespace
QString ipTimeFeatureName(IpTimeFeature feature) {
    switch (feature) {
    case IpTimeFeature::Authentication:
        return "Authentication / session";
    case IpTimeFeature::WanLan:
        return "WAN / LAN / device state";
    case IpTimeFeature::DhcpLeases:
        return "DHCP / leases";
    case IpTimeFeature::MappingInventory:
        return "Port mapping inventory";
    case IpTimeFeature::MappingChanges:
        return "Port mapping changes";
    }
    return "Unknown";
}
Status IpTimeModelHint::validate() const {
    return label(model) && label(firmware)
               ? success()
               : Status::failure({ErrorCode::InvalidInput,
                                  "Supply bounded model and firmware labels without control characters.",
                                  false, "iptime_model"});
}
Status IpTimeFingerprint::validate() const {
    if (routerId.isNull() || !IpTimeModelHint{model, firmware}.validate() || !label(apiRevision) ||
        !evidence.validate() || evidence.subjectId != routerId ||
        evidence.kind != EvidenceKind::DeviceReported || evidence.freshness() != Freshness::Fresh)
        return Status::failure({ErrorCode::InvalidInput,
                                "ipTIME identity requires fresh device-reported model, exact firmware and "
                                "API revision from a validated provider.",
                                false, "iptime_model"});
    return success();
}
Status IpTimeModelContract::validate() const {
    if (!IpTimeModelHint{model, firmware}.validate() || !label(apiRevision) || !documentation.isValid() ||
        documentation.scheme() != "https" || documentation.host().isEmpty() ||
        !documentation.userInfo().isEmpty() || !documentation.fragment().isEmpty() ||
        documentation.toEncoded().size() > 2048 || !testedAt.isValid() ||
        testedAt > QDateTime::currentDateTimeUtc() || evidenceDigest.size() != 64 ||
        QByteArray::fromHex(evidenceDigest).toHex() != evidenceDigest || features.isEmpty())
        return Status::failure({ErrorCode::InvalidInput,
                                "A model contract requires an exact firmware/API revision, documentation and "
                                "dated test evidence. No contract is inferred from a model name.",
                                false, "iptime_contract"});
    for (auto feature : features)
        if (int(feature) < 0 || int(feature) > int(IpTimeFeature::MappingChanges))
            return Status::failure(
                {ErrorCode::InvalidInput, "Unknown ipTIME feature.", false, "iptime_contract"});
    if (!features.contains(IpTimeFeature::Authentication) ||
        (features.contains(IpTimeFeature::MappingChanges) &&
         !features.contains(IpTimeFeature::MappingInventory)))
        return Status::failure(
            {ErrorCode::InvalidInput,
             "Writable model contracts require verified authentication and inventory readback.", false,
             "iptime_contract"});
    return success();
}
const QVector<IpTimeModelContract> &IpTimeSupportCatalog::verifiedContracts() {
    // Deliberately empty. New built-in packs require reviewed API and device evidence plus an implementation.
    static const QVector<IpTimeModelContract> contracts;
    return contracts;
}
IpTimeSupportDecision IpTimeSupportCatalog::lookup(const IpTimeModelHint &hint) const {
    if (!hint.validate())
        return unsupported();
    auto decision = unsupported(hint.model, hint.firmware);
    decision.proof += " Operator-entered labels do not enable authentication, reads or writes.";
    return decision;
}
IpTimeSupportDecision IpTimeSupportCatalog::identify(const IpTimeFingerprint &fingerprint) const {
    if (!fingerprint.validate())
        return unsupported();
    // Matching a future fingerprint alone cannot execute an API. No verified provider is bundled.
    return unsupported(fingerprint.model, fingerprint.firmware);
}
Error IpTimeSupportCatalog::unavailable() {
    return {ErrorCode::Unsupported,
            "ipTIME is unsupported: no verified model/firmware management API pack is bundled. Credentials "
            "are not read or sent, and vendor endpoint guessing or scraping is not used.",
            false, "iptime_unverified"};
}
AdapterDescriptor IpTimeAdapter::descriptor() const {
    return {"iptime", "ipTIME · unverified models unsupported", "1.0.0", {"https", "http"}, 0};
}
Result<RouterIdentity> IpTimeAdapter::identity(const RouterCall &, const TaskContext &) {
    return Result<RouterIdentity>::failure(IpTimeSupportCatalog::unavailable());
}
Result<RouterSession> IpTimeAdapter::authenticate(const RouterCall &, const SecretValue &,
                                                  const TaskContext &) {
    return Result<RouterSession>::failure(IpTimeSupportCatalog::unavailable());
}
Result<QJsonObject> IpTimeAdapter::read(const RouterCall &, const QString &, const TaskContext &) {
    return Result<QJsonObject>::failure(IpTimeSupportCatalog::unavailable());
}
Result<QVector<QJsonObject>> IpTimeAdapter::list(const RouterCall &, const QString &, const TaskContext &) {
    return Result<QVector<QJsonObject>>::failure(IpTimeSupportCatalog::unavailable());
}
Result<QJsonObject> IpTimeAdapter::write(const RouterCall &, const RouterWriteRequest &,
                                         const TaskContext &) {
    return Result<QJsonObject>::failure(IpTimeSupportCatalog::unavailable());
}
Result<RouterProbeReport> IpTimeAdapter::probe(const RouterCall &call, const TaskContext &task) {
    auto valid = validateRouterCall(call);
    if (!valid)
        return Result<RouterProbeReport>::failure(valid.error());
    auto ready = task.check();
    if (!ready)
        return Result<RouterProbeReport>::failure(ready.error());
    RouterProbeReport report;
    report.checkedAt = QDateTime::currentDateTimeUtc();
    report.identity.protocol = call.profile.endpoint.scheme();
    report.revision = "iptime-no-verified-provider-v1";
    report.transportDetail = "Local support catalog only. No device request was issued; model, firmware, "
                             "endpoint reachability and authentication remain unverified.";
    report.capabilities = unknownRouterCapabilities(IpTimeSupportCatalog::unavailable().message);
    for (auto &capability : report.capabilities) {
        capability.state = {Availability::Unsupported, Verification::Unverified,
                            IpTimeSupportCatalog::unavailable().message};
        capability.limitation = "No firmware-specific validation evidence. Configure a verified model pack "
                                "before enabling this feature.";
    }
    return Result<RouterProbeReport>::success(report);
}
} // namespace netraxis
