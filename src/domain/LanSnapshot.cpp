#include "LanSnapshot.h"
#include <QJsonArray>
#include <QSet>
#include <cmath>
namespace netraxis {
namespace {
Status invalid(const QString &message) {
    return Status::failure({ErrorCode::InvalidInput, message, false, "lan_history"});
}
bool signatureValid(const QByteArray &signature) {
    return signature.size() == 64 && QByteArray::fromHex(signature).toHex() == signature;
}
} // namespace
Status EchoSample::validate() const {
    if (int(outcome) < 0 || int(outcome) > int(EchoOutcome::Unreachable) || !measuredAt.isValid() ||
        source.isEmpty() || source.size() > 256 || detail.size() > 2048 ||
        (roundTripMs && (!std::isfinite(*roundTripMs) || *roundTripMs < 0 || *roundTripMs > 2000)) ||
        (outcome == EchoOutcome::Responded) != roundTripMs.has_value())
        return invalid("The echo measurement is inconsistent.");
    return success();
}
Status LanWorkspaceSnapshot::validate() const {
    if (workspaceId.isNull() || interfaceId.isNull() || !signatureValid(environmentSignature) ||
        scopeKey.isEmpty() || scopeKey.size() > 2048 || !capturedAt.isValid() || !recordedAt.isValid() ||
        recordedAt < capturedAt || devices.size() > 1024 ||
        (event != "collected" && event != "context_invalidated" && event != "stopped"))
        return invalid("The LAN workspace snapshot is invalid.");
    QSet<QUuid> ids;
    for (const auto &device : devices) {
        auto valid = device.validate();
        if (!valid)
            return valid;
        if (device.deviceId.isNull() || device.workspaceId != workspaceId ||
            device.interfaceId != interfaceId || device.observedAt > recordedAt ||
            ids.contains(device.deviceId))
            return invalid("The LAN snapshot contains another context's device or duplicate identity.");
        ids.insert(device.deviceId);
    }
    return success();
}
QJsonObject LanWorkspaceSnapshot::toJson() const {
    QJsonArray values;
    for (const auto &device : devices)
        values.append(device.toJson());
    return {{"type", "lan_snapshot"},
            {"version", 1},
            {"workspace", workspaceId.toString(QUuid::WithoutBraces)},
            {"interface", interfaceId.toString(QUuid::WithoutBraces)},
            {"environment", QString::fromLatin1(environmentSignature)},
            {"scope", scopeKey},
            {"event", event},
            {"captured_at", capturedAt.toUTC().toString(Qt::ISODateWithMs)},
            {"recorded_at", recordedAt.toUTC().toString(Qt::ISODateWithMs)},
            {"devices", values}};
}
Status DeviceEchoObservation::validate() const {
    if (workspaceId.isNull() || deviceId.isNull() || !signatureValid(environmentSignature) || !address ||
        address->native().isNull() || address->native().isMulticast() || address->native().isLoopback())
        return invalid("The device reachability observation is invalid.");
    return sample.validate();
}
QJsonObject DeviceEchoObservation::toJson() const {
    QJsonObject value{{"type", "device_echo"},
                      {"version", 1},
                      {"workspace", workspaceId.toString(QUuid::WithoutBraces)},
                      {"device", deviceId.toString(QUuid::WithoutBraces)},
                      {"environment", QString::fromLatin1(environmentSignature)},
                      {"address", address ? address->text() : QString()},
                      {"outcome", int(sample.outcome)},
                      {"measured_at", sample.measuredAt.toUTC().toString(Qt::ISODateWithMs)},
                      {"source", sample.source},
                      {"detail", sample.detail}};
    if (sample.roundTripMs)
        value.insert("round_trip_ms", *sample.roundTripMs);
    return value;
}
} // namespace netraxis
