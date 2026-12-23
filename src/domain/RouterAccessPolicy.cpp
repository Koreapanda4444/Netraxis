#include "RouterAccessPolicy.h"
#include <QSslCertificate>
namespace netraxis {
namespace {
Error invalid() { return {ErrorCode::InvalidInput, "Invalid router TLS trust policy.", false, "router_tls"}; }
} // namespace
Status RouterAccessPolicy::validate() const {
    if (timeoutMs < 100 || timeoutMs > 10000 || customCaPem.size() > 65536 ||
        customCaPem.contains("PRIVATE KEY") ||
        (!pinnedCertificateSha256.isEmpty() &&
         (pinnedCertificateSha256.size() != 64 ||
          QByteArray::fromHex(pinnedCertificateSha256).toHex() != pinnedCertificateSha256)))
        return Status::failure(invalid());
    if (!customCaPem.isEmpty()) {
        const auto certificates = QSslCertificate::fromData(customCaPem, QSsl::Pem);
        if (certificates.isEmpty() || certificates.size() > 16)
            return Status::failure(invalid());
        for (const auto &certificate : certificates)
            if (certificate.isNull())
                return Status::failure(invalid());
    }
    return success();
}
QJsonObject RouterAccessPolicy::toJson() const {
    return {{"version", 1},
            {"allow_http_credentials", allowHttpCredentials},
            {"certificate_pin", QString::fromLatin1(pinnedCertificateSha256)},
            {"custom_ca_pem", QString::fromLatin1(customCaPem)},
            {"timeout_ms", timeoutMs}};
}
Result<RouterAccessPolicy> RouterAccessPolicy::fromJson(const QJsonObject &json) {
    if (json.value("version").toInt(-1) != 1 || !json.value("allow_http_credentials").isBool() ||
        !json.value("certificate_pin").isString() || !json.value("custom_ca_pem").isString() ||
        !json.value("timeout_ms").isDouble() ||
        json.value("timeout_ms").toDouble() != json.value("timeout_ms").toInt(-1))
        return Result<RouterAccessPolicy>::failure(invalid());
    RouterAccessPolicy value{
        json.value("allow_http_credentials").toBool(), json.value("certificate_pin").toString().toLatin1(),
        json.value("custom_ca_pem").toString().toLatin1(), json.value("timeout_ms").toInt()};
    auto valid = value.validate();
    return valid ? Result<RouterAccessPolicy>::success(value)
                 : Result<RouterAccessPolicy>::failure(valid.error());
}
} // namespace netraxis
