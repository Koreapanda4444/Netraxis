#include "AdapterRegistry.h"
#include "RouterProbe.h"
#include "OpenWrtAdapter.h"
#include "IpTimeSupport.h"
#include <QCoreApplication>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLibrary>
#include <QPluginLoader>
#include <algorithm>
namespace netraxis {
namespace {
class ManualAdapter final : public IRouterAdapter, public IRouterAuthenticationContract {
  public:
    Status authenticationSupport(const RouterCall &) const override {
        return Status::failure({ErrorCode::Unsupported,
                                "The manual endpoint adapter does not provide authentication.", false,
                                "router_auth_unsupported"});
    }
    AdapterDescriptor descriptor() const override {
        return {"manual", "Configured HTTP endpoint", "1.0.0", {"http", "https"}, -100};
    }
    Result<RouterProbeReport> probe(const RouterCall &call, const TaskContext &task) override {
        auto valid = validateRouterCall(call);
        if (!valid)
            return Result<RouterProbeReport>::failure(valid.error());
        auto observed = observeConfiguredEndpoint(call, task);
        if (!observed)
            return Result<RouterProbeReport>::failure(observed.error());
        RouterProbeReport report;
        report.identity.protocol = observed.value().protocol;
        report.checkedAt = observed.value().checkedAt;
        report.httpStatus = observed.value().httpStatus;
        report.peerCertificateSha256 = observed.value().peerCertificateSha256;
        report.revision = "manual-http-v1";
        report.transportDetail = "The exact configured endpoint returned HTTP " +
                                 QString::number(report.httpStatus) +
                                 ". Manufacturer, API support and authentication remain unverified.";
        report.capabilities =
            unknownRouterCapabilities("No documented device API has reported this feature.");
        auto &connectivity = report.capabilities[0];
        connectivity.state = {
            Availability::ReadOnly, Verification::Healthy,
            "An HTTP response was observed; this does not verify router identity or management permissions."};
        connectivity.canRead = true;
        connectivity.evidence = Evidence{QUuid::createUuid(),
                                         call.profile.id,
                                         EvidenceKind::Observed,
                                         "Netraxis.ConfiguredEndpoint.HTTP",
                                         "Configured endpoint",
                                         report.checkedAt,
                                         {},
                                         30000,
                                         Availability::ReadOnly,
                                         {}};
        return Result<RouterProbeReport>::success(report);
    }
};
Error invalidPlugin(const QString &reason) {
    return {ErrorCode::InvalidInput, reason, false, "router_plugin"};
}
QString bundledPath() { return QDir(QCoreApplication::applicationDirPath()).filePath("plugins/routers"); }
} // namespace
AdapterRegistry::AdapterRegistry() {
    add(std::make_shared<ManualAdapter>());
    add(std::make_shared<OpenWrtAdapter>());
    add(std::make_shared<IpTimeAdapter>());
}
Status AdapterRegistry::add(std::shared_ptr<IRouterAdapter> adapter) {
    if (!adapter)
        return Status::failure(invalidPlugin("A router adapter instance is required."));
    auto descriptor = adapter->descriptor();
    auto valid = descriptor.validate();
    if (!valid)
        return valid;
    if (adapters_.contains(descriptor.id))
        return Status::failure({ErrorCode::Conflict, "This router adapter identifier is already registered.",
                                false, "router_plugin"});
    if (adapters_.size() >= 64)
        return Status::failure(invalidPlugin("The router adapter registry is full."));
    adapters_.insert(descriptor.id, {std::move(adapter), std::make_shared<std::timed_mutex>()});
    return success();
}
Result<RouterAdapterHandle> AdapterRegistry::find(const QString &id) const {
    auto found = adapters_.constFind(id);
    if (found == adapters_.cend())
        return Result<RouterAdapterHandle>::failure({ErrorCode::Unsupported,
                                                     "The selected router adapter is not installed.", false,
                                                     "router_plugin"});
    return Result<RouterAdapterHandle>::success(found.value());
}
QVector<AdapterDescriptor> AdapterRegistry::candidates(const QString &protocol) const {
    QVector<AdapterDescriptor> result;
    for (const auto &handle : adapters_) {
        auto descriptor = handle.adapter->descriptor();
        if (protocol.isEmpty() || descriptor.protocols.contains(protocol))
            result.push_back(descriptor);
    }
    std::sort(result.begin(), result.end(), [](const auto &a, const auto &b) {
        return a.priority != b.priority ? a.priority > b.priority : a.id < b.id;
    });
    return result;
}
QStringList AdapterRegistry::discoverBundled() {
    QDir dir(bundledPath());
    QStringList issues;
    const auto files = dir.entryInfoList(QDir::Files | QDir::NoSymLinks, QDir::Name);
    for (const auto &file : files) {
        if (!QLibrary::isLibrary(file.fileName()))
            continue;
        auto result = loadTrustedFile(file.absoluteFilePath(), false);
        if (!result)
            issues << file.fileName() + ": " + result.error().message;
    }
    return issues;
}
Status AdapterRegistry::loadTrustedFile(const QString &path, bool userSelected) {
    QFileInfo file(path);
    auto canonical = file.canonicalFilePath();
    if (canonical.isEmpty() || !file.isFile() || !QLibrary::isLibrary(file.fileName()) ||
        file.size() > 64 * 1024 * 1024 ||
        (!userSelected && (file.isSymLink() || QFileInfo(canonical).absolutePath() !=
                                                   QFileInfo(bundledPath()).canonicalFilePath())))
        return Status::failure(
            invalidPlugin("Choose an installed or explicitly trusted native adapter library."));
    auto loader = std::make_shared<QPluginLoader>(canonical);
    const auto metadata = loader->metaData();
    auto manifest = metadata.value("MetaData").toObject();
    if (metadata.value("IID").toString() != NetraxisRouterAdapterIID ||
        QJsonDocument(metadata).toJson(QJsonDocument::Compact).size() > 32768 ||
        manifest.value("api").toInt(-1) != 2 || !manifest.value("api").isDouble() ||
        manifest.value("api").toDouble() != 2 || !manifest.value("id").isString() ||
        !manifest.value("version").isString() || adapters_.contains(manifest.value("id").toString()))
        return Status::failure(
            invalidPlugin("The adapter manifest is incompatible or duplicates an installed identifier."));
    auto *object = loader->instance();
    auto *adapter = qobject_cast<IRouterAdapter *>(object);
    if (!adapter)
        return Status::failure(
            invalidPlugin("The library does not implement the Netraxis router adapter interface."));
    auto descriptor = adapter->descriptor();
    if (descriptor.id != manifest.value("id").toString() ||
        descriptor.version != manifest.value("version").toString())
        return Status::failure(invalidPlugin("The adapter descriptor does not match its manifest."));
    return add(std::shared_ptr<IRouterAdapter>(adapter, [loader](IRouterAdapter *) {}));
}
} // namespace netraxis
