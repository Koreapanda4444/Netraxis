#pragma once
#include "RouterAdapter.h"
#include <QMap>
namespace netraxis {
struct CapabilityCacheKey {
    QUuid routerId;
    QString adapterId, firmware;
    QByteArray profileRevision, environmentSignature;
    quint64 sessionEpoch = 0;
    QString text() const;
    Status validate() const;
};
CapabilityCacheKey capabilityCacheKey(const RouterCall &call);
class CapabilityCache final {
  public:
    Status put(const CapabilityCacheKey &key, const RouterProbeReport &report, int ttlMs = 30000);
    std::optional<RouterProbeReport> get(const CapabilityCacheKey &key);
    void invalidateRouter(const QUuid &router);
    void invalidateEnvironment(const QByteArray &signature);
    void clear() { entries_.clear(); }

  private:
    struct Entry {
        CapabilityCacheKey key;
        RouterProbeReport report;
        QDeadlineTimer expires;
    };
    QMap<QString, Entry> entries_;
};
} // namespace netraxis
