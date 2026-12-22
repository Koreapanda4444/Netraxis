#pragma once
#include "RouterAdapter.h"
#include <QMap>
#include <memory>
#include <mutex>
namespace netraxis {
struct RouterAdapterHandle {
    std::shared_ptr<IRouterAdapter> adapter;
    std::shared_ptr<std::timed_mutex> gate;
};
class AdapterRegistry final {
  public:
    AdapterRegistry();
    Status add(std::shared_ptr<IRouterAdapter> adapter);
    Result<RouterAdapterHandle> find(const QString &id) const;
    QVector<AdapterDescriptor> candidates(const QString &protocol = {}) const;
    // Load native code only from the installed application directory or a user-selected trusted file.
    QStringList discoverBundled();
    Status loadTrustedFile(const QString &path, bool userSelected);

  private:
    QMap<QString, RouterAdapterHandle> adapters_;
};
} // namespace netraxis
