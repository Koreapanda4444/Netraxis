#pragma once
#include "platform/base/PlatformCoordinator.h"
#include "platform/base/SystemNetworkEvents.h"
#include <QTimer>
#include <QWidget>
class QLabel;
class QTableWidget;
class QPushButton;
namespace netraxis {
class StatusSurface;
class PlatformStatusPage final : public QWidget {
    Q_OBJECT
  public:
    PlatformStatusPage(TaskManager &tasks, int timeoutMs, QWidget *parent = nullptr,
                       std::shared_ptr<INetworkPlatform> platform = {});
    ~PlatformStatusPage() override;
    void setTimeout(int timeoutMs);
    void refresh();

  signals:
    void snapshotAvailable(netraxis::PlatformSnapshot snapshot);
    void observationsInvalidated(QString reason);

  private:
    void display(const PlatformSnapshot &snapshot);
    void capabilities(CapabilityReport report);
    void freshness();
    std::shared_ptr<INetworkPlatform> platform_;
    PlatformCoordinator *coordinator_ = nullptr;
    SystemNetworkEvents events_;
    QTimer debounce_, freshnessTimer_;
    std::optional<PlatformSnapshot> snapshot_;
    QLabel *provider_, *permissions_, *freshness_;
    StatusSurface *status_;
    QPushButton *refresh_, *cancel_;
    QTableWidget *capabilities_, *interfaces_;
    QHash<QString, QTableWidget *> detailTables_;
    QHash<QString, QLabel *> detailStates_;
    int timeoutMs_;
    bool refreshing_ = false, refreshPending_ = false, refreshFailed_ = false;
};
} // namespace netraxis
