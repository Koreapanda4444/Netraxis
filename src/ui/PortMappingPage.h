#pragma once
#include "routers/RouterCoordinator.h"
#include "routers/PortMapping.h"
#include <QWidget>
class QComboBox;
class QTableWidget;
class QLabel;
class QCheckBox;
class QSpinBox;
namespace netraxis {
class PortMappingPage final : public QWidget {
    Q_OBJECT
  public:
    explicit PortMappingPage(RouterCoordinator &, QWidget *parent = nullptr,
                             std::shared_ptr<IGatewayDatagrams> udp = {},
                             std::shared_ptr<IRouterHttpClient> http = {});
    ~PortMappingPage() override;
    void setRouter(const QUuid &);

  private:
    void run(int action, bool automatic = false);
    void render();
    void reset();
    RouterCoordinator &coordinator_;
    std::shared_ptr<IGatewayDatagrams> udp_;
    std::shared_ptr<IRouterHttpClient> http_;
    std::shared_ptr<IPortMappingProvider> provider_;
    QUuid router_, operation_;
    quint64 job_ = 0;
    QString key_, message_;
    int action_ = 0;
    MappingInventory inventory_;
    QVector<MappingLease> leases_;
    QUuid activeOwner_;
    QComboBox *protocol_, *transport_;
    QSpinBox *internal_, *external_, *lifetime_;
    QTableWidget *entries_;
    QLabel *status_;
    QCheckBox *refresh_;
    QTimer timer_;
};
} // namespace netraxis
