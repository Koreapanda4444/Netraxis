#pragma once
#include "routers/RouterCoordinator.h"
#include "routers/OpenWrtChanges.h"
#include <QWidget>
class QComboBox;
class QTreeWidget;
class QLabel;
namespace netraxis {
class RouterDataPage final : public QWidget {
    Q_OBJECT
  public:
    explicit RouterDataPage(RouterCoordinator &, QWidget *parent = nullptr);
    ~RouterDataPage() override;
    void setRouter(const QUuid &);
    void preview(const RouterSettingSchema &, const QJsonObject &);

  private:
    void refresh();
    void clear();
    void apply(const OpenWrtChangePlan &);
    void recovery();
    void completed(quint64, const TaskResult &);
    RouterCoordinator &coordinator_;
    QUuid router_;
    quint64 job_ = 0;
    QString key_, resource_;
    int mode_ = 0;
    QUuid operation_;
    QComboBox *resourceChoice_;
    QTreeWidget *data_;
    QLabel *status_;
};
} // namespace netraxis
