#pragma once
#include "routers/RouterCoordinator.h"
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

  private:
    void refresh();
    void clear();
    RouterCoordinator &coordinator_;
    QUuid router_;
    quint64 job_ = 0;
    QString key_, resource_;
    QComboBox *resourceChoice_;
    QTreeWidget *data_;
    QLabel *status_;
};
} // namespace netraxis
