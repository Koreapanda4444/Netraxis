#pragma once
#include "routers/RouterCoordinator.h"
#include "RouterControls.h"
#include <QWidget>
class QTableWidget;
class QLabel;
class QComboBox;
namespace netraxis {
class RouterPage final : public QWidget {
    Q_OBJECT
  public:
    explicit RouterPage(RouterCoordinator &coordinator, QWidget *parent = nullptr);
    void reload();

  private:
    void selected();
    QUuid selectedId() const;
    RouterCoordinator &coordinator_;
    QTableWidget *routers_, *capabilities_;
    QComboBox *adapters_;
    QLabel *message_, *identity_, *health_;
    RouterControls *controls_;
    QString shownReport_;
};
} // namespace netraxis
