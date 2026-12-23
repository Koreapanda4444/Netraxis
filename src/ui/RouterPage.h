#pragma once
#include "routers/RouterCoordinator.h"
#include "RouterControls.h"
#include "PortMappingPage.h"
#include "RouterDataPage.h"
#include "routers/RouterAuthentication.h"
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
    void editProfile(bool create);
    void login();
    QUuid selectedId() const;
    RouterCoordinator &coordinator_;
    RouterAuthentication authentication_;
    QLabel *session_, *gateway_;
    QTableWidget *routers_, *capabilities_;
    QComboBox *adapters_;
    QLabel *message_, *identity_, *health_;
    RouterControls *controls_;
    PortMappingPage *mappings_;
    RouterDataPage *data_;
    QString shownReport_;
};
} // namespace netraxis
