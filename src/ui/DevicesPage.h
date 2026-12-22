#pragma once
#include "lan/LanController.h"
#include <QWidget>
class QTableWidget;
class QLineEdit;
class QComboBox;
class QSpinBox;
class QCheckBox;
class QLabel;
class QPlainTextEdit;
class QPushButton;
namespace netraxis {
class DevicesPage final : public QWidget {
    Q_OBJECT
  public:
    explicit DevicesPage(LanController &controller, QWidget *parent = nullptr);
    void reload();

  private:
    void selected();
    void filter();
    QUuid selectedId() const;
    LanController &controller_;
    QUuid preferencesDevice_;
    bool preferencesDirty_ = false;
    QVector<LanScope> scopes_;
    QComboBox *scope_, *category_, *statusFilter_, *echoAddress_;
    QSpinBox *interval_, *limit_;
    QCheckBox *consent_, *favorite_, *favoritesOnly_;
    QLineEdit *search_, *alias_;
    QTableWidget *devices_, *wifi_, *dhcp_;
    QPlainTextEdit *details_;
    QLabel *message_, *wifiState_, *dhcpState_;
    QPushButton *echo_;
};
} // namespace netraxis
