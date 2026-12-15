#pragma once
#include "workspaces/WorkspaceSession.h"
#include <QWidget>
class QTableWidget;
class QLabel;
class QPushButton;
namespace netraxis {
class WorkspacePage final : public QWidget {
    Q_OBJECT
  public:
    explicit WorkspacePage(QWidget *parent = nullptr);
    void setRepository(CoreRepository *repository);
    void setSession(WorkspaceSession *session);
    void reload();
  signals:
    void refreshRequested();

  private:
    void edit(bool create);
    void details();
    void renderSession();
    void report(const Status &status);
    void linkProfile(bool router);
    void registerProfile(bool router);
    const NetworkWorkspace *selected() const;
    CoreRepository *repository_ = nullptr;
    WorkspaceSession *session_ = nullptr;
    QTableWidget *table_, *currentNetworks_, *candidates_, *networks_, *links_, *history_;
    QLabel *current_, *detailState_;
    QPushButton *select_, *remember_;
    QVector<NetworkWorkspace> records_;
    QVector<NetworkFingerprint> remembered_;
};
} // namespace netraxis
