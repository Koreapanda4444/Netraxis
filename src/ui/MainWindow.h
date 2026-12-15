#pragma once
#include "core/Settings.h"
#include "core/TaskManager.h"
#include <QMainWindow>
class QLabel;
class QStackedWidget;
namespace netraxis {
class CoreRepository;
class WorkspacePage;
class WorkspaceSession;
class StorageControls;
class MainWindow final : public QMainWindow {
    Q_OBJECT
  public:
    MainWindow(TaskManager &tasks, SettingsStore &store, RuntimeSettings &settings);
    void setDatabasePath(const QString &path);
    void setRepository(CoreRepository *repository);
    void showError(const Error &error);
  signals:
    void settingsChanged();
    void dataDeleted();

  protected:
    void closeEvent(QCloseEvent *event) override;

  private:
    QWidget *overview();
    QWidget *diagnostics();
    QWidget *settingsPage();
    TaskManager &tasks_;
    SettingsStore &store_;
    RuntimeSettings &settings_;
    StorageControls *storage_ = nullptr;
    WorkspaceSession *workspaceSession_ = nullptr;
    WorkspacePage *workspaces_ = nullptr;
    QLabel *diagnosticResult_ = nullptr;
    quint64 diagnosticTask_ = 0;
};
} // namespace netraxis
