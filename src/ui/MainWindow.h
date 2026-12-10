#pragma once
#include <QMainWindow>
#include "core/TaskManager.h"
#include "core/Settings.h"
class QLabel;class QStackedWidget;
namespace netraxis {
class MainWindow final:public QMainWindow {
    Q_OBJECT
public:
    MainWindow(TaskManager &tasks,SettingsStore &store,RuntimeSettings &settings);
    void showError(const Error &error);
signals:
    void settingsChanged();
protected:
    void closeEvent(QCloseEvent *event)override;
private:
    QWidget *overview();QWidget *diagnostics();QWidget *settingsPage();
    TaskManager &tasks_;SettingsStore &store_;RuntimeSettings &settings_;
    QLabel *diagnosticResult_=nullptr;quint64 diagnosticTask_=0;
};
}
