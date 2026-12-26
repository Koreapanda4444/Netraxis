#pragma once
#include "core/Settings.h"
#include "core/TaskManager.h"
#include <QTimer>
#include <QWidget>
class QLabel;
class QPushButton;
namespace netraxis {
class StorageControls final : public QWidget {
    Q_OBJECT
  public:
    StorageControls(TaskManager &tasks, RuntimeSettings &settings, QWidget *parent = nullptr);
    void setDatabasePath(const QString &path);
    void cleanNow();
    void setNetworkChangeActive(bool);
  signals:
    void busyChanged(bool busy);
    void dataChanged();
    void dataDeleted();

  private:
    void run(bool clear);
    TaskManager &tasks_;
    RuntimeSettings &settings_;
    QString path_;
    quint64 task_ = 0;
    bool deleting_ = false, networkChangeActive_ = false;
    QTimer timer_;
    QLabel *message_;
    QPushButton *clean_, *clear_;
};
} // namespace netraxis
