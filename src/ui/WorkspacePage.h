#pragma once
#include "storage/CoreRepository.h"
#include <QWidget>
class QTableWidget;
namespace netraxis {
class WorkspacePage final : public QWidget {
    Q_OBJECT
  public:
    explicit WorkspacePage(QWidget *parent = nullptr);
    void setRepository(CoreRepository *repository);
    void reload();

  private:
    CoreRepository *repository_ = nullptr;
    QTableWidget *table_;
    QVector<NetworkWorkspace> records_;
};
} // namespace netraxis
