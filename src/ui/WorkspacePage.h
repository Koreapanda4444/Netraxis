#pragma once
#include <QWidget>
#include "storage/CoreRepository.h"
class QTableWidget;
namespace netraxis {class WorkspacePage final:public QWidget {public:explicit WorkspacePage(QWidget *parent=nullptr);void setRepository(CoreRepository *repository);void reload();private:CoreRepository *repository_=nullptr;QTableWidget *table_;QVector<NetworkWorkspace> records_;};}
