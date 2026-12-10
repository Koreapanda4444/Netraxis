#include "MainWindow.h"
#include "platform/SystemInfo.h"
#include <QLabel>
namespace netraxis {
MainWindow::MainWindow(){
    setWindowTitle("Netraxis");resize(1060,720);setMinimumSize(700,480);
    auto *label=new QLabel("Netraxis\n"+SystemInfo::current().os,this);label->setTextFormat(Qt::PlainText);label->setAlignment(Qt::AlignCenter);setCentralWidget(label);
}
}
