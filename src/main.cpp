#include <QApplication>
#include "ui/MainWindow.h"
#include "app/Lifecycle.h"
#include <QMessageBox>
#include <QStatusBar>
int main(int argc,char **argv){
    QApplication app(argc,argv);
    QCoreApplication::setOrganizationName("Netraxis");QCoreApplication::setApplicationName("Netraxis");QCoreApplication::setApplicationVersion("0.1.0");
    netraxis::Lifecycle lifecycle;const auto started=lifecycle.start();
    if(started==netraxis::Lifecycle::Start::Activated)return 0;
    if(started!=netraxis::Lifecycle::Start::Primary){QMessageBox::warning(nullptr,"Netraxis",lifecycle.error());return 2;}
    netraxis::MainWindow window;
    QObject::connect(&lifecycle,&netraxis::Lifecycle::activationRequested,&window,[&]{window.showNormal();window.raise();window.activateWindow();});
    QObject::connect(&app,&QCoreApplication::aboutToQuit,&lifecycle,&netraxis::Lifecycle::stop);
    if(!lifecycle.error().isEmpty())window.statusBar()->showMessage(lifecycle.error());
    window.show();return app.exec();
}
