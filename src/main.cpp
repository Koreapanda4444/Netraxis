#include <QApplication>
#include "core/Logger.h"
#include "core/TaskManager.h"
#include "core/Settings.h"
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
    netraxis::Logger logger;const auto logging=logger.open();
    if(logging)logger.write(netraxis::LogLevel::Info,netraxis::LogEvent::Started);
    QObject::connect(&app,&QCoreApplication::aboutToQuit,&app,[&]{logger.write(netraxis::LogLevel::Info,netraxis::LogEvent::Stopping);});
    netraxis::SettingsStore settingsStore;const auto loaded=settingsStore.load();auto settings=loaded?loaded.value():netraxis::RuntimeSettings{};
    logger.setLevel(settings.logLevel);
    netraxis::TaskManager tasks;tasks.setConcurrency(settings.workerLimit);
    QObject::connect(&app,&QCoreApplication::aboutToQuit,&tasks,&netraxis::TaskManager::shutdown);
    netraxis::MainWindow window;
    if(!logging)window.statusBar()->showMessage(logging.error().message);
    QObject::connect(&lifecycle,&netraxis::Lifecycle::activationRequested,&window,[&]{window.showNormal();window.raise();window.activateWindow();});
    QObject::connect(&app,&QCoreApplication::aboutToQuit,&lifecycle,&netraxis::Lifecycle::stop);
    if(!lifecycle.error().isEmpty())window.statusBar()->showMessage(lifecycle.error());
    if(!settings.geometry.isEmpty())window.restoreGeometry(settings.geometry);
    if(!loaded)window.statusBar()->showMessage(loaded.error().message);
    QObject::connect(&app,&QCoreApplication::aboutToQuit,&app,[&]{if(loaded){settings.geometry=window.saveGeometry();settingsStore.save(settings);}});
    window.show();return app.exec();
}
