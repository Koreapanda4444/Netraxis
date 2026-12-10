#include <QApplication>
#include <QMainWindow>
#include <QLabel>
int main(int argc,char **argv){
    QApplication app(argc,argv);
    QCoreApplication::setOrganizationName("Netraxis");
    QCoreApplication::setApplicationName("Netraxis");
    QMainWindow window;
    window.setWindowTitle("Netraxis");window.resize(1060,720);
    auto *label=new QLabel("Netraxis — Network & Internet Management");
    label->setAlignment(Qt::AlignCenter);window.setCentralWidget(label);window.show();
    return app.exec();
}
