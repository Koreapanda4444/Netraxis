#include "Lifecycle.h"
#include <QStandardPaths>
#include <QDir>
#include <QFile>
#include <QLocalSocket>
#include <QCryptographicHash>
namespace netraxis {
Lifecycle::Start Lifecycle::start(){
    const auto directory=QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    if(directory.isEmpty()||!QDir().mkpath(directory)){error_="Cannot create the application data directory.";return Start::Failed;}
    QFile::setPermissions(directory,QFileDevice::ReadOwner|QFileDevice::WriteOwner|QFileDevice::ExeOwner);
    const auto channel="netraxis-"+QString::fromLatin1(QCryptographicHash::hash(directory.toUtf8(),QCryptographicHash::Sha256).toHex().left(24));
    lock_=std::make_unique<QLockFile>(directory+"/instance.lock");
    if(!lock_->tryLock(0)){
        QLocalSocket socket;socket.connectToServer(channel);
        if(socket.waitForConnected(500)){socket.write("activate\n");socket.waitForBytesWritten(500);return Start::Activated;}
        error_="Netraxis is already running; its activation channel is unavailable.";return Start::Blocked;
    }
    primary_=true;server_.setSocketOptions(QLocalServer::UserAccessOption);QLocalServer::removeServer(channel);
    if(!server_.listen(channel)){error_="Window activation is unavailable. Duplicate instances remain blocked.";return Start::Primary;}
    connect(&server_,&QLocalServer::newConnection,this,[this]{
        while(auto *socket=server_.nextPendingConnection()){
            socket->setReadBufferSize(32);
            connect(socket,&QLocalSocket::readyRead,socket,[this,socket]{if(socket->readLine(32)=="activate\n")emit activationRequested();socket->disconnectFromServer();});
            connect(socket,&QLocalSocket::disconnected,socket,&QObject::deleteLater);
        }
    });
    return Start::Primary;
}
void Lifecycle::stop(){if(primary_){server_.close();lock_->unlock();primary_=false;}}
}
