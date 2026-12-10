#include "Lifecycle.h"
#include "core/Paths.h"
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QLocalSocket>
#include <QStandardPaths>
namespace netraxis {
Lifecycle::Start Lifecycle::start() {
    const auto location = dataDirectory();
    if (!location) {
        error_ = location.error().message;
        return Start::Failed;
    }
    const auto directory = location.value();
    const auto channel =
        "netraxis-" +
        QString::fromLatin1(
            QCryptographicHash::hash(directory.toUtf8(), QCryptographicHash::Sha256).toHex().left(24));
    lock_ = std::make_unique<QLockFile>(directory + "/instance.lock");
    if (!lock_->tryLock(0)) {
        QLocalSocket socket;
        socket.connectToServer(channel);
        if (socket.waitForConnected(500)) {
            socket.write("activate\n");
            socket.waitForBytesWritten(500);
            return Start::Activated;
        }
        error_ = "Netraxis is already running; its activation channel is unavailable.";
        return Start::Blocked;
    }
    primary_ = true;
    server_.setSocketOptions(QLocalServer::UserAccessOption);
    QLocalServer::removeServer(channel);
    if (!server_.listen(channel)) {
        error_ = "Window activation is unavailable. Duplicate instances remain blocked.";
        return Start::Primary;
    }
    connect(&server_, &QLocalServer::newConnection, this, [this] {
        while (auto *socket = server_.nextPendingConnection()) {
            socket->setReadBufferSize(32);
            connect(socket, &QLocalSocket::readyRead, socket, [this, socket] {
                if (socket->readLine(32) == "activate\n")
                    emit activationRequested();
                socket->disconnectFromServer();
            });
            connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
        }
    });
    return Start::Primary;
}
void Lifecycle::stop() {
    if (primary_) {
        server_.close();
        lock_->unlock();
        primary_ = false;
    }
}
} // namespace netraxis
