#include "SocketProbes.h"
#include <QTcpSocket>
#include <QNetworkProxy>
#include <QEventLoop>
#include <QElapsedTimer>
#include <QTimer>
namespace netraxis {
ProbeOutcome socketErrorOutcome(QAbstractSocket::SocketError e) {
    return e == QAbstractSocket::ConnectionRefusedError            ? ProbeOutcome::Failed
           : e == QAbstractSocket::SocketAccessError               ? ProbeOutcome::PermissionDenied
           : e == QAbstractSocket::UnsupportedSocketOperationError ? ProbeOutcome::Unsupported
                                                                   : ProbeOutcome::Inconclusive;
}
QString socketErrorMeaning(QAbstractSocket::SocketError e) {
    return e == QAbstractSocket::ConnectionRefusedError            ? "refused"
           : e == QAbstractSocket::SocketAccessError               ? "permission denied"
           : e == QAbstractSocket::SocketTimeoutError              ? "timeout"
           : e == QAbstractSocket::NetworkError                    ? "network error"
           : e == QAbstractSocket::SocketAddressNotAvailableError  ? "source address unavailable"
           : e == QAbstractSocket::UnsupportedSocketOperationError ? "unsupported"
                                                                   : "socket error";
}
ProbeResult verifyTcp(const ProbeSpec &s, const TaskContext &t) {
    auto r = probeResult(s, ProbeKind::Tcp, "Numeric TCP connect; no application payload");
    auto valid = s.validate();
    auto address = IpAddress::parse(s.target);
    if (!valid || !address) {
        finishProbe(r, ProbeOutcome::Inconclusive,
                    "Choose one numeric target, transport port and valid source.",
                    valid ? std::optional<Error>{} : valid.error());
        return r;
    }
    auto deadline = t.bounded(s.timeoutMs);
    auto ready = deadline.check();
    if (!ready) {
        finishProbe(r, probeErrorOutcome(ready.error()), {}, ready.error());
        return r;
    }
    QElapsedTimer elapsed;
    elapsed.start();
    QTcpSocket socket;
    socket.setProxy(QNetworkProxy::NoProxy);
    if (!s.sourceAddress.isEmpty()) {
        auto source = IpAddress::parse(s.sourceAddress);
        if (!source || !socket.bind(source.value().native(), 0)) {
            r.elapsedMs = elapsed.nsecsElapsed() / 1000000.0;
            r.metrics.insert("disposition", "bind failed");
            finishProbe(r, socketErrorOutcome(socket.error()),
                        "Could not bind the selected source; no remote connection was attempted.",
                        Error{socket.error() == QAbstractSocket::SocketAccessError
                                  ? ErrorCode::PermissionDenied
                                  : ErrorCode::Network,
                              "TCP source bind failed.", false, "tcp_probe"});
            return r;
        }
    }
    QEventLoop loop;
    QTimer timer;
    bool connected = false, finished = false;
    std::optional<Error> failure;
    std::optional<QAbstractSocket::SocketError> socketFailure;
    QObject::connect(&socket, &QTcpSocket::connected, &loop, [&] {
        connected = true;
        finished = true;
        loop.quit();
    });
    QObject::connect(&socket, &QTcpSocket::errorOccurred, &loop, [&](QAbstractSocket::SocketError e) {
        socketFailure = e;
        finished = true;
        loop.quit();
    });
    QObject::connect(&timer, &QTimer::timeout, &loop, [&] {
        auto check = deadline.check();
        if (!check) {
            failure = check.error();
            finished = true;
            loop.quit();
        }
    });
    timer.start(25);
    socket.connectToHost(address.value().native(), s.port);
    if (!finished)
        loop.exec();
    timer.stop();
    r.elapsedMs = elapsed.nsecsElapsed() / 1000000.0;
    r.source = socket.localAddress().toString();
    r.metrics = {{"localAddress", socket.localAddress().toString()},
                 {"localPort", socket.localPort()},
                 {"peerAddress", socket.peerAddress().toString()},
                 {"peerPort", s.port},
                 {"applicationDataSent", false}};
    if (connected) {
        r.metrics.insert("disposition", "connected");
        finishProbe(
            r, ProbeOutcome::Passed,
            "TCP handshake completed. TLS, authentication and application readiness were not tested.");
    } else if (failure) {
        r.metrics.insert("disposition", failure->code == ErrorCode::Timeout ? "timeout" : "cancelled");
        finishProbe(r, probeErrorOutcome(*failure),
                    failure->code == ErrorCode::Timeout
                        ? "No TCP connection completed before the deadline. This does not identify "
                          "filtering, routing or endpoint failure."
                        : "TCP probe cancelled.",
                    failure);
    } else {
        auto error = socketFailure.value_or(socket.error());
        r.metrics.insert("disposition", socketErrorMeaning(error));
        finishProbe(r, socketErrorOutcome(error),
                    error == QAbstractSocket::ConnectionRefusedError
                        ? "TCP connection was refused. A listener, host filter or intermediate policy may "
                          "reject the connection."
                        : "TCP connect did not complete; the socket error is recorded separately.",
                    Error{error == QAbstractSocket::SocketAccessError ? ErrorCode::PermissionDenied
                                                                      : ErrorCode::Network,
                          "TCP connect reported " + socketErrorMeaning(error) + ".", false, "tcp_probe"});
    }
    if (!s.sourceAddress.isEmpty())
        r.details << "The source address was bound. Physical-interface path and OS policy routing are not "
                     "independently proven.";
    socket.abort();
    return r;
}
} // namespace netraxis
