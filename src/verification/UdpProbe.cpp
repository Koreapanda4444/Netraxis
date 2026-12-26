#include "SocketProbes.h"
#include <QUdpSocket>
#include <QNetworkDatagram>
#include <QNetworkProxy>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QTimer>
namespace netraxis {
ProbeResult verifyUdp(const ProbeSpec &s, const TaskContext &t) {
    auto r = probeResult(s, ProbeKind::Udp, "One bounded UDP datagram; exact peer response matching");
    auto valid = s.validate();
    auto target = IpAddress::parse(s.target);
    if (!valid || !target) {
        finishProbe(r, ProbeOutcome::Inconclusive, "Choose one numeric UDP endpoint.",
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
    QUdpSocket socket;
    socket.setProxy(QNetworkProxy::NoProxy);
    QHostAddress local =
        s.sourceAddress.isEmpty()
            ? QHostAddress(target.value().isV4() ? QHostAddress::AnyIPv4 : QHostAddress::AnyIPv6)
            : IpAddress::parse(s.sourceAddress).value().native();
    if (!socket.bind(local, 0)) {
        r.elapsedMs = elapsed.nsecsElapsed() / 1000000.0;
        finishProbe(r, socketErrorOutcome(socket.error()),
                    "UDP source bind failed; no remote datagram was sent.",
                    Error{socket.error() == QAbstractSocket::SocketAccessError ? ErrorCode::PermissionDenied
                                                                               : ErrorCode::Network,
                          "UDP bind failed.", false, "udp_probe"});
        return r;
    }
    QEventLoop loop;
    QTimer timer;
    bool done = false, reply = false;
    int received = 0, unexpected = 0;
    std::optional<Error> error;
    std::optional<QAbstractSocket::SocketError> socketError;
    QObject::connect(&socket, &QUdpSocket::readyRead, &loop, [&] {
        while (socket.hasPendingDatagrams() && !done) {
            if (socket.pendingDatagramSize() > 4096) {
                error = Error{ErrorCode::CorruptData, "UDP response exceeds the supported size.", false,
                              "udp_probe"};
                done = true;
                break;
            }
            auto datagram = socket.receiveDatagram(4096);
            if (datagram.senderAddress() == target.value().native() && datagram.senderPort() == s.port) {
                reply = true;
                received = datagram.data().size();
                done = true;
            } else if (++unexpected >= 16) {
                error =
                    Error{ErrorCode::Network, "Too many unrelated UDP datagrams; the bounded check stopped.",
                          false, "udp_probe"};
                done = true;
            }
        }
        if (done)
            loop.quit();
    });
    QObject::connect(&socket, &QUdpSocket::errorOccurred, &loop, [&](QAbstractSocket::SocketError e) {
        socketError = e;
        done = true;
        loop.quit();
    });
    QObject::connect(&timer, &QTimer::timeout, &loop, [&] {
        auto check = deadline.check();
        if (!check) {
            error = check.error();
            done = true;
            loop.quit();
        }
    });
    timer.start(25);
    auto sent = socket.writeDatagram(s.udpPayload, target.value().native(), s.port);
    if (sent != s.udpPayload.size()) {
        r.elapsedMs = elapsed.nsecsElapsed() / 1000000.0;
        finishProbe(r, socketErrorOutcome(socket.error()), "The single UDP datagram could not be submitted.",
                    Error{ErrorCode::Network, "UDP send failed.", false, "udp_probe"});
        return r;
    }
    if (!done)
        loop.exec();
    timer.stop();
    r.elapsedMs = elapsed.nsecsElapsed() / 1000000.0;
    r.source = s.sourceAddress;
    if (s.sourceAddress.isEmpty())
        r.details
            << "The OS selected the UDP source and route; actual physical-interface path is unverified.";
    r.metrics = {{"datagramsSubmitted", 1},
                 {"payloadBytes", s.udpPayload.size()},
                 {"receivedBytes", received},
                 {"unrelatedDatagrams", unexpected},
                 {"applicationContractVerified", false}};
    if (reply)
        finishProbe(r, ProbeOutcome::Passed,
                    "A UDP datagram from the exact target address and port was received. Application "
                    "semantics and peer authenticity are not verified.");
    else if (socketError)
        finishProbe(r, socketErrorOutcome(*socketError),
                    "UDP socket reported " + socketErrorMeaning(*socketError) +
                        ". This is recorded separately from silent non-response.",
                    Error{*socketError == QAbstractSocket::SocketAccessError ? ErrorCode::PermissionDenied
                                                                             : ErrorCode::Network,
                          "UDP socket error.", false, "udp_probe"});
    else
        finishProbe(r,
                    error && error->code != ErrorCode::Timeout ? probeErrorOutcome(*error)
                                                               : ProbeOutcome::Inconclusive,
                    "No matching UDP reply was observed. The service may require a protocol-specific "
                    "request, filter packets or remain silent; closed/offline is not established.",
                    error);
    return r;
}
} // namespace netraxis
