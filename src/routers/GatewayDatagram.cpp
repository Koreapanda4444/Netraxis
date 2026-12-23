#include "GatewayDatagram.h"
#include <QUdpSocket>
#include <QNetworkDatagram>
#include <QNetworkInterface>
#include <QElapsedTimer>
namespace netraxis {
Result<QVector<GatewayDatagram>> NativeGatewayDatagrams::exchange(const GatewayObservation &target,
                                                                  quint16 port, const QByteArray &request,
                                                                  bool multicast, const TaskContext &task) {
    auto valid = target.validate();
    if (!valid)
        return Result<QVector<GatewayDatagram>>::failure(valid.error());
    if (request.isEmpty() || request.size() > 2048 || port != (multicast ? 1900 : 5351) ||
        (multicast && !target.source.isV4()))
        return Result<QVector<GatewayDatagram>>::failure(
            {ErrorCode::Unsupported, "Unsupported gateway datagram scope or payload.", false, "gateway_udp"});
    auto ready = task.check();
    if (!ready)
        return Result<QVector<GatewayDatagram>>::failure(ready.error());
    QUdpSocket socket;
    if (!socket.bind(target.source.native(), 0))
        return Result<QVector<GatewayDatagram>>::failure(
            {ErrorCode::Network, "Could not bind the observed local gateway interface.", false,
             "gateway_udp"});
    if (multicast) {
        socket.setSocketOption(QAbstractSocket::MulticastTtlOption, 1);
        QNetworkInterface nic;
        for (const auto &candidate : QNetworkInterface::allInterfaces())
            for (const auto &address : candidate.addressEntries())
                if (address.ip() == target.source.native())
                    nic = candidate;
        if (!nic.isValid())
            return Result<QVector<GatewayDatagram>>::failure(
                {ErrorCode::Conflict, "The authorized interface is no longer available.", false,
                 "gateway_udp"});
        socket.setMulticastInterface(nic);
    }
    const QHostAddress destination = multicast ? QHostAddress("239.255.255.250") : target.gateway.native();
    if (socket.writeDatagram(request, destination, port) != request.size())
        return Result<QVector<GatewayDatagram>>::failure(
            {ErrorCode::Network, "The gateway request could not be sent.", false, "gateway_udp"});
    QElapsedTimer elapsed;
    elapsed.start();
    QVector<GatewayDatagram> replies;
    int examined = 0;
    while (elapsed.elapsed() < (multicast ? 1500 : 2000) && examined < 64) {
        ready = task.check();
        if (!ready)
            return Result<QVector<GatewayDatagram>>::failure(ready.error());
        if (!socket.hasPendingDatagrams()) {
            socket.waitForReadyRead(25);
            continue;
        }
        ++examined;
        auto datagram = socket.receiveDatagram(8192);
        if (!datagram.isValid() || datagram.data().size() >= 8192 ||
            datagram.senderAddress() != target.gateway.native() ||
            (!multicast && datagram.senderPort() != port))
            continue;
        replies.push_back({datagram.data(), datagram.senderAddress(), quint16(datagram.senderPort())});
        if (!multicast || replies.size() >= 16)
            break;
    }
    if (replies.isEmpty())
        return Result<QVector<GatewayDatagram>>::failure(
            {ErrorCode::Timeout,
             "The selected gateway did not return a matching response. Protocol support remains unverified.",
             true, "gateway_udp"});
    return Result<QVector<GatewayDatagram>>::success(replies);
}
} // namespace netraxis
