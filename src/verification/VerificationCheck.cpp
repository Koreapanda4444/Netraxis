#include "VerificationCheck.h"
#include "DnsProbe.h"
#include "RttProbe.h"
#include "SocketProbes.h"
#include <QTcpServer>
#include <QUdpSocket>
#include <QNetworkDatagram>
namespace netraxis {
QJsonObject verificationSelfCheck() {
    QJsonObject checks;
    bool failed = false, unavailable = false;
    auto check = [&](const QString &name, bool ok) {
        checks.insert(name, ok ? "passed" : "failed");
        failed |= !ok;
    };
    auto question = buildDnsQuestion("example.test", false, 0x1234);
    if (question) {
        auto reply = question.value().packet;
        reply[2] = char(0x81);
        reply[3] = char(0x80);
        reply[7] = char(1);
        reply += QByteArray::fromHex("c00c000100010000001e0004c0000201");
        auto decoded = decodeDnsResponse(question.value(), reply);
        check("dnsParser", decoded && decoded.value().addresses == QStringList{"192.0.2.1"});
    } else
        check("dnsParser", false);
    auto stats = rttStatistics({{ProbeOutcome::Passed, 10.0, {}},
                                {ProbeOutcome::Inconclusive, {}, {}},
                                {ProbeOutcome::Passed, 30.0, {}}});
    check("rttStatistics", stats && stats.value().value("meanMs").toDouble() == 20 &&
                               stats.value().value("jitterMs").toDouble() == 20);
    check("tcpErrorClassification",
          socketErrorOutcome(QAbstractSocket::ConnectionRefusedError) == ProbeOutcome::Failed &&
              socketErrorOutcome(QAbstractSocket::SocketTimeoutError) == ProbeOutcome::Inconclusive);
    TaskContext task(std::make_shared<std::atomic_bool>(false), QDeadlineTimer(10000));
    ProbeSpec spec;
    spec.context = {QUuid::createUuid(), QByteArray(64, 'a'), 1, true};
    spec.target = spec.sourceAddress = "127.0.0.1";
    spec.timeoutMs = 1000;
    QTcpServer server;
    if (server.listen(QHostAddress::LocalHost, 0)) {
        spec.port = server.serverPort();
        auto connected = verifyTcp(spec, task);
        check("tcpLoopbackConnect", connected.outcome == ProbeOutcome::Passed);
        server.close();
        auto refused = verifyTcp(spec, task);
        if (refused.outcome == ProbeOutcome::Failed)
            check("tcpLoopbackRefused", refused.metrics.value("disposition") == "refused");
        else {
            checks.insert("tcpLoopbackRefused", "unavailable; refusal was not observed");
            unavailable = true;
        }
    } else {
        checks.insert("tcpLoopback", "unavailable; listener bind denied");
        unavailable = true;
    }
    QUdpSocket sink;
    if (sink.bind(QHostAddress(QHostAddress::LocalHost), quint16(0))) {
        spec.kind = ProbeKind::Udp;
        spec.port = sink.localPort();
        spec.timeoutMs = 200;
        spec.udpPayload = "Netraxis";
        auto silent = verifyUdp(spec, task);
        check("udpSilence", silent.outcome == ProbeOutcome::Inconclusive);
        while (sink.hasPendingDatagrams())
            sink.receiveDatagram();
        QObject::connect(&sink, &QUdpSocket::readyRead, &sink, [&] {
            if (!sink.hasPendingDatagrams())
                return;
            auto packet = sink.receiveDatagram();
            sink.writeDatagram("ack", packet.senderAddress(), packet.senderPort());
        });
        auto response = verifyUdp(spec, task);
        check("udpExactPeerReply", response.outcome == ProbeOutcome::Passed &&
                                       response.metrics.value("receivedBytes").toInt() == 3);
    } else {
        checks.insert("udpLoopback", "unavailable; datagram bind denied");
        unavailable = true;
    }
    return {{"status", failed        ? "failed"
                       : unavailable ? "unavailable"
                                     : "observed"},
            {"syntheticOnly", true},
            {"loopbackOnly", true},
            {"externalNetworkRequests", false},
            {"configurationWrites", false},
            {"checks", checks}};
}
} // namespace netraxis
