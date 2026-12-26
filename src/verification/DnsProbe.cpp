#include "DnsProbe.h"
#include <QElapsedTimer>
#include <QEventLoop>
#include <QHostInfo>
#include <QNetworkDatagram>
#include <QRandomGenerator>
#include <QRegularExpression>
#include <QTimer>
#include <QUdpSocket>
#include <QUrl>
#include <QSet>
#include <cstring>
namespace netraxis {
namespace {
Error invalid() {
    return {ErrorCode::CorruptData, "DNS question or response does not match the bounded query contract.",
            false, "dns_probe"};
}
void appendWord(QByteArray &b, quint16 n) {
    b.append(char(n >> 8));
    b.append(char(n & 255));
}
quint16 word(const QByteArray &b, int p) { return (quint16(quint8(b[p])) << 8) | quint8(b[p + 1]); }
quint32 integer(const QByteArray &b, int p) { return (quint32(word(b, p)) << 16) | word(b, p + 2); }
Result<QString> name(const QByteArray &b, int &position) {
    QStringList parts;
    QSet<int> seen;
    int p = position, consumed = -1, total = 0, jumps = 0;
    while (p < b.size()) {
        int length = quint8(b[p]);
        if ((length & 0xc0) == 0xc0) {
            if (p + 1 >= b.size() || ++jumps > 16 || seen.contains(p))
                return Result<QString>::failure(invalid());
            seen << p;
            if (consumed < 0)
                consumed = p + 2;
            p = ((length & 63) << 8) | quint8(b[p + 1]);
            continue;
        }
        if (length & 0xc0 || length > 63 || p + 1 + length > b.size())
            return Result<QString>::failure(invalid());
        ++p;
        if (length == 0) {
            position = consumed >= 0 ? consumed : p;
            return Result<QString>::success(parts.join('.').toLower());
        }
        total += length + 1;
        if (total > 254)
            return Result<QString>::failure(invalid());
        auto label = b.mid(p, length);
        for (auto ch : label)
            if (quint8(ch) < 33 || quint8(ch) > 126 || ch == '.')
                return Result<QString>::failure(invalid());
        parts << QString::fromLatin1(label);
        p += length;
    }
    return Result<QString>::failure(invalid());
}
ProbeResult systemDns(const ProbeSpec &s, const TaskContext &t) {
    auto r = probeResult(s, ProbeKind::Dns, "OS / Qt system resolver lookup");
    r.source.clear();
    r.details << "The OS chooses the resolver path and source; this lookup is not interface-bound.";
    QElapsedTimer elapsed;
    elapsed.start();
    QHostInfo info;
    bool done = false;
    std::optional<Error> error;
    QEventLoop loop;
    QTimer timer;
    auto deadline = t.bounded(s.timeoutMs);
    int lookup = QHostInfo::lookupHost(s.target, &loop, [&](const QHostInfo &i) {
        info = i;
        done = true;
        loop.quit();
    });
    QObject::connect(&timer, &QTimer::timeout, &loop, [&] {
        auto check = deadline.check();
        if (!check) {
            error = check.error();
            loop.quit();
        }
    });
    timer.start(25);
    if (!done)
        loop.exec();
    timer.stop();
    r.elapsedMs = elapsed.nsecsElapsed() / 1000000.0;
    r.metrics = {{"cache", "unknown; OS, Qt, hosts and upstream caches may apply"},
                 {"resolver", "OS-selected; not attributed to a particular DNS server"},
                 {"outputFamily", s.ipv6 ? "AAAA" : "A"},
                 {"queryFamilies", "OS-managed; may query multiple record families"}};
    if (error) {
        QHostInfo::abortHostLookup(lookup);
        finishProbe(r, probeErrorOutcome(*error), "System resolver did not complete within the bounded task.",
                    error);
        return r;
    }
    QJsonArray answers;
    for (const auto &ip : info.addresses())
        if ((ip.protocol() == QAbstractSocket::IPv6Protocol) == s.ipv6)
            answers << ip.toString();
    r.metrics.insert("addresses", answers);
    if (info.error() != QHostInfo::NoError)
        finishProbe(r, ProbeOutcome::Failed,
                    "System resolver reported an error. The responding server and cache path are unverified.",
                    Error{ErrorCode::Network, "System name resolution failed.", false, "dns_probe"});
    else
        finishProbe(r, answers.isEmpty() ? ProbeOutcome::Inconclusive : ProbeOutcome::Passed,
                    "System resolver result concerns only the requested address family; it may come from a "
                    "cache or hosts file.");
    return r;
}
} // namespace
Result<DnsQuestion> buildDnsQuestion(const QString &input, bool ipv6, quint16 id) {
    auto name = input;
    if (name.endsWith('.'))
        name.chop(1);
    auto ascii = QUrl::toAce(name).toLower();
    if (ascii.isEmpty() || ascii.size() > 253)
        return Result<DnsQuestion>::failure(invalid());
    static const QRegularExpression label("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$");
    DnsQuestion q;
    q.name = QString::fromLatin1(ascii);
    q.id = id;
    q.type = ipv6 ? 28 : 1;
    appendWord(q.packet, id);
    appendWord(q.packet, 0x0100);
    appendWord(q.packet, 1);
    appendWord(q.packet, 0);
    appendWord(q.packet, 0);
    appendWord(q.packet, 0);
    for (const auto &part : ascii.split('.')) {
        if (!label.match(QString::fromLatin1(part)).hasMatch())
            return Result<DnsQuestion>::failure(invalid());
        q.packet.append(char(part.size()));
        q.packet += part;
    }
    q.packet.append(char(0));
    appendWord(q.packet, q.type);
    appendWord(q.packet, 1);
    return Result<DnsQuestion>::success(q);
}
Result<DnsResponse> decodeDnsResponse(const DnsQuestion &q, const QByteArray &b) {
    if (b.size() < 12 || b.size() > 4096 || word(b, 0) != q.id || (word(b, 2) & 0x8000) == 0 ||
        (word(b, 2) & 0x7800) || word(b, 4) != 1 || word(b, 6) > 64 ||
        quint32(word(b, 8)) + word(b, 10) > 128)
        return Result<DnsResponse>::failure(invalid());
    int p = 12;
    auto question = name(b, p);
    if (!question || question.value() != q.name || p + 4 > b.size() || word(b, p) != q.type ||
        word(b, p + 2) != 1)
        return Result<DnsResponse>::failure(invalid());
    p += 4;
    DnsResponse response;
    auto flags = word(b, 2);
    response.responseCode = flags & 15;
    response.truncated = flags & 0x0200;
    response.authoritative = flags & 0x0400;
    if (response.truncated)
        return Result<DnsResponse>::success(response);
    struct Record {
        QString owner, value;
        quint16 type;
        quint32 ttl;
    };
    QVector<Record> records;
    for (int n = 0; n < word(b, 6); ++n) {
        auto owner = name(b, p);
        if (!owner || p + 10 > b.size())
            return Result<DnsResponse>::failure(invalid());
        auto type = word(b, p), klass = word(b, p + 2), length = word(b, p + 8);
        auto ttl = integer(b, p + 4);
        p += 10;
        if (p + length > b.size())
            return Result<DnsResponse>::failure(invalid());
        QString value;
        if (klass == 1 && type == 1 && length == 4)
            value = QHostAddress(integer(b, p)).toString();
        else if (klass == 1 && type == 28 && length == 16) {
            Q_IPV6ADDR ip;
            memcpy(ip.c, b.constData() + p, 16);
            value = QHostAddress(ip).toString();
        } else if (klass == 1 && type == 5) {
            int cursor = p;
            auto canonical = name(b, cursor);
            if (!canonical || cursor > p + length)
                return Result<DnsResponse>::failure(invalid());
            value = canonical.value();
        }
        if (!value.isEmpty())
            records << Record{owner.value(), value, type, ttl};
        p += length;
    }
    QSet<QString> allowed{q.name};
    for (int depth = 0; depth < 16; ++depth) {
        bool added = false;
        for (const auto &r : records)
            if (r.type == 5 && allowed.contains(r.owner) && !allowed.contains(r.value)) {
                allowed << r.value;
                added = true;
            }
        if (!added)
            break;
    }
    bool first = true;
    for (const auto &r : records)
        if (r.type == q.type && allowed.contains(r.owner)) {
            if (!response.addresses.contains(r.value))
                response.addresses << r.value;
            if (first || r.ttl < response.minimumTtl)
                response.minimumTtl = r.ttl;
            first = false;
        }
    return Result<DnsResponse>::success(response);
}
ProbeResult verifyDns(const ProbeSpec &s, const TaskContext &t) {
    auto result = probeResult(s, ProbeKind::Dns, "Direct DNS server UDP question");
    auto valid = s.validate();
    auto question = buildDnsQuestion(s.target, s.ipv6, quint16(QRandomGenerator::global()->generate()));
    if (!valid || !question) {
        finishProbe(result, ProbeOutcome::Inconclusive, "Enter one valid DNS hostname and bounded request.",
                    valid ? question.error() : valid.error());
        return result;
    }
    if (s.resolverAddress.isEmpty()) {
        if (IpAddress::parse(s.target)) {
            finishProbe(result, ProbeOutcome::Inconclusive,
                        "A numeric literal does not test system DNS. Enter a hostname.");
            return result;
        }
        return systemDns(s, t);
    }
    auto server = IpAddress::parse(s.resolverAddress);
    auto source = s.sourceAddress.isEmpty()
                      ? std::optional<IpAddress>{}
                      : std::optional<IpAddress>{IpAddress::parse(s.sourceAddress).value()};
    if (!server || (source && source->isV4() != server.value().isV4())) {
        finishProbe(result, ProbeOutcome::Inconclusive,
                    "DNS transport source and server families must agree; record family is independent.");
        return result;
    }
    auto deadline = t.bounded(s.timeoutMs);
    auto ready = deadline.check();
    if (!ready) {
        finishProbe(result, probeErrorOutcome(ready.error()), {}, ready.error());
        return result;
    }
    QElapsedTimer elapsed;
    elapsed.start();
    QUdpSocket socket;
    auto local = source ? source->native()
                        : QHostAddress(server.value().isV4() ? QHostAddress::AnyIPv4 : QHostAddress::AnyIPv6);
    if (!socket.bind(local, 0)) {
        finishProbe(result,
                    socket.error() == QAbstractSocket::SocketAccessError ? ProbeOutcome::PermissionDenied
                                                                         : ProbeOutcome::Inconclusive,
                    "The DNS socket could not bind the selected local source.",
                    Error{socket.error() == QAbstractSocket::SocketAccessError ? ErrorCode::PermissionDenied
                                                                               : ErrorCode::Network,
                          "DNS UDP bind failed.", false, "dns_probe"});
        return result;
    }
    socket.connectToHost(server.value().native(), 53);
    if (socket.write(question.value().packet) != question.value().packet.size()) {
        finishProbe(result, ProbeOutcome::Inconclusive, "The DNS datagram could not be submitted.",
                    Error{ErrorCode::Network, "DNS UDP submission failed.", false, "dns_probe"});
        return result;
    }
    while (deadline.check()) {
        if (socket.hasPendingDatagrams())
            break;
        socket.waitForReadyRead(25);
        if (socket.error() == QAbstractSocket::ConnectionRefusedError) {
            result.elapsedMs = elapsed.nsecsElapsed() / 1000000.0;
            finishProbe(result, ProbeOutcome::Failed,
                        "The selected DNS server port refused the UDP request.");
            return result;
        }
    }
    result.elapsedMs = elapsed.nsecsElapsed() / 1000000.0;
    result.source = socket.localAddress().toString();
    result.metrics = {{"server", server.value().text()},
                      {"serverPort", 53},
                      {"cache", "local resolver bypassed; upstream server cache status unknown"},
                      {"recordFamily", s.ipv6 ? "AAAA" : "A"}};
    if (!socket.hasPendingDatagrams()) {
        auto check = deadline.check();
        finishProbe(result,
                    check || check.error().code == ErrorCode::Timeout ? ProbeOutcome::Inconclusive
                                                                      : probeErrorOutcome(check.error()),
                    "No DNS response observed. UDP silence does not prove a server or route failure.",
                    check ? std::optional<Error>{} : check.error());
        return result;
    }
    if (socket.pendingDatagramSize() > 4096) {
        finishProbe(result, ProbeOutcome::Inconclusive, "DNS response exceeds the bounded datagram size.");
        return result;
    }
    auto datagram = socket.receiveDatagram(4096);
    auto decoded = decodeDnsResponse(question.value(), datagram.data());
    if (datagram.senderAddress() != server.value().native() || datagram.senderPort() != 53 || !decoded) {
        finishProbe(result, ProbeOutcome::Inconclusive,
                    "The received DNS message did not match the selected server and question.",
                    decoded ? std::optional<Error>{} : decoded.error());
        return result;
    }
    QJsonArray addresses;
    for (const auto &a : decoded.value().addresses)
        addresses << a;
    result.metrics.insert("addresses", addresses);
    result.metrics.insert("responseCode", decoded.value().responseCode);
    result.metrics.insert("minimumReportedTtl", double(decoded.value().minimumTtl));
    result.metrics.insert("authoritativeReported", decoded.value().authoritative);
    result.metrics.insert("truncated", decoded.value().truncated);
    if (decoded.value().truncated)
        finishProbe(result, ProbeOutcome::Inconclusive,
                    "Server reported truncation; this bounded UDP check does not perform TCP fallback.");
    else if (decoded.value().responseCode != 0)
        finishProbe(result, ProbeOutcome::Failed,
                    "The selected DNS server returned response code " +
                        QString::number(decoded.value().responseCode) +
                        "; this concerns name resolution, not general Internet reachability.");
    else
        finishProbe(result, addresses.isEmpty() ? ProbeOutcome::Inconclusive : ProbeOutcome::Passed,
                    "A matching response was observed from the explicit server. Cache provenance beyond that "
                    "server and DNSSEC authenticity were not evaluated.");
    return result;
}
} // namespace netraxis
