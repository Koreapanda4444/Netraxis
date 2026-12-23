#include "UdpMapping.h"
#include <QtEndian>
#include <QRandomGenerator>
namespace netraxis {
namespace {
quint16 u16(const QByteArray &b, int at) { return qFromBigEndian<quint16>(b.constData() + at); }
quint32 u32(const QByteArray &b, int at) { return qFromBigEndian<quint32>(b.constData() + at); }
void put16(QByteArray &b, int at, quint16 v) { qToBigEndian(v, b.data() + at); }
void put32(QByteArray &b, int at, quint32 v) { qToBigEndian(v, b.data() + at); }
QByteArray address(const IpAddress &ip) {
    QByteArray out(16, 0);
    if (ip.isV4()) {
        out[10] = char(0xff);
        out[11] = char(0xff);
        put32(out, 12, ip.native().toIPv4Address());
    } else {
        auto v = ip.native().toIPv6Address();
        for (int i = 0; i < 16; ++i)
            out[i] = char(v[i]);
    }
    return out;
}
Error malformed() {
    return {ErrorCode::CorruptData,
            "The gateway mapping reply did not match the requested protocol, nonce or internal port.", false,
            "mapping_udp"};
}
Error serverError(int result, bool pcp) {
    const bool permission = pcp ? result == 2 || result == 12 : result == 2;
    const bool unsupported =
        pcp ? result == 1 || result == 4 || result == 5 || result == 9 : result == 1 || result == 5;
    return {permission    ? ErrorCode::PermissionDenied
            : unsupported ? ErrorCode::Unsupported
                          : ErrorCode::Conflict,
            "The gateway rejected the mapping request (" + QString(pcp ? "PCP" : "NAT-PMP") + " result " +
                QString::number(result) + ").",
            false, "mapping_udp"};
}
std::shared_ptr<SecretValue> randomNonce() {
    QByteArray bytes(12, 0);
    for (int i = 0; i < 12; i += 4)
        qToBigEndian(QRandomGenerator::system()->generate(), bytes.data() + i);
    auto value = std::make_shared<SecretValue>(
        std::span<const unsigned char>(reinterpret_cast<const unsigned char *>(bytes.constData()), 12));
    bytes.fill(0);
    return value;
}
} // namespace
QByteArray pcpAnnounce(const IpAddress &source) {
    QByteArray b(24, 0);
    b[0] = 2;
    b.replace(8, 16, address(source));
    return b;
}
Result<QByteArray> encodePcpMap(const IpAddress &source, const MappingSpec &spec, const SecretValue &nonce,
                                bool remove) {
    auto valid = spec.validate();
    if (!valid)
        return Result<QByteArray>::failure(valid.error());
    if (nonce.bytes().size() != 12)
        return Result<QByteArray>::failure(malformed());
    auto b = pcpAnnounce(source);
    b[1] = 1;
    put32(b, 4, remove ? 0 : spec.lifetimeSeconds);
    b.resize(60);
    std::fill(b.begin() + 24, b.end(), 0);
    std::copy(nonce.bytes().begin(), nonce.bytes().end(), b.begin() + 24);
    b[36] = spec.transport == Transport::Tcp ? 6 : 17;
    put16(b, 40, spec.internalPort);
    put16(b, 42, spec.externalPort);
    return Result<QByteArray>::success(b);
}
Result<MappingEntry> decodePcpMap(const QByteArray &b, const MappingSpec &spec, const SecretValue &nonce,
                                  bool remove) {
    if (b.size() < 24 || quint8(b[0]) != 2 || quint8(b[1]) != 129 || b[2] != 0)
        return Result<MappingEntry>::failure(malformed());
    if (quint8(b[3]))
        return Result<MappingEntry>::failure(serverError(quint8(b[3]), true));
    if (b.size() != 60 || nonce.bytes().size() != 12 ||
        !std::equal(nonce.bytes().begin(), nonce.bytes().end(),
                    reinterpret_cast<const unsigned char *>(b.constData() + 24)) ||
        quint8(b[36]) != (spec.transport == Transport::Tcp ? 6 : 17) || u16(b, 40) != spec.internalPort ||
        (remove ? u32(b, 4) != 0 : !u32(b, 4)) || u32(b, 4) > 86400 || (!remove && !u16(b, 42)))
        return Result<MappingEntry>::failure(malformed());
    MappingEntry out;
    out.spec = spec;
    out.spec.externalPort = u16(b, 42);
    out.spec.lifetimeSeconds = u32(b, 4);
    out.serverEpoch = u32(b, 8);
    out.owned = true;
    Q_IPV6ADDR ip;
    for (int i = 0; i < 16; ++i)
        ip[i] = quint8(b[44 + i]);
    out.externalAddress = QHostAddress(ip).toString();
    return Result<MappingEntry>::success(out);
}
QByteArray encodeNatPmp(const MappingSpec &spec, bool remove) {
    QByteArray b(12, 0);
    b[1] = spec.transport == Transport::Tcp ? 2 : 1;
    put16(b, 4, spec.internalPort);
    put16(b, 6, spec.externalPort);
    put32(b, 8, remove ? 0 : spec.lifetimeSeconds);
    return b;
}
Result<MappingEntry> decodeNatPmp(const QByteArray &b, const MappingSpec &spec, bool remove) {
    if (b.size() != 16 || b[0] != 0 || quint8(b[1]) != (spec.transport == Transport::Tcp ? 130 : 129))
        return Result<MappingEntry>::failure(malformed());
    if (u16(b, 2))
        return Result<MappingEntry>::failure(serverError(u16(b, 2), false));
    if (u16(b, 8) != spec.internalPort || (remove ? u32(b, 12) != 0 : !u32(b, 12)) || u32(b, 12) > 86400 ||
        (!remove && !u16(b, 10)))
        return Result<MappingEntry>::failure(malformed());
    MappingEntry out;
    out.spec = spec;
    out.spec.externalPort = u16(b, 10);
    out.spec.lifetimeSeconds = u32(b, 12);
    out.serverEpoch = u32(b, 4);
    out.owned = true;
    return Result<MappingEntry>::success(out);
}
UdpMappingProvider::UdpMappingProvider(MappingProtocol protocol, std::shared_ptr<IGatewayDatagrams> transport)
    : protocol_(protocol),
      transport_(transport ? std::move(transport) : std::make_shared<NativeGatewayDatagrams>()) {}
Result<MappingInventory> UdpMappingProvider::inventory(const GatewayObservation &target,
                                                       const TaskContext &task) {
    auto valid = target.validate();
    if (!valid)
        return Result<MappingInventory>::failure(valid.error());
    if (protocol_ == MappingProtocol::Upnp || !target.source.isV4())
        return Result<MappingInventory>::failure(
            {ErrorCode::Unsupported,
             "This provider supports IPv4 PCP or NAT-PMP on the selected native gateway.", false,
             "mapping_udp"});
    auto reply = transport_->exchange(
        target, 5351, protocol_ == MappingProtocol::Pcp ? pcpAnnounce(target.source) : QByteArray(2, 0),
        false, task);
    if (!reply)
        return Result<MappingInventory>::failure(reply.error());
    if (reply.value().isEmpty() || reply.value().first().sender != target.gateway.native() ||
        reply.value().first().port != 5351)
        return Result<MappingInventory>::failure(malformed());
    const auto &b = reply.value().first().payload;
    if (protocol_ == MappingProtocol::Pcp) {
        if (b.size() != 24 || quint8(b[0]) != 2 || quint8(b[1]) != 128)
            return Result<MappingInventory>::failure(malformed());
        if (quint8(b[3]))
            return Result<MappingInventory>::failure(serverError(quint8(b[3]), true));
    } else {
        if (b.size() != 12 || b[0] != 0 || quint8(b[1]) != 128)
            return Result<MappingInventory>::failure(malformed());
        if (u16(b, 2))
            return Result<MappingInventory>::failure(serverError(u16(b, 2), false));
    }
    return Result<MappingInventory>::success(
        {{},
         false,
         "The protocol responded, but cannot enumerate all gateway mappings. Only leases created by this "
         "application session can be managed."});
}
Result<MappingLease> UdpMappingProvider::request(const GatewayObservation &target, const MappingSpec &spec,
                                                 std::shared_ptr<SecretValue> nonce, bool remove,
                                                 const TaskContext &task) {
    auto valid = target.validate();
    if (!valid)
        return Result<MappingLease>::failure(valid.error());
    valid = spec.validate();
    if (!valid)
        return Result<MappingLease>::failure(valid.error());
    if (!target.source.isV4() || protocol_ == MappingProtocol::Upnp)
        return Result<MappingLease>::failure({ErrorCode::Unsupported,
                                              "Only this computer's IPv4 gateway mappings are supported.",
                                              false, "mapping_udp"});
    auto encoded = protocol_ == MappingProtocol::Pcp
                       ? encodePcpMap(target.source, spec, *nonce, remove)
                       : Result<QByteArray>::success(encodeNatPmp(spec, remove));
    if (!encoded)
        return Result<MappingLease>::failure(encoded.error());
    auto reply = transport_->exchange(target, 5351, encoded.value(), false, task);
    if (!reply)
        return Result<MappingLease>::failure(reply.error());
    if (reply.value().isEmpty())
        return Result<MappingLease>::failure(malformed());
    const auto &datagram = reply.value().first();
    if (datagram.sender != target.gateway.native() || datagram.port != 5351)
        return Result<MappingLease>::failure(malformed());
    auto entry = protocol_ == MappingProtocol::Pcp ? decodePcpMap(datagram.payload, spec, *nonce, remove)
                                                   : decodeNatPmp(datagram.payload, spec, remove);
    if (!entry)
        return Result<MappingLease>::failure(entry.error());
    entry.value().internalAddress = target.source.text();
    return Result<MappingLease>::success(
        makeMappingLease(target, protocol_, entry.value(), std::move(nonce)));
}
Result<MappingLease> UdpMappingProvider::create(const GatewayObservation &target, const MappingSpec &spec,
                                                const TaskContext &task) {
    return request(target, spec, randomNonce(), false, task);
}
Result<MappingLease> UdpMappingProvider::renew(const GatewayObservation &target, const MappingLease &lease,
                                               const TaskContext &task) {
    if (!lease.validFor(target) || lease.protocol != protocol_ || !lease.nonce)
        return Result<MappingLease>::failure(
            {ErrorCode::Conflict, "The owned lease expired or its network changed.", false, "mapping_udp"});
    auto epoch = checkEpoch(target, lease, task);
    if (!epoch)
        return Result<MappingLease>::failure(epoch.error());
    auto spec = lease.entry.spec;
    spec.lifetimeSeconds = qMax<quint32>(60, spec.lifetimeSeconds);
    auto refreshed = request(target, spec, lease.nonce, false, task);
    if (refreshed && refreshed.value().entry.serverEpoch < lease.entry.serverEpoch)
        return Result<MappingLease>::failure(
            {ErrorCode::Conflict, "The gateway epoch changed during renewal.", false, "mapping_epoch"});
    return refreshed;
}
Status UdpMappingProvider::remove(const GatewayObservation &target, const MappingLease &lease,
                                  const TaskContext &task) {
    if (!lease.validFor(target) || lease.protocol != protocol_ || !lease.nonce)
        return Status::failure(
            {ErrorCode::Conflict, "Only a current owned lease may be removed.", false, "mapping_udp"});
    auto epoch = checkEpoch(target, lease, task);
    if (!epoch)
        return epoch;
    auto spec = lease.entry.spec;
    spec.lifetimeSeconds = qMax<quint32>(60, spec.lifetimeSeconds);
    auto removed = request(target, spec, lease.nonce, true, task);
    return removed ? success() : Status::failure(removed.error());
}
} // namespace netraxis

namespace netraxis {
Status UdpMappingProvider::checkEpoch(const GatewayObservation &target, const MappingLease &lease,
                                      const TaskContext &task) {
    auto reply = transport_->exchange(
        target, 5351, protocol_ == MappingProtocol::Pcp ? pcpAnnounce(target.source) : QByteArray(2, 0),
        false, task);
    if (!reply)
        return Status::failure(reply.error());
    if (reply.value().isEmpty())
        return Status::failure(malformed());
    auto packet = reply.value().first();
    auto b = packet.payload;
    if (packet.sender != target.gateway.native() || packet.port != 5351)
        return Status::failure(malformed());
    quint32 epoch = 0;
    if (protocol_ == MappingProtocol::Pcp) {
        if (b.size() != 24 || quint8(b[0]) != 2 || quint8(b[1]) != 128 || b[3] != 0)
            return Status::failure(malformed());
        epoch = u32(b, 8);
    } else {
        if (b.size() != 12 || b[0] != 0 || quint8(b[1]) != 128 || u16(b, 2) != 0)
            return Status::failure(malformed());
        epoch = u32(b, 4);
    }
    const auto elapsed = qMax<qint64>(0, lease.observedAt.secsTo(QDateTime::currentDateTimeUtc()));
    if (epoch < lease.entry.serverEpoch ||
        qint64(epoch) - lease.entry.serverEpoch < qMax<qint64>(0, elapsed - 2) ||
        qint64(epoch) - lease.entry.serverEpoch > elapsed + 120)
        return Status::failure({ErrorCode::Conflict,
                                "The gateway epoch reset or became inconsistent. The previous lease will not "
                                "be recreated automatically.",
                                false, "mapping_epoch"});
    return success();
}
} // namespace netraxis
