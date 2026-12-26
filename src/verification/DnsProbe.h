#pragma once
#include "NetworkDiagnostics.h"
namespace netraxis {
struct DnsQuestion {
    QByteArray packet;
    QString name;
    quint16 id = 0, type = 1;
};
struct DnsResponse {
    QStringList addresses;
    quint32 minimumTtl = 0;
    int responseCode = 0;
    bool truncated = false, authoritative = false;
};
Result<DnsQuestion> buildDnsQuestion(const QString &, bool ipv6, quint16 id);
Result<DnsResponse> decodeDnsResponse(const DnsQuestion &, const QByteArray &);
ProbeResult verifyDns(const ProbeSpec &, const TaskContext &);
} // namespace netraxis
