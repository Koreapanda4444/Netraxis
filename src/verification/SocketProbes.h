#pragma once
#include "NetworkDiagnostics.h"
#include <QAbstractSocket>
namespace netraxis {
ProbeOutcome socketErrorOutcome(QAbstractSocket::SocketError);
QString socketErrorMeaning(QAbstractSocket::SocketError);
ProbeResult verifyTcp(const ProbeSpec &, const TaskContext &);
ProbeResult verifyUdp(const ProbeSpec &, const TaskContext &);
} // namespace netraxis
