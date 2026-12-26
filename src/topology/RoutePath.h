#pragma once
#include "TopologyBuilder.h"
namespace netraxis {
struct RoutePath {
    QString destination;
    QVector<Observation<Route>> candidates;
    std::optional<Observation<Route>> selected;
    std::optional<IpAddress> source;
    QStringList limitations;
    bool resolved() const { return selected.has_value(); }
};
RoutePath selectRoutePath(const PlatformSnapshot &, const IpAddress &, const QUuid &interfaceId = {},
                          const QString &table = {});
} // namespace netraxis
