#pragma once
#include "RouterAdapter.h"
#include "domain/RouterAccessPolicy.h"
namespace netraxis {
struct RouterHttpRequest {
    QUrl url;
    QByteArray method = "GET", body;
    QMap<QByteArray, QByteArray> headers;
    int maximumReplyBytes = 262144;
    bool credentialBearing = false, allowTruncatedBody = false;
};
struct RouterHttpResponse {
    int status = 0;
    QByteArray body, peerCertificateSha256;
    QDateTime observedAt;
    bool truncated = false;
    double elapsedMs = 0;
};
Status validateRouterHttpRequest(const RouterCall &call, const RouterHttpRequest &request);
Result<IpAddress> selectScopedRouterAddress(const RouterCall &call, const QList<QHostAddress> &addresses);
class IRouterHttpClient {
  public:
    virtual ~IRouterHttpClient() = default;
    virtual Result<RouterHttpResponse> exchange(const RouterCall &call, const RouterHttpRequest &request,
                                                const TaskContext &task) = 0;
};
class NativeRouterHttpClient final : public IRouterHttpClient {
  public:
    Result<RouterHttpResponse> exchange(const RouterCall &call, const RouterHttpRequest &request,
                                        const TaskContext &task) override;
};
} // namespace netraxis
