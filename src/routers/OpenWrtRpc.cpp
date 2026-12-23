#include "OpenWrtRpc.h"
#include <QJsonDocument>
#include <QRegularExpression>
namespace netraxis {
namespace {
Error malformed() {
    return {ErrorCode::CorruptData,
            "The configured endpoint returned an incompatible OpenWrt JSON-RPC reply.", false, "openwrt_rpc"};
}
Error remoteError(int code, bool login) {
    if (code == -32001 && !login)
        return {ErrorCode::Authentication,
                "The router explicitly reported that this session no longer exists.", false,
                "router_session_expired"};
    if (code == 6 || code == -32002 || code == 401 || code == 403)
        return {login ? ErrorCode::Authentication : ErrorCode::PermissionDenied,
                login ? "The router rejected authentication."
                      : "The router denied this operation; no alternative API will be attempted.",
                false, login ? "router_auth_rejected" : "openwrt_acl"};
    if (code == 3 || code == 4 || code == 5 || code == 8 || code == -32000 || code == -32601)
        return {ErrorCode::Unsupported, "The required OpenWrt object, method or data is unavailable.", false,
                "openwrt_api"};
    if (code == 7 || code == -32003)
        return {ErrorCode::Timeout, "The OpenWrt RPC call timed out.", true, "openwrt_rpc"};
    return {ErrorCode::Conflict, "The OpenWrt operation was rejected (status " + QString::number(code) + ").",
            false, "openwrt_rpc"};
}
Result<QString> sid(const RouterCall &call) {
    if (!call.session || !call.session->token || call.session->routerId != call.profile.id ||
        call.session->principal != call.principal ||
        call.session->expiresAt <= QDateTime::currentDateTimeUtc() ||
        (!call.session->environmentSignature.isEmpty() &&
         call.session->environmentSignature != call.workspace.environmentSignature))
        return Result<QString>::failure({ErrorCode::Authentication, "Log in to this OpenWrt profile first.",
                                         false, "router_auth_required"});
    const auto bytes = call.session->token->bytes();
    QByteArray value(reinterpret_cast<const char *>(bytes.data()), qsizetype(bytes.size()));
    if (value.size() != 32 || QByteArray::fromHex(value).toHex() != value)
        return Result<QString>::failure(malformed());
    return Result<QString>::success(QString::fromLatin1(value));
}
} // namespace
bool openWrtAllows(const RouterSession &session, const QString &scope, const QString &object,
                   const QString &method) {
    for (const auto &entry : session.scopes) {
        const auto parts = entry.split(':');
        if (parts.size() == 3 && parts[0] == scope && (parts[1] == object || parts[1] == "*") &&
            (parts[2] == method || parts[2] == "*"))
            return true;
    }
    return false;
}
Result<QStringList> parseOpenWrtAcls(const QJsonObject &acls) {
    QStringList scopes;
    if (acls.size() > 32)
        return Result<QStringList>::failure(malformed());
    for (const auto &scope : {QString("ubus"), QString("uci")}) {
        if (!acls.value(scope).isObject())
            continue;
        const auto objects = acls.value(scope).toObject();
        if (objects.size() > 256)
            return Result<QStringList>::failure(malformed());
        for (auto it = objects.begin(); it != objects.end(); ++it) {
            if (it.key().size() > 128 || it.key().contains(':') || !it.value().isArray() ||
                it.value().toArray().size() > 128)
                return Result<QStringList>::failure(malformed());
            for (const auto &method : it.value().toArray()) {
                if (!method.isString() || method.toString().size() > 128 || method.toString().contains(':') ||
                    scopes.size() >= 4096)
                    return Result<QStringList>::failure(malformed());
                scopes << scope + ":" + it.key() + ":" + method.toString();
            }
        }
    }
    return Result<QStringList>::success(scopes);
}
OpenWrtRpc::OpenWrtRpc(std::shared_ptr<IRouterHttpClient> client)
    : http_(client ? std::move(client) : std::make_shared<NativeRouterHttpClient>()) {}
Result<QJsonValue> OpenWrtRpc::request(const RouterCall &call, const QString &method,
                                       const QJsonArray &params, const TaskContext &task, bool login) {
    auto valid = validateRouterCall(call);
    if (!valid)
        return Result<QJsonValue>::failure(valid.error());
    auto ready = task.check();
    if (!ready)
        return Result<QJsonValue>::failure(ready.error());
    const auto id = nextId_++;
    if (nextId_ > 2000000000)
        nextId_ = 1;
    QJsonObject envelope{{"jsonrpc", "2.0"}, {"id", int(id)}, {"method", method}, {"params", params}};
    RouterHttpRequest request;
    request.url = call.profile.endpoint;
    request.method = "POST";
    request.body = QJsonDocument(envelope).toJson(QJsonDocument::Compact);
    request.maximumReplyBytes = 1048576;
    request.credentialBearing = true;
    request.headers.insert("Content-Type", "application/json");
    if (method == "list") {
        auto session = sid(call);
        if (!session)
            return Result<QJsonValue>::failure(session.error());
        request.headers.insert("Authorization", ("Bearer " + session.value()).toLatin1());
    }
    if (request.body.size() > 65536)
        return Result<QJsonValue>::failure({ErrorCode::InvalidInput,
                                            "The OpenWrt request exceeds the supported size.", false,
                                            "openwrt_rpc"});
    auto response = http_->exchange(call, request, task);
    request.body.fill(0);
    request.headers.clear();
    if (!response)
        return Result<QJsonValue>::failure(response.error());
    if (response.value().status == 401 || response.value().status == 403)
        return Result<QJsonValue>::failure(remoteError(response.value().status, login));
    if (response.value().status != 200 || response.value().truncated)
        return Result<QJsonValue>::failure(malformed());
    QJsonParseError parse;
    auto document = QJsonDocument::fromJson(response.value().body, &parse);
    response.value().body.fill(0);
    if (parse.error != QJsonParseError::NoError || !document.isObject())
        return Result<QJsonValue>::failure(malformed());
    auto object = document.object();
    if (object.value("jsonrpc").toString() != "2.0" || !object.value("id").isDouble() ||
        object.value("id").toDouble() != double(id) || object.contains("error") == object.contains("result"))
        return Result<QJsonValue>::failure(malformed());
    if (object.contains("error")) {
        auto error = object.value("error").toObject();
        if (!error.value("code").isDouble())
            return Result<QJsonValue>::failure(malformed());
        return Result<QJsonValue>::failure(remoteError(error.value("code").toInt(), login));
    }
    return Result<QJsonValue>::success(object.value("result"));
}
Result<QJsonObject> OpenWrtRpc::call(const RouterCall &call, const QString &object, const QString &method,
                                     const QJsonObject &arguments, const TaskContext &task, bool login) {
    QString session(32, '0');
    if (!login) {
        auto value = sid(call);
        if (!value)
            return Result<QJsonObject>::failure(value.error());
        session = value.value();
        if (!openWrtAllows(*call.session, "ubus", object, method))
            return Result<QJsonObject>::failure({ErrorCode::PermissionDenied,
                                                 "The session ACL did not grant this RPC operation.", false,
                                                 "openwrt_acl"});
    } else if (object != "session" || method != "login")
        return Result<QJsonObject>::failure(malformed());
    auto result = request(call, "call", QJsonArray{session, object, method, arguments}, task, login);
    if (!result)
        return Result<QJsonObject>::failure(result.error());
    if (!result.value().isArray())
        return Result<QJsonObject>::failure(malformed());
    auto array = result.value().toArray();
    if (array.isEmpty() || array.size() > 2 || !array[0].isDouble() ||
        array[0].toDouble() != array[0].toInt(-1))
        return Result<QJsonObject>::failure(malformed());
    int status = array[0].toInt(-1);
    if (status)
        return Result<QJsonObject>::failure(remoteError(status, login));
    if (array.size() == 1)
        return Result<QJsonObject>::success({});
    if (!array[1].isObject())
        return Result<QJsonObject>::failure(malformed());
    return Result<QJsonObject>::success(array[1].toObject());
}
Result<OpenWrtMethods> OpenWrtRpc::methods(const RouterCall &call, const TaskContext &task) {
    const QStringList known{"system", "network.interface", "network.device", "network.wireless",
                            "uci",    "luci-rpc",          "session"};
    QJsonArray paths;
    for (const auto &path : known)
        paths << path;
    auto result = request(call, "list", paths, task, false);
    if (!result)
        return Result<OpenWrtMethods>::failure(result.error());
    if (!result.value().isObject())
        return Result<OpenWrtMethods>::failure(malformed());
    auto objects = result.value().toObject();
    if (objects.size() > known.size())
        return Result<OpenWrtMethods>::failure(malformed());
    OpenWrtMethods methods;
    for (auto it = objects.begin(); it != objects.end(); ++it) {
        if (!known.contains(it.key()) || !it.value().isObject() || it.value().toObject().size() > 256)
            return Result<OpenWrtMethods>::failure(malformed());
        const auto entries = it.value().toObject();
        for (auto m = entries.begin(); m != entries.end(); ++m) {
            if (m.key().size() > 128 || !m.value().isObject() || m.value().toObject().size() > 64)
                return Result<OpenWrtMethods>::failure(malformed());
            const auto signature = m.value().toObject();
            for (auto argument = signature.begin(); argument != signature.end(); ++argument)
                if (argument.key().size() > 128 || !argument.value().isString() ||
                    argument.value().toString().size() > 64)
                    return Result<OpenWrtMethods>::failure(malformed());
            methods[it.key()].insert(m.key(), signature);
        }
    }
    return Result<OpenWrtMethods>::success(methods);
}
} // namespace netraxis
