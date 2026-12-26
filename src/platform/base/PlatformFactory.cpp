#include "PlatformFactory.h"
#include "PortableNetworkPlatform.h"
#ifdef Q_OS_WIN
#include "platform/windows/WindowsPlatform.h"
#elif defined(Q_OS_MACOS)
#include "platform/macos/MacPlatform.h"
#elif defined(Q_OS_LINUX)
#include "platform/linux/LinuxPlatform.h"
#endif
#include <QCryptographicHash>
#include <QSysInfo>
namespace netraxis {
BackendKind currentBackendKind() {
#if defined(Q_OS_WIN)
    return BackendKind::Windows;
#elif defined(Q_OS_MACOS)
    return BackendKind::MacOS;
#elif defined(Q_OS_LINUX)
    return BackendKind::Linux;
#else
#error Netraxis requires Windows, Linux or macOS
#endif
}
Result<std::shared_ptr<INetworkPlatform>> createNetworkPlatform() {
    return createNetworkPlatform(currentBackendKind());
}
Result<std::shared_ptr<INetworkPlatform>> createNetworkPlatform(BackendKind requested) {
    if (requested != currentBackendKind())
        return Result<std::shared_ptr<INetworkPlatform>>::failure(
            {ErrorCode::Unsupported, "A backend for another operating system cannot run on this host.", false,
             "platform"});
    auto identity = QSysInfo::machineUniqueId();
    if (identity.isEmpty())
        identity = QSysInfo::machineHostName().toUtf8() + QSysInfo::productType().toUtf8();
    if (identity.isEmpty())
        return Result<std::shared_ptr<INetworkPlatform>>::failure(
            {ErrorCode::Internal, "Cannot identify the local host.", false, "platform"});
    QString name;
    switch (requested) {
    case BackendKind::Windows:
        name = "Windows";
        break;
    case BackendKind::Linux:
        name = "Linux";
        break;
    case BackendKind::MacOS:
        name = "macOS";
        break;
    case BackendKind::Unknown:
        return Result<std::shared_ptr<INetworkPlatform>>::failure(
            {ErrorCode::Unsupported, "An unknown operating-system backend cannot run.", false, "platform"});
    }
    auto host = QString::fromLatin1(QCryptographicHash::hash(identity, QCryptographicHash::Sha256).toHex());
#ifdef Q_OS_WIN
    return Result<std::shared_ptr<INetworkPlatform>>::success(
        std::make_shared<WindowsPlatform>(PlatformDescriptor{requested, name, "Windows IP Helper", host}));
#elif defined(Q_OS_LINUX)
    return Result<std::shared_ptr<INetworkPlatform>>::success(
        std::make_shared<LinuxPlatform>(PlatformDescriptor{requested, name, "Linux rtnetlink", host}));
#elif defined(Q_OS_MACOS)
    return Result<std::shared_ptr<INetworkPlatform>>::success(std::make_shared<MacPlatform>(
        PlatformDescriptor{requested, name, "macOS SystemConfiguration", host}));
#else
    return Result<std::shared_ptr<INetworkPlatform>>::success(std::make_shared<PortableNetworkPlatform>(
        PlatformDescriptor{requested, name, "Qt Network native interface provider", host}));
#endif
}
} // namespace netraxis
