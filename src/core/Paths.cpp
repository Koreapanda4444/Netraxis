#include "Paths.h"
#include <QStandardPaths>
#include <QDir>
#include <QFile>
namespace netraxis {
Result<QString> dataDirectory(){
    const auto path=QStandardPaths::writableLocation(QStandardPaths::AppLocalDataLocation);
    if(path.isEmpty()||!QDir().mkpath(path)||!QFile::setPermissions(path,QFileDevice::ReadOwner|QFileDevice::WriteOwner|QFileDevice::ExeOwner))
        return Result<QString>::failure({ErrorCode::Storage,"Cannot open a private application data directory.",false,"paths"});
    return Result<QString>::success(path);
}
}
