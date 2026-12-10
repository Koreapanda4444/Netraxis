#pragma once
#include <QUrl>
namespace netraxis {
bool validManagementEndpoint(const QUrl &url, bool allowPlaintext = false);
}
