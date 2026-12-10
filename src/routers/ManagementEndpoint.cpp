#include "ManagementEndpoint.h"
namespace netraxis {
bool validManagementEndpoint(const QUrl &url, bool allowPlaintext) {
    return url.isValid() && !url.host().isEmpty() && url.userInfo().isEmpty() && !url.hasQuery() &&
           !url.hasFragment() && (url.scheme() == "https" || (allowPlaintext && url.scheme() == "http")) &&
           url.port(443) > 0;
}
} // namespace netraxis
