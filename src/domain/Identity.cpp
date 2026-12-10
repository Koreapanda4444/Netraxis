#include "Identity.h"
namespace netraxis {
bool validName(const QString &name) {
    if (name.trimmed().isEmpty() || name.size() > 256)
        return false;
    for (auto c : name)
        if (c.isNull() || c.category() == QChar::Other_Control)
            return false;
    return true;
}
} // namespace netraxis
