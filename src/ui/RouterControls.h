#pragma once
#include "routers/RouterAdapter.h"
#include "routers/RouterSettings.h"
#include <QWidget>
class QVBoxLayout;
namespace netraxis {
class RouterControls final : public QWidget {
    Q_OBJECT
  public:
    explicit RouterControls(QWidget *parent = nullptr);
    void setReport(const RouterProbeReport &report, const QString &adapterId);
    void clear();
  signals:
    void draftValidated(netraxis::RouterSettingSchema schema, QJsonObject values);

  private:
    QVBoxLayout *layout_;
};
} // namespace netraxis
