#pragma once
#include "routers/RouterAdapter.h"
#include "routers/RouterSettings.h"
#include "routers/SchemaTarget.h"
#include <QWidget>
class QVBoxLayout;
namespace netraxis {
class RouterControls final : public QWidget {
    Q_OBJECT
  public:
    explicit RouterControls(QWidget *parent = nullptr);
    void setReport(const RouterProbeReport &report, const QString &adapterId,
                   std::optional<RouterCall> call = {});
    void clear();
    void setContextResolver(std::function<Result<RouterCall>()> resolver) { resolver_ = std::move(resolver); }
  signals:
    void draftValidated(netraxis::RouterSettingSchema schema, QJsonObject values);

  private:
    QVBoxLayout *layout_;
    std::function<Result<RouterCall>()> resolver_;
};
} // namespace netraxis
