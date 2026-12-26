#pragma once
#include "topology/TopologyBuilder.h"
#include "topology/TopologyStore.h"
#include "topology/CgnatAssessment.h"
#include "routers/RouterCoordinator.h"
#include <QWidget>
class QGraphicsScene;
class QGraphicsView;
class QPlainTextEdit;
class QComboBox;
class QLineEdit;
class QLabel;
namespace netraxis {
class TopologyPage final : public QWidget {
    Q_OBJECT
  public:
    TopologyPage(LanController &, RouterCoordinator &, QWidget *parent = nullptr);
    ~TopologyPage() override;
    void setStore(SqliteStore *store) { store_ = store; }
    const std::optional<TopologyGraph> &graph() const { return graph_; }
    QVector<RouterTopologyFacts> routerFacts() const { return facts_.values().toVector(); }
    const std::optional<PublicIpObservation> &publicObservation() const { return public_; }
    LanController &lan() { return lan_; }
    RouterCoordinator &routers() { return routers_; }
    void refresh();
  signals:
    void platformRefreshRequested();
    void graphChanged();

  private:
    void invalidate();
    void display(const TopologyGraph &, bool history = false);
    void readRouter();
    void readPublic();
    void save();
    void history();
    LanController &lan_;
    RouterCoordinator &routers_;
    SqliteStore *store_ = nullptr;
    std::optional<TopologyGraph> graph_;
    std::optional<PublicIpObservation> public_;
    QMap<QUuid, RouterTopologyFacts> facts_;
    QMap<quint64, QPair<RouterCall, QString>> jobs_;
    quint64 publicJob_ = 0;
    std::optional<WorkspaceContext> publicContext_;
    QGraphicsScene *scene_;
    QGraphicsView *view_;
    QPlainTextEdit *details_;
    QComboBox *routerChoice_, *historyChoice_;
    QLineEdit *observer_, *destination_;
    QLabel *status_;
    QVector<TopologyGraph> history_;
};
} // namespace netraxis
Q_DECLARE_METATYPE(netraxis::RouterTopologyFacts)
