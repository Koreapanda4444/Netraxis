#pragma once
#include "TopologyPage.h"
#include "changes/ServiceWorkflow.h"
#include <QWidget>
class QTableWidget;
class QComboBox;
class QSpinBox;
class QLineEdit;
class QPlainTextEdit;
class QLabel;
class QPushButton;
namespace netraxis {
class ServicesPage final : public QWidget {
    Q_OBJECT
  public:
    explicit ServicesPage(TopologyPage &, QWidget *parent = nullptr);
    ~ServicesPage() override;
    void setStore(SqliteStore *);
    bool busy() const { return job_ != 0 || reviewing_; }
    void refresh();
  signals:
    void busyChanged(bool);
    void verifyRequested(QUuid serviceId);

  private:
    void invalidate();
    void bindings();
    void defaults();
    void prepare(ServiceWorkflowMode);
    void completed(quint64, const TaskResult &);
    void startExecution(const PreparedServiceWorkflow &, const ChangeApproval &);
    void historyDetail();
    Result<ServiceWorkflowRequest> request(ServiceWorkflowMode);
    const ListeningService *selectedService() const;
    TopologyPage &topology_;
    SqliteStore *store_ = nullptr;
    QUuid runtimeSession_ = QUuid::createUuid();
    QVector<ListeningService> services_;
    QVector<PublishedService> published_;
    QVector<ChangeJournalEntry> journals_;
    std::optional<WorkspaceContext> context_;
    std::shared_ptr<std::atomic_bool> alive_;
    quint64 job_ = 0;
    bool executing_ = false, reviewing_ = false;
    QTableWidget *inventory_;
    QComboBox *bindings_, *scope_, *router_, *managed_, *history_;
    QSpinBox *external_;
    QLineEdit *peers_;
    QPlainTextEdit *details_;
    QLabel *status_;
    QPushButton *publish_, *close_, *recover_, *stop_;
    QString lastAutoPeers_;
};
} // namespace netraxis
