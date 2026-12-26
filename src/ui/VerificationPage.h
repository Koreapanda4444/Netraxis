#pragma once
#include "verification/DiagnosticRunner.h"
#include "verification/Diagnosis.h"
#include "lan/LanController.h"
#include <QWidget>
#include <QElapsedTimer>
class QComboBox;
class QLineEdit;
class QSpinBox;
class QDoubleSpinBox;
class QCheckBox;
class QTableWidget;
class QTreeWidget;
class QPlainTextEdit;
class QLabel;
class QPushButton;
namespace netraxis {
class VerificationPage final : public QWidget {
    Q_OBJECT
  public:
    VerificationPage(TaskManager &, LanController &, QWidget *parent = nullptr);
    ~VerificationPage() override;
    void setStore(SqliteStore *);
    void observe(const PlatformSnapshot &);
    void invalidate();
    void reload();
    void clearSavedData();
    void selectService(const QUuid &);
  signals:
    void refreshRequested();

  private:
    void run(bool assertion = false);
    void showRun(const DiagnosticRun &, bool history = false);
    void completed(quint64, const TaskResult &);
    void refreshInputs();
    void refreshSaved();
    void saveAssertion();
    void editAssertion();
    void deleteAssertion();
    void kindChanged();
    TaskManager &tasks_;
    LanController &lan_;
    SqliteStore *store_ = nullptr;
    std::optional<PlatformSnapshot> snapshot_;
    QVector<NetworkAssertion> assertions_;
    QVector<DiagnosticRun> history_;
    std::optional<DiagnosticRun> displayed_;
    std::shared_ptr<std::atomic_bool> alive_;
    quint64 job_ = 0;
    QUuid editing_, requestedService_;
    QElapsedTimer cooldown_;
    bool savedRun_ = false;
    QComboBox *workspace_, *kind_, *source_, *services_, *historyChoice_, *assertionKind_;
    QLineEdit *target_, *resolver_, *payload_, *assertionName_, *assertionTarget_, *assertionResolver_;
    QSpinBox *port_, *timeout_, *samples_, *assertionPort_, *minimumSamples_, *maximumAge_;
    QDoubleSpinBox *limit_;
    QCheckBox *ipv6_, *assertionIpv6_, *enabled_;
    QTableWidget *results_, *assertionTable_;
    QTreeWidget *graph_;
    QPlainTextEdit *explanation_, *evidence_;
    QLabel *status_;
    QPushButton *run_, *cancel_, *runAssertion_;
};
} // namespace netraxis
