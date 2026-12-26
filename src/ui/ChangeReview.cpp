#include "ChangeReview.h"
#include "changes/ChangeRisk.h"
#include <QDialog>
#include <QDialogButtonBox>
#include <QCheckBox>
#include <QPlainTextEdit>
#include <QLabel>
#include <QPushButton>
#include <QVBoxLayout>
#include <QTimer>
#include <QJsonDocument>
namespace netraxis {
Result<ChangeApproval> reviewNetworkChange(QWidget *parent, const NetworkChangePlan &plan,
                                           const PreflightReport &preflight) {
    QDialog dialog(parent);
    dialog.setWindowTitle(QObject::tr("Review network changes"));
    dialog.resize(850, 650);
    auto *l = new QVBoxLayout(&dialog);
    auto *status = new QLabel;
    status->setTextFormat(Qt::PlainText);
    status->setWordWrap(true);
    l->addWidget(status);
    auto *preview = new QPlainTextEdit;
    preview->setReadOnly(true);
    l->addWidget(preview, 1);
    QString text = "Plan: " + plan.id().toString() + "\nPublication: " + plan.publicationId().toString() +
                   "\nWorkspace: " + plan.context().workspaceId.toString() +
                   "\nDigest: " + QString::fromLatin1(plan.digest()) +
                   "\nExpires: " + plan.expiresAt().toString(Qt::ISODate) + "\n";
    int n = 0;
    for (const auto &s : plan.steps()) {
        text += "\n" + QString::number(++n) + ". " + s.setting.description +
                "\nTarget: " + s.target.identity + " · " + s.target.adapterId + " · firmware " +
                s.target.firmware + "\nResource: " + s.nativeResourceId + "\nBefore:\n" +
                QString::fromUtf8(QJsonDocument(s.before).toJson(QJsonDocument::Indented)) + "After:\n" +
                QString::fromUtf8(QJsonDocument(s.after).toJson(QJsonDocument::Indented)) + "Risks:\n" +
                s.setting.risks.join('\n') + "\nRecovery: " +
                (s.setting.reversible ? "only this owned setting, after fresh identity and state checks"
                                      : "not safely reversible") +
                "\n";
    }
    text += "\nPartial success can interrupt connectivity. Recovery may fail if a device becomes "
            "unreachable, permissions expire or another administrator changes a setting. No external ingress "
            "is proven by configuration alone.\n";
    text += "\nPreflight:\n" + preflight.failures.join('\n');
    for (const auto &step : preflight.steps)
        text += "\n" + step.stepId.toString() + " · " + (step.ready ? "ready" : "blocked") + "\n" +
                step.failures.join('\n') + "\n" + step.warnings.join('\n');
    auto risk = assessChangeRisk(plan);
    text += "\nConfiguration reversible: " +
            QString(risk.configurationReversible ? "supported owned resources" : "not fully supported") +
            "\nAutomatic compensation: " +
            QString(risk.automaticCompensationAllowed ? "fresh review and exact readback required"
                                                      : "unavailable for one or more steps") +
            "\n";
    for (const auto &item : risk.risks)
        text += "• " + item.explanation + "\n";
    text += risk.manualRecovery.join('\n');
    preview->setPlainText(text);
    auto *ack = new QCheckBox(QObject::tr("I approve these exact changes and the listed recovery limits."));
    l->addWidget(ack);
    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Apply | QDialogButtonBox::Cancel);
    l->addWidget(buttons);
    auto *apply = buttons->button(QDialogButtonBox::Apply);
    buttons->button(QDialogButtonBox::Cancel)->setDefault(true);
    auto update = [&] {
        auto age = preflight.checkedAt.msecsTo(QDateTime::currentDateTimeUtc());
        bool fresh = plan.validate() && preflight.ready() && age >= 0 && age <= 30000;
        apply->setEnabled(fresh && ack->isChecked());
        status->setText(fresh ? QObject::tr("Review every target, before/after state and risk. Approval "
                                            "authorizes one ordered execution.")
                              : QObject::tr("Preflight is blocked or expired. Cancel, refresh observations "
                                            "and prepare a new preview."));
    };
    QObject::connect(ack, &QCheckBox::toggled, &dialog, update);
    QTimer timer;
    QObject::connect(&timer, &QTimer::timeout, &dialog, update);
    timer.start(500);
    update();
    QObject::connect(apply, &QPushButton::clicked, &dialog, [&] {
        if (apply->isEnabled())
            dialog.accept();
    });
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted)
        return Result<ChangeApproval>::failure(
            {ErrorCode::Cancelled, "Network change preview cancelled.", false, "change_review"});
    return ChangeApproval::issue(plan, preflight, ack->isChecked());
}
} // namespace netraxis
