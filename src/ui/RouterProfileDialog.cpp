#include "RouterPage.h"
#include "routers/RouterRegistry.h"
#include <QCheckBox>
#include <QComboBox>
#include <QDialog>
#include <QDialogButtonBox>
#include <QFileDialog>
#include <QFile>
#include <QFormLayout>
#include <QLineEdit>
#include <QLabel>
#include <QListWidget>
#include <QPushButton>
#include <QSpinBox>
namespace netraxis {
void RouterPage::editProfile(bool create) {
    auto *repository = coordinator_.repository();
    if (!repository)
        return;
    auto workspaces = repository->workspaces();
    auto profiles = repository->registeredRouters();
    if (!workspaces || workspaces.value().isEmpty() || !profiles) {
        message_->setText(tr("Create a workspace first."));
        return;
    }
    RouterProfile profile;
    RouterPreferences preferences;
    RouterAccessPolicy policy;
    if (!create) {
        for (const auto &candidate : profiles.value())
            if (candidate.id == selectedId())
                profile = candidate;
        if (profile.id.isNull())
            return;
        auto p = repository->routerPreferences(profile.id);
        auto t = repository->routerAccessPolicy(profile.id);
        if (!p || !t)
            return;
        preferences = p.value();
        policy = t.value();
    } else {
        profile.id = QUuid::createUuid();
        profile.adapterId = "manual";
        profile.workspaceId = workspaces.value().first().id;
        preferences.routerId = profile.id;
    }
    const auto original = profile;
    const auto originalPreferences = preferences;
    const auto originalPolicy = policy;
    QDialog dialog(this);
    dialog.setWindowTitle(create ? tr("Register router") : tr("Edit router profile"));
    QFormLayout form(&dialog);
    QLineEdit name(profile.name), alias(preferences.alias), endpoint(profile.endpoint.toString()),
        principal(preferences.principal), pin(QString::fromLatin1(policy.pinnedCertificateSha256));
    name.setMaxLength(256);
    alias.setMaxLength(256);
    endpoint.setMaxLength(2048);
    principal.setMaxLength(256);
    pin.setMaxLength(64);
    endpoint.setPlaceholderText("https://192.168.1.1/ubus");
    QComboBox adapter, owner;
    for (const auto &candidate : coordinator_.registry().candidates())
        adapter.addItem(candidate.name, candidate.id);
    adapter.setCurrentIndex(adapter.findData(profile.adapterId));
    for (const auto &workspace : workspaces.value())
        owner.addItem(workspace.name, workspace.id);
    owner.setCurrentIndex(owner.findData(profile.workspaceId));
    owner.setEnabled(create);
    QListWidget links;
    for (const auto &workspace : workspaces.value()) {
        auto *item = new QListWidgetItem(workspace.name, &links);
        item->setData(Qt::UserRole, workspace.id);
        auto linked = repository->linkedRouters(workspace.id);
        item->setCheckState((linked && linked.value().contains(profile.id)) ||
                                    workspace.id == profile.workspaceId
                                ? Qt::Checked
                                : Qt::Unchecked);
    }
    QCheckBox enabled(tr("Enabled")), reconnect(tr("Reconnect on the same approved network")),
        reauthenticate(tr("Automatically renew expired HTTPS sessions using saved credentials")),
        http(tr("I accept unencrypted HTTP management")),
        httpSecrets(tr("I accept sending credentials over unencrypted HTTP"));
    enabled.setChecked(preferences.enabled);
    reconnect.setChecked(preferences.autoReconnect);
    reauthenticate.setChecked(preferences.autoReauthenticate);
    http.setChecked(profile.plaintextAcknowledged);
    httpSecrets.setChecked(policy.allowHttpCredentials);
    QSpinBox timeout;
    timeout.setRange(100, 10000);
    timeout.setValue(policy.timeoutMs);
    timeout.setSuffix(" ms");
    QPushButton ca(tr("Import custom CA certificate…")), clearCa(tr("Remove custom CA"));
    connect(&ca, &QPushButton::clicked, &dialog, [&] {
        auto path = QFileDialog::getOpenFileName(&dialog, tr("Select PEM CA certificates"));
        QFile file(path);
        if (!path.isEmpty() && file.open(QIODevice::ReadOnly) && file.size() <= 65536) {
            policy.customCaPem = file.readAll();
            ca.setText(tr("Custom CA selected"));
        }
    });
    connect(&clearCa, &QPushButton::clicked, &dialog, [&] {
        policy.customCaPem.clear();
        ca.setText(tr("Import custom CA certificate…"));
    });
    form.addRow(tr("Name"), &name);
    form.addRow(tr("Alias"), &alias);
    form.addRow(tr("Exact management API URL"), &endpoint);
    form.addRow(tr("Adapter"), &adapter);
    form.addRow(tr("Account"), &principal);
    form.addRow(tr("Owning workspace"), &owner);
    form.addRow(tr("Linked workspaces"), &links);
    for (auto *box : {&enabled, &reconnect, &reauthenticate, &http, &httpSecrets})
        form.addRow(box);
    form.addRow(tr("Additional TLS certificate SHA-256 pin"), &pin);
    form.addRow(&ca);
    form.addRow(&clearCa);
    form.addRow(tr("Connection timeout"), &timeout);
    QDialogButtonBox buttons(QDialogButtonBox::Save | QDialogButtonBox::Cancel);
    form.addRow(&buttons);
    connect(&buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    connect(&buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    if (dialog.exec() != QDialog::Accepted)
        return;
    profile.name = name.text().trimmed();
    profile.endpoint = QUrl(endpoint.text().trimmed());
    profile.adapterId = adapter.currentData().toString();
    profile.workspaceId = owner.currentData().toUuid();
    profile.plaintextAcknowledged = http.isChecked();
    preferences.alias = alias.text().trimmed();
    preferences.principal = principal.text().trimmed();
    preferences.enabled = enabled.isChecked();
    preferences.autoReconnect = reconnect.isChecked();
    preferences.autoReauthenticate = reauthenticate.isChecked();
    preferences.allowHttpCredentials = httpSecrets.isChecked();
    policy.allowHttpCredentials = httpSecrets.isChecked();
    policy.pinnedCertificateSha256 = pin.text().trimmed().toLatin1().toLower();
    policy.timeoutMs = timeout.value();
    if (!original.credentialRef.isEmpty() &&
        (original.endpoint != profile.endpoint || original.adapterId != profile.adapterId ||
         originalPreferences.principal != preferences.principal ||
         originalPolicy.toJson() != policy.toJson())) {
        message_->setText(
            tr("Forget the saved password before changing the endpoint, adapter, account or trust policy."));
        return;
    }
    QVector<QUuid> selected{profile.workspaceId};
    for (int i = 0; i < links.count(); ++i)
        if (links.item(i)->checkState() == Qt::Checked &&
            !selected.contains(links.item(i)->data(Qt::UserRole).toUuid()))
            selected << links.item(i)->data(Qt::UserRole).toUuid();
    auto valid = policy.validate();
    if (!valid) {
        message_->setText(valid.error().message);
        return;
    }
    RouterRegistry registry(*repository);
    auto enrolled = registry.enroll(profile, preferences, selected, &policy);
    if (enrolled) {
        coordinator_.invalidate(profile.id);
        reload();
    } else
        message_->setText(enrolled.error().message);
}
} // namespace netraxis
