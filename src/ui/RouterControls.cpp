#include "RouterControls.h"
#include <QCheckBox>
#include <QComboBox>
#include <QDoubleSpinBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <QTimer>
namespace netraxis {
namespace {
QLabel *label(const QString &text) {
    auto *value = new QLabel(text);
    value->setTextFormat(Qt::PlainText);
    value->setWordWrap(true);
    return value;
}
} // namespace
RouterControls::RouterControls(QWidget *parent) : QWidget(parent), layout_(new QVBoxLayout(this)) {
    setObjectName("routerControls");
    clear();
}
void RouterControls::clear() {
    while (auto *item = layout_->takeAt(0)) {
        delete item->widget();
        delete item;
    }
    layout_->addWidget(label(tr("No fresh router settings schema is available.")));
}
void RouterControls::setReport(const RouterProbeReport &report, const QString &adapterId,
                               std::optional<RouterCall> call) {
    clear();
    if (report.schemas.isEmpty())
        return;
    auto *placeholder = layout_->takeAt(0);
    delete placeholder->widget();
    delete placeholder;
    auto *showUnavailable = new QCheckBox(tr("Show unavailable settings"));
    layout_->addWidget(showUnavailable);
    for (const auto &schema : report.schemas) {
        if (schema.adapterId != adapterId || !schema.validate())
            continue;
        auto found =
            std::find_if(report.capabilities.cbegin(), report.capabilities.cend(),
                         [&](const auto &capability) { return capability.kind == schema.capability; });
        bool writable = found != report.capabilities.cend() && found->canWrite && found->evidence &&
                        found->evidence->freshness() == Freshness::Fresh &&
                        found->state.availability == Availability::Supported &&
                        (found->state.verification == Verification::Healthy ||
                         found->state.verification == Verification::Degraded);
        QString reason = writable ? tr("Edit a draft and validate it against this adapter's schema.")
                         : found == report.capabilities.cend() ? tr("This feature has not been reported.")
                                                               : found->state.reason;
        if (reason.isEmpty() && !writable)
            reason = tr("This feature is read only or unavailable in the current session.");
        auto *group = new QGroupBox(schema.title + tr(" — draft"));
        group->setObjectName("schema_" + schema.id);
        auto *form = new QFormLayout(group);
        form->addRow(label(schema.description));
        form->addRow(label(reason));
        QMap<QString, QWidget *> editors;
        QMap<QString, QCheckBox *> includes;
        for (const auto &field : schema.fields) {
            QWidget *editor = nullptr;
            if (field.type == RouterFieldType::Boolean) {
                auto *box = new QCheckBox;
                box->setChecked(field.defaultValue && field.defaultValue->toBool());
                editor = box;
            } else if (field.type == RouterFieldType::Integer || field.type == RouterFieldType::Port) {
                auto *spin = new QDoubleSpinBox;
                spin->setDecimals(0);
                spin->setRange(
                    field.type == RouterFieldType::Port ? qMax<qint64>(1, field.minimum) : field.minimum,
                    field.type == RouterFieldType::Port ? qMin<qint64>(65535, field.maximum) : field.maximum);
                if (field.defaultValue)
                    spin->setValue(field.defaultValue->toDouble());
                editor = spin;
            } else if (field.type == RouterFieldType::Choice) {
                auto *choice = new QComboBox;
                choice->addItems(field.choices);
                if (field.defaultValue)
                    choice->setCurrentText(field.defaultValue->toString());
                editor = choice;
            } else {
                auto *text = new QLineEdit;
                text->setMaxLength(field.maximumLength);
                if (field.defaultValue)
                    text->setText(field.defaultValue->toString());
                editor = text;
            }
            editor->setObjectName("routerField_" + field.id);
            editor->setToolTip("<qt>" + field.description.toHtmlEscaped() + "</qt>");
            editor->setEnabled(writable && !field.readOnly);
            editors.insert(field.id, editor);
            auto *container = new QWidget;
            auto *line = new QHBoxLayout(container);
            line->setContentsMargins(0, 0, 0, 0);
            if (!field.required && !field.readOnly) {
                auto *include = new QCheckBox(tr("Include"));
                include->setChecked(field.defaultValue.has_value());
                include->setEnabled(writable);
                editor->setEnabled(writable && include->isChecked());
                connect(include, &QCheckBox::toggled, editor, &QWidget::setEnabled);
                includes.insert(field.id, include);
                line->addWidget(include);
            }
            line->addWidget(editor);
            form->addRow(label(field.label + (field.required ? " *" : "")), container);
        }
        auto *validate =
            new QPushButton(schema.adapterId == "openwrt" ? tr("Review change…") : tr("Validate draft"));
        validate->setObjectName("validate_" + schema.id);
        validate->setEnabled(writable);
        auto *result = label({});
        result->setObjectName("validation_" + schema.id);
        form->addRow(validate);
        form->addRow(result);
        const auto binding = call ? std::optional(schemaTarget(*call, report, schema)) : std::nullopt;
        const auto evidence =
            found != report.capabilities.cend() ? found->evidence : std::optional<Evidence>{};
        auto *expiry = new QTimer(group);
        expiry->setInterval(1000);
        connect(expiry, &QTimer::timeout, group, [group, result, evidence] {
            if (!evidence || evidence->freshness() != Freshness::Fresh) {
                group->setEnabled(false);
                result->setText(tr("The capability evidence expired. Refresh this router before editing."));
            }
        });
        if (writable)
            expiry->start();
        connect(validate, &QPushButton::clicked, this,
                [this, schema, editors, includes, result, evidence, call, report, binding] {
                    if (!evidence || evidence->freshness() != Freshness::Fresh) {
                        result->setText(tr("Refresh this router before validating its settings."));
                        return;
                    }
                    QJsonObject values;
                    for (const auto &field : schema.fields) {
                        if (field.readOnly ||
                            (includes.contains(field.id) && !includes.value(field.id)->isChecked()))
                            continue;
                        auto *editor = editors.value(field.id);
                        if (auto *box = qobject_cast<QCheckBox *>(editor))
                            values.insert(field.id, box->isChecked());
                        else if (auto *spin = qobject_cast<QDoubleSpinBox *>(editor))
                            values.insert(field.id, spin->value());
                        else if (auto *choice = qobject_cast<QComboBox *>(editor))
                            values.insert(field.id, choice->currentText());
                        else
                            values.insert(field.id, qobject_cast<QLineEdit *>(editor)->text());
                    }
                    auto current = resolver_ ? resolver_()
                                   : call    ? Result<RouterCall>::success(*call)
                                             : Result<RouterCall>::failure({ErrorCode::Conflict,
                                                                            "No router context is selected.",
                                                                            false, "router_schema"});
                    auto validated = binding ? current ? validateRouterDraft(*binding, current.value(),
                                                                             report, schema, values)
                                                       : Result<QJsonObject>::failure(current.error())
                                             : validateRouterSettings(schema, values);
                    result->setText(validated ? (schema.adapterId == "openwrt"
                                                     ? tr("Draft validated. Reading before state for review; "
                                                          "nothing has been applied.")
                                                     : tr("Draft validated. No changes have been submitted."))
                                              : validated.error().message);
                    if (validated)
                        emit draftValidated(schema, validated.value());
                });
        if (!writable) {
            group->hide();
            connect(showUnavailable, &QCheckBox::toggled, group, &QWidget::setVisible);
        }
        layout_->addWidget(group);
    }
    layout_->addStretch();
}
} // namespace netraxis
