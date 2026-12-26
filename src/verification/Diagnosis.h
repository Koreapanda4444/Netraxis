#pragma once
#include "ProbeModels.h"
namespace netraxis {
enum class DiagnosisCertainty { RecordedObservation, PossibleCause, VerificationGap };
struct DiagnosisFinding {
    DiagnosisCertainty certainty = DiagnosisCertainty::VerificationGap;
    QString title, explanation;
    QVector<QUuid> probes, evidence;
};
QVector<DiagnosisFinding> explainDiagnostics(const DiagnosticRun &);
QString diagnosisCertaintyName(DiagnosisCertainty);
} // namespace netraxis
