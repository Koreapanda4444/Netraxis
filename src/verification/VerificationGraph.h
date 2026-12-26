#pragma once
#include "ProbeModels.h"
#include <functional>
namespace netraxis {
enum class DependencyPolicy { RequirePass, UnlessFailed };
struct ProbeDependency {
    QUuid nodeId;
    DependencyPolicy policy = DependencyPolicy::RequirePass;
};
struct VerificationNode {
    QUuid id;
    ProbeKind kind = ProbeKind::Tcp;
    QString label;
    QVector<ProbeDependency> dependencies;
};
struct VerificationGraph {
    QVector<VerificationNode> nodes;
    Status validate() const;
};
VerificationGraph networkVerificationGraph(const ProbeSpec &);
Result<DiagnosticRun>
executeVerificationGraph(const ProbeSpec &, const VerificationGraph &,
                         const std::function<ProbeResult(const VerificationNode &, const TaskContext &)> &,
                         const TaskContext &);
} // namespace netraxis
