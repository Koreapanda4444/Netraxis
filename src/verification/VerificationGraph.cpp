#include "VerificationGraph.h"
#include <QSet>
#include <QJsonArray>
namespace netraxis {
Status VerificationGraph::validate() const {
    auto invalid = [] {
        return Status::failure({ErrorCode::InvalidInput,
                                "Verification graph has duplicate, missing or cyclic prerequisites.", false,
                                "verification_graph"});
    };
    if (nodes.isEmpty() || nodes.size() > 32)
        return invalid();
    QSet<QUuid> ids;
    for (const auto &n : nodes) {
        if (n.id.isNull() || ids.contains(n.id) || int(n.kind) < 0 || int(n.kind) > 10 || n.label.isEmpty() ||
            n.label.size() > 512 || n.dependencies.size() > 16)
            return invalid();
        ids << n.id;
    }
    for (const auto &n : nodes) {
        QSet<QUuid> unique;
        for (const auto &d : n.dependencies) {
            if (d.nodeId == n.id || !ids.contains(d.nodeId) || unique.contains(d.nodeId) ||
                int(d.policy) < 0 || int(d.policy) > 1)
                return invalid();
            unique << d.nodeId;
        }
    }
    QSet<QUuid> ordered;
    while (ordered.size() < nodes.size()) {
        bool progress = false;
        for (const auto &n : nodes) {
            if (ordered.contains(n.id))
                continue;
            bool ready = true;
            for (const auto &d : n.dependencies)
                ready &= ordered.contains(d.nodeId);
            if (ready) {
                ordered << n.id;
                progress = true;
            }
        }
        if (!progress)
            return invalid();
    }
    return success();
}
VerificationGraph networkVerificationGraph(const ProbeSpec &s) {
    VerificationGraph graph;
    auto id = [&](const char *key) { return QUuid::createUuidV5(s.id, key); };
    if (s.kind == ProbeKind::Dns && s.resolverAddress.isEmpty()) {
        graph.nodes = {
            {id("dns"), ProbeKind::Dns, "System resolver; independent of link due to caches and hosts", {}}};
        return graph;
    }
    auto link = id("link"), address = id("address"), route = id("route"), gateway = id("gateway");
    graph.nodes = {
        {link, ProbeKind::Link, "Native link", {}},
        {address, ProbeKind::Address, "Assigned source address", {{link, DependencyPolicy::UnlessFailed}}},
        {route, ProbeKind::Route, "Destination route", {{address, DependencyPolicy::UnlessFailed}}},
        {gateway, ProbeKind::Gateway, "Selected gateway echo", {{route, DependencyPolicy::RequirePass}}}};
    if (s.kind == ProbeKind::Link)
        graph.nodes.resize(1);
    else if (s.kind == ProbeKind::Address)
        graph.nodes.resize(2);
    else if (s.kind == ProbeKind::Route)
        graph.nodes.resize(3);
    if (s.kind != ProbeKind::Gateway && s.kind != ProbeKind::Route && s.kind != ProbeKind::Link &&
        s.kind != ProbeKind::Address)
        graph.nodes << VerificationNode{id("target"),
                                        s.kind,
                                        probeKindName(s.kind) + " target check",
                                        {{link, DependencyPolicy::UnlessFailed},
                                         {address, DependencyPolicy::UnlessFailed},
                                         {route, DependencyPolicy::UnlessFailed}}};
    return graph;
}
Result<DiagnosticRun> executeVerificationGraph(
    const ProbeSpec &spec, const VerificationGraph &graph,
    const std::function<ProbeResult(const VerificationNode &, const TaskContext &)> &probe,
    const TaskContext &task) {
    auto valid = spec.validate();
    if (!valid)
        return Result<DiagnosticRun>::failure(valid.error());
    valid = graph.validate();
    if (!valid)
        return Result<DiagnosticRun>::failure(valid.error());
    DiagnosticRun run;
    run.context = spec.context;
    run.startedAt = QDateTime::currentDateTimeUtc();
    QMap<QUuid, ProbeResult> results;
    while (results.size() < graph.nodes.size())
        for (const auto &node : graph.nodes) {
            if (results.contains(node.id))
                continue;
            bool dependenciesReady = true;
            for (const auto &d : node.dependencies)
                dependenciesReady &= results.contains(d.nodeId);
            if (!dependenciesReady)
                continue;
            QStringList blockers;
            for (const auto &d : node.dependencies) {
                auto outcome = results.value(d.nodeId).outcome;
                bool accepted =
                    outcome == ProbeOutcome::Passed ||
                    (d.policy == DependencyPolicy::UnlessFailed && outcome == ProbeOutcome::Inconclusive);
                if (!accepted)
                    blockers << d.nodeId.toString() + " · " + probeOutcomeName(outcome);
            }
            ProbeResult result;
            auto ready = task.check();
            if (!ready) {
                result = probeResult(spec, node.kind, "Verification task deadline / cancellation");
                finishProbe(result, ProbeOutcome::Cancelled, "No further probe was sent.", ready.error());
            } else if (!blockers.isEmpty()) {
                result = probeResult(spec, node.kind, "Dependency evaluation; no probe sent");
                result.evidence.kind = EvidenceKind::Inferred;
                finishProbe(result, ProbeOutcome::Skipped,
                            "Prerequisite did not permit this probe: " + blockers.join("; "));
            } else {
                try {
                    result = probe(node, task);
                } catch (...) {
                    result = probeResult(spec, node.kind, "Provider failure");
                    finishProbe(
                        result, ProbeOutcome::Inconclusive,
                        "The diagnostic provider failed without a valid result.",
                        Error{ErrorCode::Internal, "Probe provider failure.", false, "verification_graph"});
                }
                if (!result.validate() || result.kind != node.kind || result.requestId != spec.id ||
                    result.evidence.subjectId != spec.context.workspaceId) {
                    result = probeResult(spec, node.kind, "Invalid provider result");
                    finishProbe(result, ProbeOutcome::Inconclusive,
                                "A malformed or mismatched provider result was discarded.",
                                Error{ErrorCode::CorruptData, "Probe provenance did not match the graph.",
                                      false, "verification_graph"});
                }
            }
            QJsonArray dependencies;
            for (const auto &d : node.dependencies)
                dependencies << QJsonObject{{"node", d.nodeId.toString()}, {"policy", int(d.policy)}};
            result.metrics.insert("graphNode", node.id.toString());
            result.metrics.insert("graphLabel", node.label);
            result.metrics.insert("dependencies", dependencies);
            results.insert(node.id, result);
            run.results << result;
        }
    run.completedAt = QDateTime::currentDateTimeUtc();
    for (const auto &r : run.results)
        if (r.completedAt > run.completedAt)
            run.completedAt = r.completedAt;
    valid = run.validate();
    return valid ? Result<DiagnosticRun>::success(run) : Result<DiagnosticRun>::failure(valid.error());
}
} // namespace netraxis
