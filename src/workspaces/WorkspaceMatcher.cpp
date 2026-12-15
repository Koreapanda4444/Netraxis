#include "WorkspaceMatcher.h"
#include <algorithm>
#include <tuple>
namespace netraxis {
WorkspaceMatch WorkspaceMatcher::match(const NetworkEnvironment &environment,
                                       const QVector<WorkspaceProfile> &profiles) {
    WorkspaceMatch result;
    if (!environment.fresh()) {
        result.reason = environment.reason;
        return result;
    }
    for (const auto &profile : profiles) {
        if (!profile.workspace.enabled)
            continue;
        WorkspaceCandidate candidate{profile.workspace.id, profile.workspace.name, {}, {}};
        bool found = false;
        for (const auto &saved : profile.networks)
            for (const auto &current : environment.networks) {
                auto match = FingerprintScoring::compare(saved, current);
                auto rank = [](const FingerprintScore &score) {
                    return std::make_tuple(!score.conflict, score.automaticEligible, score.score);
                };
                if (!found || rank(match) > rank(candidate.match)) {
                    candidate.match = match;
                    candidate.networkDigest = current.digest();
                    found = true;
                }
            }
        if (!found)
            candidate.match.reasons << "No network has been remembered for this workspace.";
        if (profile.workspace.policy == WorkspacePolicy::ManualOnly) {
            candidate.match.automaticEligible = false;
            candidate.match.reasons << "This workspace requires manual selection.";
        }
        result.candidates.push_back(candidate);
    }
    std::sort(result.candidates.begin(), result.candidates.end(), [](const auto &a, const auto &b) {
        if (a.match.conflict != b.match.conflict)
            return !a.match.conflict;
        if (a.match.score != b.match.score)
            return a.match.score > b.match.score;
        return a.workspaceId.toString() < b.workspaceId.toString();
    });
    QVector<int> eligible;
    for (int i = 0; i < result.candidates.size(); ++i)
        if (result.candidates[i].match.automaticEligible)
            eligible.push_back(i);
    if (eligible.size() == 1) {
        const auto &best = result.candidates[eligible[0]];
        bool close = false;
        for (const auto &candidate : result.candidates)
            if (candidate.workspaceId != best.workspaceId && !candidate.match.conflict &&
                (candidate.match.score >= best.match.score - 15 ||
                 (candidate.match.strongAnchor && candidate.match.matchedKinds >= 3 &&
                  candidate.match.score >= 65)))
                close = true;
        if (!close) {
            result.kind = WorkspaceMatchKind::Recognized;
            result.workspaceId = best.workspaceId;
            result.reason = "A single workspace has sufficient independent network evidence.";
            return result;
        }
    }
    if (!eligible.isEmpty()) {
        result.kind = WorkspaceMatchKind::Ambiguous;
        result.reason = "Several workspaces match, or active connections belong to different environments. "
                        "Choose explicitly.";
    } else {
        result.kind = WorkspaceMatchKind::Unknown;
        result.reason = "Current evidence and workspace policies do not permit automatic selection. "
                        "Choose explicitly or remember this network.";
    }
    return result;
}
} // namespace netraxis
