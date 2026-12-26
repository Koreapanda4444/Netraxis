#include "Diagnosis.h"
namespace netraxis {
QString diagnosisCertaintyName(DiagnosisCertainty c) {
    return c == DiagnosisCertainty::RecordedObservation ? "Recorded observation"
           : c == DiagnosisCertainty::PossibleCause     ? "Possible cause"
                                                        : "Verification gap";
}
QVector<DiagnosisFinding> explainDiagnostics(const DiagnosticRun &run) {
    QVector<DiagnosisFinding> out;
    if (!run.validate())
        return out;
    for (const auto &r : run.results) {
        auto add = [&](DiagnosisCertainty c, const QString &title, const QString &explanation) {
            out << DiagnosisFinding{c,
                                    title,
                                    "Recorded at " + r.completedAt.toString(Qt::ISODateWithMs) + " · " +
                                        explanation,
                                    {r.id},
                                    {r.evidence.id}};
        };
        if (r.outcome == ProbeOutcome::Skipped || r.outcome == ProbeOutcome::Cancelled) {
            add(DiagnosisCertainty::VerificationGap, probeKindName(r.kind) + " was not measured",
                r.details.join(" "));
            continue;
        }
        if (r.outcome == ProbeOutcome::Unsupported || r.outcome == ProbeOutcome::PermissionDenied) {
            add(DiagnosisCertainty::VerificationGap, probeKindName(r.kind) + " capability unavailable",
                r.error ? r.error->message : r.details.join(" "));
            continue;
        }
        if (r.evidence.kind != EvidenceKind::Observed && r.evidence.kind != EvidenceKind::DeviceReported) {
            add(DiagnosisCertainty::VerificationGap, "No direct observation for this conclusion",
                "Configured or inferred information does not establish a measured network response.");
            continue;
        }
        if (r.kind == ProbeKind::Link && r.outcome == ProbeOutcome::Failed) {
            add(DiagnosisCertainty::RecordedObservation, "Selected native interface reported down",
                "The observed interface was not operational. Upstream causes were not tested.");
            add(DiagnosisCertainty::PossibleCause, "Review the selected interface and its link",
                "Administrative state, physical link, driver or wireless association can explain this "
                "observation; the snapshot does not identify which cause applies.");
        } else if (r.kind == ProbeKind::Address && r.outcome == ProbeOutcome::Failed) {
            add(DiagnosisCertainty::RecordedObservation, "Requested local address was absent",
                "The current interface snapshot did not contain a valid selected source address of the "
                "requested family.");
            add(DiagnosisCertainty::PossibleCause, "Address configuration or lease state may differ",
                "The observation does not by itself establish a failed DHCP server or an IPv6 routing "
                "failure.");
        } else if (r.kind == ProbeKind::Route && r.outcome == ProbeOutcome::Failed)
            add(DiagnosisCertainty::RecordedObservation, "Native route inventory was empty",
                "No route was present in the complete observed inventory. Application proxies and later "
                "route changes are separate.");
        else if (r.kind == ProbeKind::Tcp && r.metrics.value("disposition") == "refused") {
            add(DiagnosisCertainty::RecordedObservation, "TCP connection attempt was refused",
                r.target + ":" + QString::number(r.port) + " rejected this connect attempt.");
            add(DiagnosisCertainty::PossibleCause, "Listener or filtering policy may reject connections",
                "A refused connection can result from no listener, a host reject rule or an intermediate "
                "policy. The probe does not distinguish those causes.");
        } else if (r.kind == ProbeKind::Tcp && r.metrics.value("disposition") == "timeout") {
            add(DiagnosisCertainty::RecordedObservation,
                "TCP connection did not complete before the deadline",
                "This is a measured timeout rather than a confirmed closed port.");
            add(DiagnosisCertainty::PossibleCause, "Path, filtering or silent endpoint remains unresolved",
                "The timeout cannot isolate routing, a firewall drop or an unresponsive endpoint.");
        } else if (r.kind == ProbeKind::Udp && r.outcome == ProbeOutcome::Inconclusive &&
                   r.metrics.value("datagramsSubmitted").toInt() == 1) {
            add(DiagnosisCertainty::RecordedObservation, "No matching UDP reply was recorded",
                "Only the submitted datagram and response window are established; no closed/offline "
                "conclusion follows.");
            add(DiagnosisCertainty::VerificationGap, "UDP application response contract is unknown",
                "Some services answer only a valid application request. A transport response is not proof of "
                "application readiness or authenticity.");
        } else if (r.kind == ProbeKind::Dns) {
            auto code = r.metrics.value("responseCode");
            if (code.isDouble() && code.toInt() != 0)
                add(DiagnosisCertainty::RecordedObservation, "Selected DNS server returned an error code",
                    "Response code " + QString::number(code.toInt()) +
                        " concerns this question and selected server view; it does not establish general "
                        "Internet failure.");
            else if (r.outcome == ProbeOutcome::Passed)
                add(DiagnosisCertainty::RecordedObservation,
                    "Name resolution produced requested-family addresses",
                    r.method + " returned the recorded address list.");
            else
                add(DiagnosisCertainty::VerificationGap, "DNS result is incomplete", r.details.join(" "));
            add(DiagnosisCertainty::VerificationGap, "DNS cache and server scope must remain explicit",
                r.metrics.value("cache").toString() +
                    ". System resolver output can include hosts files and OS-managed query families.");
        } else if (r.outcome == ProbeOutcome::Passed)
            add(DiagnosisCertainty::RecordedObservation,
                probeKindName(r.kind) + " check produced a positive observation", r.details.join(" "));
        else
            add(DiagnosisCertainty::VerificationGap, probeKindName(r.kind) + " remains unresolved",
                r.details.join(" "));
        if (r.kind == ProbeKind::Rtt)
            add(DiagnosisCertainty::VerificationGap, "ICMP statistics have a limited scope",
                "Echo non-response includes filtering and rate limiting. Jitter uses consecutive successful "
                "RTT values; it does not identify congestion or measure arbitrary application loss.");
    }
    return out;
}
} // namespace netraxis
