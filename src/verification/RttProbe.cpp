#include "RttProbe.h"
#include "platform/base/NativeEcho.h"
#include <QElapsedTimer>
#include <QThread>
#include <algorithm>
#include <cmath>
namespace netraxis {
Result<QJsonObject> rttStatistics(const QVector<ProbeSample> &samples) {
    if (samples.isEmpty() || samples.size() > 16)
        return Result<QJsonObject>::failure(
            {ErrorCode::InvalidInput, "Use 1–16 bounded echo samples.", false, "rtt_statistics"});
    QVector<double> values;
    int attempted = 0, errors = 0;
    double sum = 0, jitter = 0;
    for (const auto &s : samples) {
        if (s.outcome == ProbeOutcome::Passed) {
            if (!s.valueMs || !std::isfinite(*s.valueMs) || *s.valueMs < 0 || *s.valueMs > 60000)
                return Result<QJsonObject>::failure(
                    {ErrorCode::InvalidInput, "Invalid successful RTT sample.", false, "rtt_statistics"});
            if (!values.isEmpty())
                jitter += std::abs(*s.valueMs - values.last());
            values << *s.valueMs;
            sum += *s.valueMs;
            ++attempted;
        } else if (s.outcome == ProbeOutcome::Inconclusive || s.outcome == ProbeOutcome::Failed)
            ++attempted;
        else
            ++errors;
    }
    QJsonObject stats{
        {"attempted", attempted},
        {"responses", values.size()},
        {"errors", errors},
        {"lossMeaning",
         "ICMP echo non-response fraction; not a measurement of arbitrary application packet loss"},
        {"jitterMethod",
         "Mean absolute difference of consecutive successful RTT samples; gaps are not time-normalized"}};
    if (attempted)
        stats.insert("lossPercent", 100.0 * (attempted - values.size()) / attempted);
    if (!values.isEmpty()) {
        auto sorted = values;
        std::sort(sorted.begin(), sorted.end());
        double median = sorted.size() % 2 ? sorted[sorted.size() / 2]
                                          : (sorted[sorted.size() / 2 - 1] + sorted[sorted.size() / 2]) / 2;
        stats.insert("minimumMs", sorted.first());
        stats.insert("maximumMs", sorted.last());
        stats.insert("meanMs", sum / values.size());
        stats.insert("medianMs", median);
        if (values.size() > 1)
            stats.insert("jitterMs", jitter / (values.size() - 1));
    }
    return Result<QJsonObject>::success(stats);
}
ProbeResult verifyRtt(const ProbeSpec &input, const PlatformSnapshot &snapshot, const TaskContext &t) {
    auto s = input;
    auto r = probeResult(s, ProbeKind::Rtt, "Source-bound native ICMP echo sample series");
    auto valid = s.validate();
    auto target = IpAddress::parse(s.target);
    if (!valid || !target) {
        finishProbe(r, ProbeOutcome::Inconclusive, "Select one valid numeric echo target.",
                    valid ? std::optional<Error>{} : valid.error());
        return r;
    }
    if (s.sourceAddress.isEmpty()) {
        auto path = selectRoutePath(snapshot, target.value(), s.interfaceId);
        if (path.selected)
            s.interfaceId = path.selected->value.interfaceId;
        if (path.source)
            s.sourceAddress = path.source->text();
    }
    valid = validateProbeSource(s, snapshot);
    auto *i = probeInterface(s, snapshot);
    bool ok = false;
    quint32 index = i ? i->value.nativeId.toUInt(&ok) : 0;
    auto source = IpAddress::parse(s.sourceAddress);
    if (!valid || !source || !ok || !index) {
        finishProbe(r, ProbeOutcome::Unsupported,
                    "Native echo requires a fresh source and a numeric native interface index.",
                    valid ? std::optional<Error>{} : valid.error());
        return r;
    }
    r.source = s.sourceAddress;
    r.metrics = {{"requestedCount", s.sampleCount},
                 {"intervalMs", s.sampleIntervalMs},
                 {"intervalMeaning",
                  "Wait after each completed probe; spacing also includes response or timeout duration"},
                 {"perSampleTimeoutMs", qMin(2000, s.timeoutMs)},
                 {"timingUncertainty",
                  "Monotonic elapsed time; clock precision and scheduling error are not calibrated"}};
    QElapsedTimer total;
    total.start();
    std::optional<Error> failure;
    for (int n = 0; n < s.sampleCount; ++n) {
        auto ready = t.check();
        if (!ready) {
            failure = ready.error();
            break;
        }
        auto sample = nativeEcho(source.value(), target.value(), index, qMin(2000, s.timeoutMs), t);
        if (!sample) {
            auto outcome = probeErrorOutcome(sample.error());
            r.samples << ProbeSample{outcome, {}, sample.error().message};
            failure = sample.error();
            break;
        }
        auto outcome = sample.value().outcome == EchoOutcome::Responded ? ProbeOutcome::Passed
                                                                        : ProbeOutcome::Inconclusive;
        r.samples << ProbeSample{outcome, sample.value().roundTripMs, sample.value().detail};
        if (n + 1 < s.sampleCount) {
            QElapsedTimer gap;
            gap.start();
            while (gap.elapsed() < s.sampleIntervalMs) {
                auto check = t.check();
                if (!check) {
                    failure = check.error();
                    break;
                }
                QThread::msleep(25);
            }
            if (failure)
                break;
        }
    }
    r.elapsedMs = total.nsecsElapsed() / 1000000.0;
    auto stats = rttStatistics(r.samples);
    if (stats)
        for (auto it = stats.value().constBegin(); it != stats.value().constEnd(); ++it)
            r.metrics.insert(it.key(), it.value());
    if (failure)
        finishProbe(r, probeErrorOutcome(*failure),
                    "The sample series stopped; completed samples and capability errors are retained.",
                    failure);
    else
        finishProbe(
            r, r.metrics.value("responses").toInt() > 0 ? ProbeOutcome::Passed : ProbeOutcome::Inconclusive,
            "Echo statistics describe this bounded series. Silence can include filtering and rate limiting; "
            "it does not prove an offline host or a failed physical link.");
    return r;
}
} // namespace netraxis
