#include "PublicationPlanner.h"
namespace netraxis {
PublicationDraft planServicePublication(const ServicePublishIntent &i, const ListeningService &s,
                                        const PublicationInputs &in) {
    PublicationDraft draft;
    draft.intent = i;
    draft.service = s;
    auto valid = i.validateFor(s);
    if (!valid) {
        draft.blockers << valid.error().message;
        return draft;
    }
    if (!in.graph.validate() || in.graph.workspaceId != i.context.workspaceId ||
        in.graph.environmentSignature != i.context.environmentSignature ||
        in.graph.networkGeneration != i.context.generation ||
        in.graph.capturedAt.msecsTo(QDateTime::currentDateTimeUtc()) < 0 ||
        in.graph.capturedAt.msecsTo(QDateTime::currentDateTimeUtc()) > 30000) {
        draft.blockers << "Topology belongs to another or stale network context. Refresh before planning.";
        return draft;
    }
    auto firewall = planHostFirewall(i, s, in.snapshot);
    if (!firewall) {
        draft.blockers << firewall.error().message;
        return draft;
    }
    if (i.scope == ServicePathScope::Lan) {
        bool scoped = false;
        if (in.snapshot.interfaces.observations)
            for (const auto &n : *in.snapshot.interfaces.observations)
                if (n.value.id == i.interfaceId)
                    for (const auto &a : n.value.addresses)
                        if (a.address && a.address->text() == i.targetAddress) {
                            auto subnet =
                                IpSubnet::parse(a.address->text() + "/" + QString::number(a.prefix));
                            if (subnet) {
                                scoped = true;
                                for (const auto &peer : i.allowedPeers)
                                    if (peer.prefix() < a.prefix || !subnet.value().contains(peer.network()))
                                        scoped = false;
                            }
                        }
        if (!scoped)
            draft.blockers
                << "LAN publication requires peer prefixes within the selected directly connected subnet.";
        draft.steps << firewall.value();
        draft.warnings
            << "LAN access still needs verification from a separate client; no Internet mapping is planned.";
        return draft;
    }
    const RouterTopologyFacts *server = nullptr;
    for (const auto &r : in.routers)
        if (r.routerId == i.firstRouterId)
            server = &r;
    auto capabilities = in.mappings.constFind(i.firstRouterId);
    auto stability = planStableTarget(
        i, s, in.snapshot, server, capabilities == in.mappings.cend() ? nullptr : &capabilities->capabilities,
        in.reservations);
    draft.blockers += stability.blockers;
    draft.warnings += stability.warnings;
    if (stability.reservation)
        draft.steps << *stability.reservation;
    draft.steps << firewall.value();
    auto target = IpAddress::parse(i.targetAddress).value();
    if (target.isV4()) {
        auto chain = traceRouterChain(in.graph, in.routers, i.firstRouterId);
        auto assessment = assessCgnat(chain, i.context, in.publicIp);
        if (!chain.publishablePath() || assessment.blocksAutomaticPublish) {
            draft.blockers += chain.uncertainties;
            draft.blockers += assessment.reasons;
            draft.blockers << "Automatic publication is blocked until CGNAT and every unmanaged upstream "
                              "segment are resolved.";
            return draft;
        }
        auto mappings = planMultiRouterMappings(i, s, chain, in.mappings);
        if (!mappings)
            draft.blockers << mappings.error().message;
        else
            draft.steps += mappings.value();
    } else {
        auto ipv6 = planIpv6Exposure(i, s, in.snapshot, in.ipv6Firewalls);
        draft.blockers += ipv6.blockers;
        draft.warnings += ipv6.warnings;
        draft.steps += ipv6.rules;
    }
    draft.warnings << "All steps require a current preflight and explicit approval. Actual external ingress "
                      "is unverified until an independent external check.";
    return draft;
}
} // namespace netraxis
