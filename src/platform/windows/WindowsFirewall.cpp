#include "WindowsCom.h"
#include "WindowsPlatform.h"
namespace netraxis {
Result<Observation<FirewallInventory>> WindowsPlatform::firewall(const TaskContext &context) {
    auto ready = context.check();
    if (!ready)
        return Result<Observation<FirewallInventory>>::failure(ready.error());
    ComApartment apartment;
    if (!apartment.valid())
        return Result<Observation<FirewallInventory>>::failure(
            comError(apartment.status, "Initialize firewall COM"));
    ComPtr<INetFwPolicy2> policy;
    auto code = CoCreateInstance(__uuidof(NetFwPolicy2), nullptr, CLSCTX_INPROC_SERVER,
                                 __uuidof(INetFwPolicy2), reinterpret_cast<void **>(policy.address()));
    if (FAILED(code))
        return Result<Observation<FirewallInventory>>::failure(comError(code, "Open firewall policy"));
    FirewallInventory value;
    std::optional<ErrorCode> partial;
    for (auto profile : {NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC}) {
        VARIANT_BOOL enabled = VARIANT_FALSE;
        code = policy->get_FirewallEnabled(profile, &enabled);
        const auto name = profile == NET_FW_PROFILE2_DOMAIN    ? "domain"
                          : profile == NET_FW_PROFILE2_PRIVATE ? "private"
                                                               : "public";
        if (SUCCEEDED(code))
            value.profiles.insert(name, enabled == VARIANT_TRUE);
        else
            partial = ErrorCode::PermissionDenied;
    }
    ComPtr<INetFwRules> rules;
    code = policy->get_Rules(rules.address());
    if (FAILED(code))
        return Result<Observation<FirewallInventory>>::failure(comError(code, "Read firewall rules"));
    ComPtr<IUnknown> unknown;
    code = rules->get__NewEnum(unknown.address());
    if (FAILED(code))
        return Result<Observation<FirewallInventory>>::failure(comError(code, "Enumerate firewall rules"));
    ComPtr<IEnumVARIANT> enumeration;
    code = unknown->QueryInterface(__uuidof(IEnumVARIANT), reinterpret_cast<void **>(enumeration.address()));
    if (FAILED(code))
        return Result<Observation<FirewallInventory>>::failure(comError(code, "Enumerate firewall rules"));
    VARIANT entry;
    VariantInit(&entry);
    ULONG fetched = 0;
    while ((code = enumeration->Next(1, &entry, &fetched)) == S_OK) {
        ready = context.check();
        if (!ready) {
            VariantClear(&entry);
            return Result<Observation<FirewallInventory>>::failure(ready.error());
        }
        if (value.rules.size() >= 100000) {
            VariantClear(&entry);
            return Result<Observation<FirewallInventory>>::failure(
                {ErrorCode::Conflict, "The firewall inventory exceeds its bounded result limit.", false,
                 "windows_firewall"});
        }
        ComPtr<INetFwRule> rule;
        if (entry.vt == VT_DISPATCH && entry.pdispVal &&
            SUCCEEDED(entry.pdispVal->QueryInterface(__uuidof(INetFwRule),
                                                     reinterpret_cast<void **>(rule.address())))) {
            FirewallRecord record;
            ScopedBstr name, group, local, remote, app, description, peers;
            long protocol = 0, profiles = 0;
            NET_FW_RULE_DIRECTION direction{};
            NET_FW_ACTION action{};
            VARIANT_BOOL enabled = VARIANT_FALSE;
            if (FAILED(rule->get_Name(name.address()))) {
                partial = ErrorCode::CorruptData;
                VariantClear(&entry);
                continue;
            }
            rule->get_Grouping(group.address());
            rule->get_LocalPorts(local.address());
            rule->get_RemotePorts(remote.address());
            rule->get_ApplicationName(app.address());
            rule->get_Description(description.address());
            rule->get_RemoteAddresses(peers.address());
            rule->get_Protocol(&protocol);
            rule->get_Profiles(&profiles);
            rule->get_Direction(&direction);
            rule->get_Action(&action);
            rule->get_Enabled(&enabled);
            record.nativeId = record.name = name.text();
            record.ownerTag = group.text();
            record.protocol = QString::number(protocol);
            record.localPorts = local.text();
            record.remotePorts = remote.text();
            record.application = app.text();
            record.direction = direction == NET_FW_RULE_DIR_IN ? "inbound" : "outbound";
            record.action = action == NET_FW_ACTION_ALLOW ? "allow" : "deny";
            record.enabled = enabled == VARIANT_TRUE;
            record.native = {{"profiles", int(profiles)},
                             {"description", description.text()},
                             {"remote_addresses", peers.text()}};
            value.rules.push_back(record);
        } else
            partial = ErrorCode::CorruptData;
        VariantClear(&entry);
    }
    if (FAILED(code))
        return Result<Observation<FirewallInventory>>::failure(comError(code, "Read firewall enumeration"));
    return Result<Observation<FirewallInventory>>::success(
        nativeObservation(value, descriptor(), "firewall", "Windows.INetFwPolicy2", partial));
}
} // namespace netraxis
