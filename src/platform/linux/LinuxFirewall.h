#pragma once
#include "LinuxPlatform.h"
#include "Netlink.h"
#include <netinet/in.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nf_tables.h>
namespace netraxis {
struct LinuxNftSnapshot {
    QVector<NetlinkMessage> tables, chains, rules;
};
Result<LinuxNftSnapshot> linuxNftSnapshot(const TaskContext &context);
Result<Observation<FirewallInventory>> linuxFirewallInventory(const PlatformDescriptor &platform,
                                                              const TaskContext &context);
Result<PlatformChangeValue> linuxFirewallConfiguration(LinuxPlatform &platform, const QString &owner,
                                                       const TaskContext &context);
Status linuxApplyFirewall(LinuxPlatform &platform, const PlatformChange &change,
                          const PrivilegePermit &permit, const TaskContext &context);
} // namespace netraxis
