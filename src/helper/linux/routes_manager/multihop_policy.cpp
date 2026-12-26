#include "multihop_policy.h"

#include <algorithm>
#include <cctype>
#include <pwd.h>
#include <string>

#include "../nftables/nftablescontroller.h"

namespace multihop {

namespace {

constexpr uint16_t kWireGuardOverhead = 80;
constexpr uint16_t kOpenVpnUdpOverhead = 69;
constexpr uint16_t kOpenVpnTcpOverhead = 80;
constexpr uint16_t kXraySafeMtu = 1420;
constexpr uint16_t kXrayNestedMargin = 40;
constexpr uint16_t kTcpIpHeader = 40;
constexpr uint16_t kMinExitMtu = 576;
constexpr uint16_t kMtuWarnThreshold = 1280;

uint32_t defaultMarkForProtocol(CmdProtocolType protocol)
{
    switch (protocol) {
        case kCmdProtocolWireGuard: return 51820;
        case kCmdProtocolOpenvpn:
        case kCmdProtocolStunnelOrWstunnel: return 20310;
        case kCmdProtocolXray: return 20320;
        default: return 0;
    }
}

} // namespace

std::vector<HopPlan> buildHopPlans(const ConnectStatus &status,
                                   uint16_t baseMtu,
                                   std::vector<std::string> *warnings)
{
    std::vector<HOP_ADAPTER_INFO> source = status.hops;
    if (source.empty() && status.isConnected) {
        HOP_ADAPTER_INFO legacy;
        legacy.adapter = status.vpnAdapter;
        legacy.remoteIp = status.connectedIp.isValid() ? status.connectedIp : status.remoteIp;
        legacy.protocol = status.protocol;
        legacy.fwmark = defaultMarkForProtocol(status.protocol);
        legacy.isSubTransport = status.protocol == kCmdProtocolStunnelOrWstunnel;
        source.push_back(legacy);
    }
    if (source.size() > kMaxHops) {
        source.resize(kMaxHops);
    }

    std::vector<HopPlan> plans;
    plans.reserve(source.size());
    uint16_t parentMtu = baseMtu;
    for (size_t i = 0; i < source.size(); ++i) {
        const HOP_ADAPTER_INFO &src = source[i];
        HopPlan plan;
        plan.protocol = src.protocol;
        if (source.size() == 1) {
            // A one-hop partial chain (Entry/Buffer only) is not a legacy single-hop connection;
            // preserve its role so the global rules can keep the next hop out of main's host routes.
            plan.role = (src.role == HopRole::Entry || src.role == HopRole::Buffer) ? src.role : HopRole::Single;
        } else if (src.role != HopRole::Single) {
            plan.role = src.role;
        } else {
            plan.role = (i == 0 ? HopRole::Entry
                                : (i + 1 == source.size() ? HopRole::Exit : HopRole::Buffer));
        }
        plan.interfaceName = src.adapter.adapterName;
        plan.parentInterface = (i == 0) ? status.defaultAdapter.adapterName : source[i - 1].adapter.adapterName;
        plan.remoteIp = src.remoteIp.isValid() ? src.remoteIp.toString() : std::string();
        plan.mark = src.fwmark != 0 ? src.fwmark : defaultMarkForProtocol(src.protocol);
        plan.table = kTableHopBase + static_cast<uint32_t>(i);
        plan.parentTable = (i == 0) ? kTableUplink : kTableHopBase + static_cast<uint32_t>(i - 1);
        plan.isSubTransport = src.isSubTransport;

        uint16_t mtu = 0;
        if (src.protocol == kCmdProtocolXray) {
            mtu = (i == 0) ? std::min<uint16_t>(baseMtu, kXraySafeMtu)
                           : std::min<uint16_t>(static_cast<uint16_t>(parentMtu > kXrayNestedMargin ? parentMtu - kXrayNestedMargin : 0),
                                                kXraySafeMtu);
        } else if (src.protocol == kCmdProtocolWireGuard) {
            mtu = parentMtu > kWireGuardOverhead ? static_cast<uint16_t>(parentMtu - kWireGuardOverhead) : 0;
        } else if (src.protocol == kCmdProtocolStunnelOrWstunnel) {
            mtu = parentMtu > kOpenVpnTcpOverhead ? static_cast<uint16_t>(parentMtu - kOpenVpnTcpOverhead) : 0;
        } else {
            const bool openvpnTcp = src.isSubTransport;
            const uint16_t overhead = openvpnTcp ? kOpenVpnTcpOverhead : kOpenVpnUdpOverhead;
            mtu = parentMtu > overhead ? static_cast<uint16_t>(parentMtu - overhead) : 0;
        }
        if (mtu < kMinExitMtu) {
            mtu = kMinExitMtu;
        }
        plan.mtu = mtu;
        plan.mss = static_cast<uint16_t>(mtu > kTcpIpHeader ? mtu - kTcpIpHeader : 0);
        if (warnings != nullptr && mtu < kMtuWarnThreshold) {
            warnings->push_back("hop " + std::to_string(i) + " MTU " + std::to_string(mtu) +
                                " is below recommended " + std::to_string(kMtuWarnThreshold));
        }
        parentMtu = mtu;
        plans.push_back(std::move(plan));
    }
    return plans;
}

std::vector<std::vector<std::string>> buildHopRouteCommands(const ConnectStatus &status,
                                                            const std::vector<HopPlan> &hops,
                                                            size_t fromHop)
{
    std::vector<std::vector<std::string>> cmds;
    for (size_t i = fromHop; i < hops.size(); ++i) {
        const HopPlan &hop = hops[i];
        const std::string markStr = std::to_string(hop.mark);
        const std::string tableStr = std::to_string(hop.table);
        const std::string parentTableStr = std::to_string(hop.parentTable);

        if (hop.mark != 0) {
            cmds.push_back({"rule", "add", "priority", std::to_string(kMarkPriorityBase + i * 10),
                            "fwmark", markStr, "lookup", parentTableStr});
        }
        if (hop.isSubTransport) {
            if (const struct passwd *pw = getpwnam(WS_PRODUCT_NAME_LOWER)) {
                const std::string uid = std::to_string(pw->pw_uid);
                cmds.push_back({"rule", "add", "priority", std::to_string(kUidPriorityBase + i * 10),
                                "uidrange", uid + "-" + uid, "lookup", parentTableStr});
            }
        }
        if (!hop.remoteIp.empty()) {
            if (i == 0) {
                const std::string gateway = status.defaultAdapter.gatewayIp.isValid()
                                                ? status.defaultAdapter.gatewayIp.toString()
                                                : std::string();
                if (!gateway.empty() && !hop.parentInterface.empty()) {
                    cmds.push_back({"route", "replace", hop.remoteIp + "/32", "via", gateway,
                                    "dev", hop.parentInterface, "table", parentTableStr});
                } else if (!hop.parentInterface.empty()) {
                    cmds.push_back({"route", "replace", hop.remoteIp + "/32", "dev",
                                    hop.parentInterface, "table", parentTableStr});
                }
            } else if (!hop.parentInterface.empty()) {
                cmds.push_back({"route", "replace", hop.remoteIp + "/32", "dev", hop.parentInterface,
                                "table", parentTableStr});
            }
        }
        if (!hop.interfaceName.empty()) {
            cmds.push_back({"route", "replace", "default", "dev", hop.interfaceName, "table", tableStr});
        }
    }
    if (fromHop == 0 && !status.defaultAdapter.adapterName.empty()) {
        const std::string gateway = status.defaultAdapter.gatewayIp.isValid()
                                        ? status.defaultAdapter.gatewayIp.toString()
                                        : std::string();
        if (!gateway.empty()) {
            cmds.push_back({"route", "replace", "default", "via", gateway,
                            "dev", status.defaultAdapter.adapterName,
                            "table", std::to_string(kTableUplink)});
        } else {
            cmds.push_back({"route", "replace", "default", "dev", status.defaultAdapter.adapterName,
                            "table", std::to_string(kTableUplink)});
        }
    }
    return cmds;
}

std::vector<std::vector<std::string>> buildGlobalRuleCommands(const std::vector<HopPlan> &hops)
{
    std::vector<std::vector<std::string>> cmds;
    const uint32_t exitTable = hops.empty() ? kTableUplink : hops.back().table;
    static const char *lanCidrs[] = {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                     "169.254.0.0/16", "224.0.0.0/4"};
    for (size_t i = 0; i < sizeof(lanCidrs) / sizeof(lanCidrs[0]); ++i) {
        cmds.push_back({"rule", "add", "priority", std::to_string(kLanPriority + i),
                        "to", lanCidrs[i], "lookup", "main"});
    }
    // During a partial multi-hop build (no Exit hop yet), main's host routes can include an
    // endpoint route installed by another connection (e.g. an upstream WireGuard monitor). Letting
    // main win would send the next hop's handshake directly out the physical adapter instead of
    // through the hop we just brought up. Only the full chain (or a true single-hop connection)
    // keeps the main suppress rule.
    const bool isPartialChain = !hops.empty() &&
                                (hops.back().role == HopRole::Entry || hops.back().role == HopRole::Buffer);
    if (!isPartialChain) {
        cmds.push_back({"rule", "add", "priority", std::to_string(kMainSuppressPriority),
                        "lookup", "main", "suppress_prefixlength", "0"});
    }
    cmds.push_back({"rule", "add", "priority", std::to_string(kExitPriority),
                    "lookup", std::to_string(exitTable)});
    cmds.push_back({"rule", "add", "priority", std::to_string(kUnreachablePriority), "unreachable"});
    return cmds;
}

std::vector<std::vector<std::string>> buildClearCommands()
{
    std::vector<std::vector<std::string>> cmds;
    for (uint32_t p = 8100; p <= 8330; ++p) {
        cmds.push_back({"rule", "del", "priority", std::to_string(p)});
    }
    for (uint32_t t = kTableUplink; t <= kTableHopBase + static_cast<uint32_t>(kMaxHops); ++t) {
        cmds.push_back({"route", "flush", "table", std::to_string(t)});
    }
    return cmds;
}

std::vector<std::vector<std::string>> buildHopClearCommands(size_t fromHop)
{
    std::vector<std::vector<std::string>> cmds;
    for (size_t i = fromHop; i < kMaxHops; ++i) {
        cmds.push_back({"rule", "del", "priority", std::to_string(kMarkPriorityBase + i * 10)});
        cmds.push_back({"rule", "del", "priority", std::to_string(kUidPriorityBase + i * 10)});
        cmds.push_back({"route", "flush", "table", std::to_string(kTableHopBase + i)});
    }
    return cmds;
}

uint32_t jitteredBackoffMs(int attempt, uint32_t rng)
{
    const int n = attempt < 0 ? 0 : attempt;
    const uint32_t shift = static_cast<uint32_t>(std::min(n, 10));
    uint32_t base = 250u << shift;
    if (base > 30000u) {
        base = 30000u;
    }
    // +/-20% jitter, clamped to [1, max].
    const uint32_t span = base / 5;
    const uint32_t offset = span == 0 ? 0 : rng % (span * 2 + 1);
    uint32_t result = base - span + offset;
    if (result == 0) {
        result = 1;
    }
    if (result > 30000u) {
        result = 30000u;
    }
    return result;
}

std::string buildMssClampNft(const std::vector<HopPlan> &hops)
{
    std::string buf = nft::addTable();
    buf += nft::ensureChain("mss", "type filter hook postrouting priority mangle;");
    for (const auto &hop : hops) {
        if (hop.interfaceName.empty() || hop.mss == 0) {
            continue;
        }
        buf += nft::rule("mss", "oifname \"" + hop.interfaceName + "\" tcp flags syn tcp option maxseg size set " +
                                    std::to_string(hop.mss));
    }
    return buf;
}

} // namespace multihop
