#include <cstdio>
#include <string>

#include "../../common/helper_commands.h"
#include "../routes_manager/multihop_policy.h"

namespace {

int g_failures = 0;

void check(bool ok, const char *expr, int line)
{
    if (!ok) {
        ++g_failures;
        fprintf(stderr, "FAILED line %d: %s\n", line, expr);
    }
}

#define VERIFY(expr) check(!!(expr), #expr, __LINE__)

HOP_ADAPTER_INFO makeHop(const char *iface, const char *ip, CmdProtocolType protocol, uint32_t mark, bool sub = false)
{
    HOP_ADAPTER_INFO hop;
    hop.adapter.adapterName = iface;
    hop.remoteIp = types::IpAddress(ip);
    hop.protocol = protocol;
    hop.fwmark = mark;
    hop.isSubTransport = sub;
    return hop;
}

} // namespace

int main()
{
    ConnectStatus single;
    single.isConnected = true;
    single.protocol = kCmdProtocolXray;
    single.defaultAdapter.adapterName = "eth0";
    single.defaultAdapter.gatewayIp = types::IpAddress("192.0.2.1");
    single.vpnAdapter.adapterName = "xray0";
    single.connectedIp = types::IpAddress("198.51.100.10");

    auto one = multihop::buildHopPlans(single, 1500);
    VERIFY(one.size() == 1);
    VERIFY(one[0].role == multihop::HopRole::Single);
    VERIFY(one[0].table == 52401);
    VERIFY(one[0].parentTable == 52400);
    VERIFY(one[0].mtu == 1420);
    VERIFY(one[0].mss == 1380);

    ConnectStatus two = single;
    two.hops.clear();
    two.hops.push_back(makeHop("xray0", "198.51.100.10", kCmdProtocolXray, 20320));
    two.hops.push_back(makeHop("wg0", "203.0.113.20", kCmdProtocolWireGuard, 51820));
    auto twoPlans = multihop::buildHopPlans(two, 1500);
    VERIFY(twoPlans.size() == 2);
    VERIFY(twoPlans[0].role == multihop::HopRole::Entry);
    VERIFY(twoPlans[1].role == multihop::HopRole::Exit);
    VERIFY(twoPlans[0].table == 52401);
    VERIFY(twoPlans[1].table == 52402);
    VERIFY(twoPlans[1].parentTable == 52401);
    VERIFY(twoPlans[1].parentInterface == "xray0");
    VERIFY(twoPlans[0].mtu == 1420);
    VERIFY(twoPlans[1].mtu == 1340);
    VERIFY(twoPlans[1].mss == 1300);

    ConnectStatus three = two;
    three.hops.clear();
    three.hops.push_back(makeHop("xray0", "198.51.100.10", kCmdProtocolXray, 20320));
    three.hops.push_back(makeHop("tun420", "203.0.113.30", kCmdProtocolStunnelOrWstunnel, 20310, true));
    three.hops.push_back(makeHop("wg0", "203.0.113.20", kCmdProtocolWireGuard, 51820));
    auto threePlans = multihop::buildHopPlans(three, 1500);
    VERIFY(threePlans.size() == 3);
    VERIFY(threePlans[1].role == multihop::HopRole::Buffer);
    VERIFY(threePlans[2].role == multihop::HopRole::Exit);
    VERIFY(threePlans[2].table == 52403);

    auto routeCmds = multihop::buildHopRouteCommands(two, twoPlans, 0);
    bool hasEndpointPinning = false;
    bool hasMarkRule = false;
    bool hasLegacyHalfRoute = false;
    for (const auto &cmd : routeCmds) {
        std::string joined;
        for (const auto &a : cmd) {
            joined += a + " ";
        }
        if (joined.find("203.0.113.20/32") != std::string::npos) {
            hasEndpointPinning = true;
        }
        if (joined.find("fwmark 51820 lookup 52401") != std::string::npos) {
            hasMarkRule = true;
        }
        if (joined.find("0.0.0.0/1") != std::string::npos || joined.find("128.0.0.0/1") != std::string::npos) {
            hasLegacyHalfRoute = true;
        }
    }
    VERIFY(hasEndpointPinning);
    VERIFY(hasMarkRule);
    VERIFY(!hasLegacyHalfRoute);

    auto global = multihop::buildGlobalRuleCommands(twoPlans);
    bool hasExitRule = false;
    bool hasSuppress = false;
    for (const auto &cmd : global) {
        std::string joined;
        for (const auto &a : cmd) {
            joined += a + " ";
        }
        if (joined.find("priority 8320 lookup 52402") != std::string::npos) {
            hasExitRule = true;
        }
        if (joined.find("priority 8310 lookup main suppress_prefixlength 0") != std::string::npos) {
            hasSuppress = true;
        }
    }
    VERIFY(hasExitRule);
    VERIFY(hasSuppress);

    // Partial chain (only Entry connected so far): preserve role and do not let main's endpoint
    // host routes divert the next hop's handshake; exit table is the connected hop.
    ConnectStatus partial = single;
    partial.hops.clear();
    HOP_ADAPTER_INFO entryHop = makeHop("xray0", "198.51.100.10", kCmdProtocolXray, 20320);
    entryHop.role = HopRole::Entry;
    partial.hops.push_back(entryHop);
    auto partialPlans = multihop::buildHopPlans(partial, 1500);
    VERIFY(partialPlans.size() == 1);
    VERIFY(partialPlans[0].role == multihop::HopRole::Entry);
    VERIFY(partialPlans[0].table == 52401);
    bool partialHasSuppress = false;
    bool partialHasExit = false;
    for (const auto &cmd : multihop::buildGlobalRuleCommands(partialPlans)) {
        std::string joined;
        for (const auto &a : cmd) {
            joined += a + " ";
        }
        if (joined.find("priority 8310 lookup main suppress_prefixlength 0") != std::string::npos) {
            partialHasSuppress = true;
        }
        if (joined.find("priority 8320 lookup 52401") != std::string::npos) {
            partialHasExit = true;
        }
    }
    VERIFY(!partialHasSuppress);
    VERIFY(partialHasExit);

    ConnectStatus four = three;
    four.hops.clear();
    four.hops.push_back(makeHop("xray0", "198.51.100.10", kCmdProtocolXray, 20320));
    four.hops.push_back(makeHop("xray1", "198.51.100.11", kCmdProtocolXray, 20321));
    four.hops.push_back(makeHop("tun420", "203.0.113.30", kCmdProtocolStunnelOrWstunnel, 20310, true));
    four.hops.push_back(makeHop("wg0", "203.0.113.20", kCmdProtocolWireGuard, 51820));
    auto fourPlans = multihop::buildHopPlans(four, 1500);
    VERIFY(fourPlans.size() == 4);
    VERIFY(fourPlans[0].role == multihop::HopRole::Entry);
    VERIFY(fourPlans[1].role == multihop::HopRole::Buffer);
    VERIFY(fourPlans[2].role == multihop::HopRole::Buffer);
    VERIFY(fourPlans[3].role == multihop::HopRole::Exit);
    VERIFY(fourPlans[3].table == 52404);

    auto clearFromOne = multihop::buildHopClearCommands(1);
    bool clearsHop1 = false;
    bool touchesHop0 = false;
    for (const auto &cmd : clearFromOne) {
        std::string joined;
        for (const auto &a : cmd) {
            joined += a + " ";
        }
        if (joined.find("52402") != std::string::npos) {
            clearsHop1 = true;
        }
        if (joined.find("52401") != std::string::npos) {
            touchesHop0 = true;
        }
    }
    VERIFY(clearsHop1);
    VERIFY(!touchesHop0);

    const std::string mss = multihop::buildMssClampNft(twoPlans);
    VERIFY(mss.find("oifname \"xray0\" tcp flags syn tcp option maxseg size set 1380") != std::string::npos);
    VERIFY(mss.find("oifname \"wg0\" tcp flags syn tcp option maxseg size set 1300") != std::string::npos);

    VERIFY(multihop::jitteredBackoffMs(0, 0) == 200);
    VERIFY(multihop::jitteredBackoffMs(0, 50) == 250);
    VERIFY(multihop::jitteredBackoffMs(0, 100) == 300);
    VERIFY(multihop::jitteredBackoffMs(20, 12345) <= 30000);
    VERIFY(multihop::jitteredBackoffMs(-1, 0) == 200);

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("multihop policy tests passed\n");
    return 0;
}
