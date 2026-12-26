#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "../../common/helper_commands.h"

namespace multihop {

constexpr uint32_t kTableUplink = 52400;
constexpr uint32_t kTableHopBase = 52401;
constexpr size_t kMaxHops = 8;
constexpr uint32_t kMarkPriorityBase = 8200;
constexpr uint32_t kUidPriorityBase = 8100;
constexpr uint32_t kLanPriority = 8300;
constexpr uint32_t kMainSuppressPriority = 8310;
constexpr uint32_t kExitPriority = 8320;
constexpr uint32_t kUnreachablePriority = 8330;

using HopRole = ::HopRole;

struct HopPlan {
    CmdProtocolType protocol = kCmdProtocolOpenvpn;
    HopRole role = HopRole::Single;
    std::string interfaceName;
    std::string parentInterface;
    std::string remoteIp;
    uint32_t mark = 0;
    uint32_t table = 0;
    uint32_t parentTable = 0;
    bool isSubTransport = false;
    uint16_t mtu = 0;
    uint16_t mss = 0;
};

// Builds the ordered hop plan from a ConnectStatus. Empty ConnectStatus::hops is treated as a
// legacy single-hop connection so upstream behavior remains protocol-agnostic.
std::vector<HopPlan> buildHopPlans(const ConnectStatus &status,
                                   uint16_t baseMtu = 1500,
                                   std::vector<std::string> *warnings = nullptr);

// iproute2 argv vectors (without program name) for policy routing/table setup.
std::vector<std::vector<std::string>> buildHopRouteCommands(const ConnectStatus &status,
                                                            const std::vector<HopPlan> &hops,
                                                            size_t fromHop);
std::vector<std::vector<std::string>> buildGlobalRuleCommands(const std::vector<HopPlan> &hops);
std::vector<std::vector<std::string>> buildClearCommands();
std::vector<std::vector<std::string>> buildHopClearCommands(size_t fromHop);

// nftables transaction for per-interface TCP MSS clamping.
std::string buildMssClampNft(const std::vector<HopPlan> &hops);

// Jittered exponential backoff for rebuilding failed hops k..n-1, in milliseconds.
// Deterministic for a given rng value (callers pass a pre-sampled uniform value).
uint32_t jitteredBackoffMs(int attempt, uint32_t rng);

} // namespace multihop
