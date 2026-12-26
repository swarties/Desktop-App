#pragma once

#include <map>
#include <string>
#include <vector>

#include "../../common/helper_commands.h"
#include "multihop_policy.h"

// Protocol-agnostic 1..=3 hop policy routing, /32 endpoint pinning, and TCP MSS clamping.
// The previous 0.0.0.0/1 + 128.0.0.0/1 route split is intentionally gone: all interfaces use
// dedicated policy tables (52400..52403), per-hop fwmarks, and /32 host routes.
class RoutesManager
{
public:
    RoutesManager();
    void updateState(const ConnectStatus &connectStatus, bool isSplitTunnelActive, bool isExcludeMode);

private:
    ConnectStatus connectStatus_;
    bool isSplitTunnelActive_ = false;
    bool isExcludeMode_ = false;
    bool policyApplied_ = false;
    std::vector<multihop::HopPlan> hops_;
    // Interfaces whose rp_filter was nonzero before policy routing was installed.
    std::map<std::string, std::string> savedRpFilters_;

    void applyPolicy(const ConnectStatus &connectStatus,
                     const std::vector<multihop::HopPlan> &newHops,
                     size_t fromHop);
    void clearAllRoutes();
    void disableRpFilterForInterfaces(const ConnectStatus &connectStatus,
                                      const std::vector<multihop::HopPlan> &hops);
    void restoreRpFilters();
    static bool samePrefix(const std::vector<multihop::HopPlan> &a,
                           const std::vector<multihop::HopPlan> &b,
                           size_t count);
};
