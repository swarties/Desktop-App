#include "routes_manager.h"

#include <algorithm>
#include <fstream>
#include <spdlog/spdlog.h>

#include "../../common/validation_posix.h"
#include "../nftables/nftablescontroller.h"
#include "../utils.h"

namespace {

void runIp(const std::vector<std::string> &args, bool logFailure = false)
{
    std::string output;
    const int rc = Utils::executeCommand("ip", args, &output, true);
    if (rc != 0 && logFailure) {
        spdlog::warn("RoutesManager: ip {} failed (exit {}): {}", args.empty() ? "" : args[0], rc, output);
    }
}

} // namespace

RoutesManager::RoutesManager()
{
    connectStatus_.isConnected = false;
}

bool RoutesManager::samePrefix(const std::vector<multihop::HopPlan> &a,
                               const std::vector<multihop::HopPlan> &b,
                               size_t count)
{
    if (a.size() < count || b.size() < count) {
        return false;
    }
    for (size_t i = 0; i < count; ++i) {
        const auto &x = a[i];
        const auto &y = b[i];
        if (x.interfaceName != y.interfaceName || x.parentInterface != y.parentInterface ||
            x.remoteIp != y.remoteIp || x.mark != y.mark || x.protocol != y.protocol ||
            x.isSubTransport != y.isSubTransport) {
            return false;
        }
    }
    return true;
}

void RoutesManager::updateState(const ConnectStatus &connectStatus, bool isSplitTunnelActive, bool isExcludeMode)
{
    const bool wasConnected = connectStatus_.isConnected && policyApplied_;
    if (!connectStatus.isConnected) {
        if (wasConnected || policyApplied_) {
            clearAllRoutes();
        }
        connectStatus_ = connectStatus;
        isSplitTunnelActive_ = isSplitTunnelActive;
        isExcludeMode_ = isExcludeMode;
        return;
    }

    std::vector<std::string> warnings;
    std::vector<multihop::HopPlan> newHops = multihop::buildHopPlans(connectStatus, 1500, &warnings);
    for (const auto &warning : warnings) {
        spdlog::warn("RoutesManager: {}", warning);
    }

    size_t fromHop = 0;
    const bool sameUplink = wasConnected && !hops_.empty() && !newHops.empty() &&
                            !connectStatus_.defaultAdapter.adapterName.empty() &&
                            !connectStatus.defaultAdapter.adapterName.empty() &&
                            connectStatus_.defaultAdapter.adapterName == connectStatus.defaultAdapter.adapterName &&
                            connectStatus_.defaultAdapter.gatewayIp.toString() ==
                                connectStatus.defaultAdapter.gatewayIp.toString();
    if (wasConnected && sameUplink) {
        const size_t common = std::min(hops_.size(), newHops.size());
        size_t k = 0;
        while (k < common && samePrefix(hops_, newHops, k + 1)) {
            ++k;
        }
        if (k == newHops.size() && k == hops_.size()) {
            connectStatus_ = connectStatus;
            isSplitTunnelActive_ = isSplitTunnelActive;
            isExcludeMode_ = isExcludeMode;
            return;
        }
        fromHop = k == 0 ? 0 : k;
    }

    applyPolicy(connectStatus, newHops, fromHop);
    hops_ = std::move(newHops);
    connectStatus_ = connectStatus;
    isSplitTunnelActive_ = isSplitTunnelActive;
    isExcludeMode_ = isExcludeMode;
    policyApplied_ = true;
}

void RoutesManager::disableRpFilterForInterfaces(const ConnectStatus &connectStatus,
                                                 const std::vector<multihop::HopPlan> &hops)
{
    std::vector<std::string> names;
    names.push_back("all");
    if (Validation::isValidInterfaceName(connectStatus.defaultAdapter.adapterName)) {
        names.push_back(connectStatus.defaultAdapter.adapterName);
    }
    for (const auto &hop : hops) {
        if (Validation::isValidInterfaceName(hop.interfaceName)) {
            names.push_back(hop.interfaceName);
        }
    }
    std::sort(names.begin(), names.end());
    names.erase(std::unique(names.begin(), names.end()), names.end());

    for (const std::string &name : names) {
        if (savedRpFilters_.count(name) != 0) {
            continue;
        }
        const std::string path = "/proc/sys/net/ipv4/conf/" + name + "/rp_filter";
        std::ifstream in(path);
        std::string original;
        if (!in || !(in >> original) || original == "0") {
            continue;
        }
        std::ofstream out(path, std::ios::trunc);
        if (!out) {
            spdlog::warn("RoutesManager: could not disable rp_filter on {}", name);
            continue;
        }
        out << "0\n";
        if (!out) {
            spdlog::warn("RoutesManager: failed writing rp_filter on {}", name);
            continue;
        }
        savedRpFilters_[name] = original;
        spdlog::debug("RoutesManager: disabled rp_filter on {} (was {})", name, original);
    }
}

void RoutesManager::restoreRpFilters()
{
    for (const auto &entry : savedRpFilters_) {
        const std::string path = "/proc/sys/net/ipv4/conf/" + entry.first + "/rp_filter";
        std::ofstream out(path, std::ios::trunc);
        if (!out) {
            spdlog::warn("RoutesManager: could not restore rp_filter on {}", entry.first);
            continue;
        }
        out << entry.second << "\n";
        if (!out) {
            spdlog::warn("RoutesManager: failed restoring rp_filter on {}", entry.first);
        }
    }
    savedRpFilters_.clear();
}

void RoutesManager::applyPolicy(const ConnectStatus &connectStatus,
                                const std::vector<multihop::HopPlan> &newHops,
                                size_t fromHop)
{
    // Strict reverse-path validation drops return packets when two policy tables route the
    // endpoint and default traffic differently. Disable it on the interfaces we policy-route.
    disableRpFilterForInterfaces(connectStatus, newHops);
    if (fromHop == 0) {
        for (const auto &cmd : multihop::buildClearCommands()) {
            runIp(cmd, false);
        }
    } else {
        for (const auto &cmd : multihop::buildHopClearCommands(fromHop)) {
            runIp(cmd, false);
        }
        // Remove all global rules before re-adding the full chain's set. A partial chain omits the
        // main-suppress rule and already has the LAN rules, so adding without deleting would emit
        // "File exists" warnings and leave duplicate LAN rules behind.
        for (int i = 0; i < 5; ++i) {
            runIp({"rule", "del", "priority", std::to_string(multihop::kLanPriority + i)}, false);
        }
        runIp({"rule", "del", "priority", std::to_string(multihop::kExitPriority)}, false);
        runIp({"rule", "del", "priority", std::to_string(multihop::kMainSuppressPriority)}, false);
        runIp({"rule", "del", "priority", std::to_string(multihop::kUnreachablePriority)}, false);
    }

    for (const auto &cmd : multihop::buildHopRouteCommands(connectStatus, newHops, fromHop)) {
        runIp(cmd, true);
    }
    for (const auto &cmd : multihop::buildGlobalRuleCommands(newHops)) {
        runIp(cmd, true);
    }

    if (!NftablesController::instance().run(multihop::buildMssClampNft(newHops))) {
        spdlog::warn("RoutesManager: failed to apply TCP MSS clamp rules");
    }

    spdlog::info("RoutesManager: applied {} hop(s) from hop {}", newHops.size(), fromHop);
}

void RoutesManager::clearAllRoutes()
{
    for (const auto &cmd : multihop::buildClearCommands()) {
        runIp(cmd, false);
    }
    NftablesController::instance().run(nft::addTable() + nft::deleteChain("mss"), false);
    restoreRpFilters();
    policyApplied_ = false;
    hops_.clear();
}
