#include "wireguardcontroller.h"

#include <algorithm>
#include <boost/algorithm/string/classification.hpp>
#include <boost/algorithm/string/predicate.hpp>
#include <boost/algorithm/string/split.hpp>
#include <spdlog/spdlog.h>

#include "../../common/defaultroutemonitor_posix.h"
#include "../network_marks.h"
#include "../utils.h"
#include "kernelmodule/kernelmodulecommunicator.h"
#include "userspace/wireguardgocommunicator.h"
#include "utils/log/debug_trace.h"
#include "wireguardadapter.h"

bool WireGuardController::isUsingKernelModule(bool isAmneziaWG) const
{
    // Only vanilla WireGuard uses the kernel module; AmneziaWG uses amneziawg-go.
    if (isAmneziaWG) {
        return false;
    }
    return !Utils::executeCommand("modprobe", {"wireguard"});
}

bool WireGuardController::start(const std::string &deviceName, bool isAmneziaWG, bool verboseLogging)
{
    if (deviceName.empty()) {
        return false;
    }
    auto existing = instances_.find(deviceName);
    if (existing != instances_.end()) {
        stop(deviceName);
    }

    Instance inst;
    inst.deviceName = deviceName;
    inst.isAmneziaWG = isAmneziaWG;
    inst.adapter.reset(new WireGuardAdapter(deviceName));

    if (isUsingKernelModule(isAmneziaWG)) {
        spdlog::info("Using wireguard kernel module for {}", deviceName);
        inst.comm = std::make_shared<KernelModuleCommunicator>();
    } else {
        spdlog::info("Using amneziawg-go for {}", deviceName);
        inst.comm = std::make_shared<WireGuardGoCommunicator>();
    }

    if (!inst.comm->start(deviceName, verboseLogging)) {
        return false;
    }
    inst.isInitialized = true;
    instances_.emplace(deviceName, std::move(inst));
    return true;
}

bool WireGuardController::stop(const std::string &deviceName)
{
    const std::string name = deviceName.empty() ? std::string(TunnelInterfaceNames::kWireGuard) : deviceName;
    auto it = instances_.find(name);
    if (it == instances_.end()) {
        spdlog::info("WireGuardController::stop() called for uninitialized device {} - attempting cleanup", name);
        if (isUsingKernelModule(false)) {
            return KernelModuleCommunicator::forceStop(name);
        }
        return WireGuardGoCommunicator::forceStop(name);
    }

    bool stopped = false;
    {
        WS_DEBUG_TRACE_SCOPE("WireGuardController::stop comm");
        stopped = it->second.comm->stop();
        it->second.comm.reset();
    }
    {
        WS_DEBUG_TRACE_SCOPE("WireGuardController::stop disableRouting");
        if (it->second.adapter) {
            it->second.adapter->disableRouting();
        }
    }
    it->second.adapter.reset();
    it->second.drm.reset();
    instances_.erase(it);
    return stopped;
}

bool WireGuardController::stopAll()
{
    std::vector<std::string> names;
    for (const auto &entry : instances_) {
        names.push_back(entry.first);
    }
    for (const auto &name : names) {
        stop(name);
    }
    return true;
}

bool WireGuardController::configure(const std::string &deviceName, const std::string &clientPrivateKey,
                                    const std::string &peerPublicKey, const std::string &peerPresharedKey,
                                    const std::string &peerEndpoint, const std::vector<std::string> &allowedIps,
                                    uint32_t fwmark, uint16_t listenPort, const AmneziawgConfig &amneziawgConfig,
                                    const std::string &persistentKeepalive, bool disconnectOnStaleHandshake)
{
    auto it = instances_.find(deviceName);
    return it != instances_.end() && it->second.isInitialized && it->second.comm &&
           it->second.comm->configure(clientPrivateKey, peerPublicKey, peerPresharedKey, peerEndpoint,
                                      allowedIps, fwmark, listenPort, amneziawgConfig, persistentKeepalive,
                                      disconnectOnStaleHandshake);
}

unsigned long WireGuardController::getStatus(const std::string &deviceName, unsigned int *errorCode,
                                             unsigned long long *bytesReceived,
                                             unsigned long long *bytesTransmitted) const
{
    auto it = instances_.find(deviceName);
    if (it == instances_.end() || !it->second.isInitialized || !it->second.comm) {
        return kWgStateNone;
    }
    return it->second.comm->getStatus(errorCode, bytesReceived, bytesTransmitted);
}

bool WireGuardController::configureAdapter(const std::string &deviceName, const std::string &ipAddress,
                                           const std::string &dnsAddressList, const std::string &dnsScriptName,
                                           const std::vector<std::string> &allowedIps, uint32_t fwmark,
                                           uint32_t routingTable, const std::string &peerEndpoint)
{
    UNUSED(dnsScriptName);
    UNUSED(dnsAddressList);
    spdlog::debug("DNS ({}): \"{}\"", deviceName, dnsAddressList);

    auto it = instances_.find(deviceName);
    if (it == instances_.end() || !it->second.isInitialized || !it->second.adapter) {
        return false;
    }
    WireGuardAdapter &adapter = *it->second.adapter;
    if (!adapter.setIpAddress(ipAddress)) {
        return false;
    }
    adapter.addDnsServerRoutes(dnsAddressList, allowedIps, peerEndpoint);
    const bool success = adapter.setDnsServers(dnsAddressList, dnsScriptName) &&
                         adapter.enableRouting(allowedIps, fwmark, routingTable);
    adapter.removeDnsServerRoutes();
    return success;
}

std::string WireGuardController::getAdapterName(const std::string &deviceName) const
{
    auto it = instances_.find(deviceName);
    if (it == instances_.end() || !it->second.isInitialized || !it->second.adapter) {
        return "";
    }
    return it->second.adapter->getName();
}

bool WireGuardController::configureDefaultRouteMonitor(const std::string &deviceName,
                                                       const std::string &peerEndpoint)
{
    auto it = instances_.find(deviceName);
    if (it == instances_.end() || !it->second.isInitialized || !it->second.adapter) {
        return false;
    }
    if (!it->second.drm) {
        it->second.drm.reset(new DefaultRouteMonitor());
    }
    return it->second.drm->start(peerEndpoint);
}

bool WireGuardController::isInitialized(const std::string &deviceName) const
{
    auto it = instances_.find(deviceName);
    return it != instances_.end() && it->second.isInitialized;
}

// static
std::vector<std::string>
WireGuardController::splitAndDeduplicateAllowedIps(const std::string &allowedIps)
{
    std::vector<std::string> result;
    boost::split(result, allowedIps, boost::is_any_of(",; "), boost::token_compress_on); // NOLINT: false positive
    std::sort(result.begin(), result.end());
    result.erase(std::unique(result.begin(), result.end()), result.end());
    return result;
}

// static
uint32_t WireGuardController::getRoutingTable()
{
    uint32_t table = marks::kInitialRoutingTableId;
    while (true)
    {
        std::vector<std::string> args;
        args.push_back("-4");
        args.push_back("route");
        args.push_back("show");
        args.push_back("table");
        args.push_back(std::to_string(table));

        std::string outputIp4, outputIp6;
        Utils::executeCommand("ip", args, &outputIp4, false);
        args[0] = "-6";
        Utils::executeCommand("ip", args, &outputIp6, false);
        if (outputIp4.empty() && outputIp6.empty()) {
            break;
        }
        table++;
    }
    return table;
}
