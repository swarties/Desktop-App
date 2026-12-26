#pragma once

#include <map>
#include <memory>
#include <string>
#include <vector>

#include "../../common/defaultroutemonitor_posix.h"
#include "../tunnel_interface_names.h"
#include "iwireguardcommunicator.h"
#include "wireguardadapter.h"

class WireGuardController
{
public:
    static WireGuardController &instance()
    {
        static WireGuardController wgc;
        return wgc;
    }

    bool start(const std::string &deviceName, bool isAmneziaWG, bool verboseLogging);
    bool stop(const std::string &deviceName);
    bool stopAll();

    bool configure(const std::string &deviceName, const std::string &clientPrivateKey,
                   const std::string &peerPublicKey, const std::string &peerPresharedKey,
                   const std::string &peerEndpoint, const std::vector<std::string> &allowedIps, uint32_t fwmark,
                   uint16_t listenPort, const AmneziawgConfig &amneziawgConfig,
                   const std::string &persistentKeepalive, bool disconnectOnStaleHandshake);
    unsigned long getStatus(const std::string &deviceName, unsigned int *errorCode,
                            unsigned long long *bytesReceived, unsigned long long *bytesTransmitted) const;
    bool configureAdapter(const std::string &deviceName, const std::string &ipAddress,
                          const std::string &dnsAddressList, const std::string &dnsScriptName,
                          const std::vector<std::string> &allowedIps, uint32_t fwmark, uint32_t routingTable,
                          const std::string &peerEndpoint);
    std::string getAdapterName(const std::string &deviceName) const;
    bool configureDefaultRouteMonitor(const std::string &deviceName, const std::string &peerEndpoint);

    bool isInitialized(const std::string &deviceName) const;

    static std::vector<std::string> splitAndDeduplicateAllowedIps(const std::string &allowedIps);
    static uint32_t getRoutingTable();

private:
    struct Instance
    {
        std::string deviceName;
        std::unique_ptr<WireGuardAdapter> adapter;
        std::unique_ptr<DefaultRouteMonitor> drm;
        std::shared_ptr<IWireGuardCommunicator> comm;
        bool isInitialized = false;
        bool isAmneziaWG = false;
    };

    std::map<std::string, Instance> instances_;

    WireGuardController() = default;

    bool isUsingKernelModule(bool isAmneziaWG) const;
};
