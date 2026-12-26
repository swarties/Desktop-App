#include "helper_posix.h"
#include "convert_utils.h"
#include "engine/adaptergatewayinfo.h"
#include "engine/wireguardconfig/wireguardconfig.h"
#include "types/wireguardtypes.h"
#include "utils/extraconfig.h"
#include "utils/ws_assert.h"

#ifdef Q_OS_LINUX
#include "utils/dnsscripts_linux.h"
#endif

using namespace convert_utils;

Helper_posix::Helper_posix(std::unique_ptr<IHelperBackend> backend, spdlog::logger *logger) : HelperBase(std::move(backend), logger)
{
}

QString Helper_posix::getHelperVersion()
{
    auto result = sendCommand(HelperCommand::getHelperVersion);
    std::string version;
    deserializeAnswer(result, version);
    return QString::fromStdString(version);
}

void Helper_posix::setSplitTunnelingSettings(bool isActive, bool isExclude, bool isAllowLanTraffic, const QStringList &files, const QStringList &ips, const QStringList &hosts)
{
    sendCommand(HelperCommand::setSplitTunnelingSettings, isActive, isExclude, isAllowLanTraffic,
                toStdVector(files), toStdVector(ips), toStdVector(hosts));
}

bool Helper_posix::sendConnectStatus(bool isConnected, bool isTerminateSocket, bool isKeepLocalSocket, const AdapterGatewayInfo &defaultAdapter, const AdapterGatewayInfo &vpnAdapter, const QString &connectedIp, const types::Protocol &protocol, const QStringList &dnsWhitelistIps, const std::vector<HOP_ADAPTER_INFO> &hops)
{
    auto fillAdapterInfo = [](const AdapterGatewayInfo &a, ADAPTER_GATEWAY_INFO &out) {
        out.adapterName   = a.adapterName().toStdString();
        out.adapterNameV6 = a.adapterNameV6().toStdString();
        out.adapterIp   = a.adapterIpV4();
        out.adapterIpV6 = a.adapterIpV6();
        out.gatewayIp   = a.gatewayV4();
        out.gatewayIpV6 = a.gatewayV6();
        out.ifIndex     = a.ifIndex();
        const auto dns = a.dnsServers();
        for (const auto &ip : dns) {
            out.dnsServers.push_back(ip);
        }
    };

    ADAPTER_GATEWAY_INFO defaultAdapterInfo, vpnAdapterInfo;
    CmdProtocolType cmdProtocol = kCmdProtocolWireGuard;
    if (isConnected) {
        if (protocol.isStunnelOrWStunnelProtocol())
            cmdProtocol = kCmdProtocolStunnelOrWstunnel;
        else if (protocol.isIkev2Protocol())
            cmdProtocol = kCmdProtocolIkev2;
        else if (protocol.isWireGuardProtocol())
            cmdProtocol = kCmdProtocolWireGuard;
        else if (protocol.isOpenVpnProtocol())
            cmdProtocol = kCmdProtocolOpenvpn;
        else if (protocol.isXrayProtocol())
            cmdProtocol = kCmdProtocolXray;
        else
            WS_ASSERT(false);

        fillAdapterInfo(vpnAdapter, vpnAdapterInfo);
    }

    fillAdapterInfo(defaultAdapter, defaultAdapterInfo);
    std::vector<HOP_ADAPTER_INFO> hopList = hops;
    if (isConnected && hopList.empty()) {
        HOP_ADAPTER_INFO hop;
        hop.adapter = vpnAdapterInfo;
        hop.remoteIp = types::IpAddress(connectedIp.toStdString());
        hop.protocol = cmdProtocol;
        hop.isSubTransport = protocol.isStunnelOrWStunnelProtocol();
        hop.role = HopRole::Single;
        switch (cmdProtocol) {
            case kCmdProtocolWireGuard: hop.fwmark = 51820; break;
            case kCmdProtocolOpenvpn:
            case kCmdProtocolStunnelOrWstunnel: hop.fwmark = 20310; break;
            case kCmdProtocolXray: hop.fwmark = 20320; break;
            default: hop.fwmark = 0; break;
        }
        hopList.push_back(hop);
    }
    // New trailing fields are ignored by older helpers that stop after the fields they know.
    auto result = sendCommand(HelperCommand::sendConnectStatus, isConnected, cmdProtocol, defaultAdapterInfo, vpnAdapterInfo,
                types::IpAddress(connectedIp.toStdString()), vpnAdapter.remoteIp(), toStdVector(dnsWhitelistIps), hopList);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

void Helper_posix::changeMtu(const QString &adapter, int mtu)
{
    sendCommand(HelperCommand::changeMtu, adapter.toStdString(), mtu);
}

bool Helper_posix::executeOpenVPN(const QString &config, const QString &httpProxy, unsigned int httpPort,
                                  const QString &socksProxy, unsigned int socksPort, QString &outDetail,
                                  const QString &instanceName, uint32_t fwmark)
{
    outDetail.clear();
    CmdDnsManager dnsManager;
#if defined(Q_OS_LINUX)
    switch (DnsScripts_linux::instance().dnsManager()) {
    case DnsScripts_linux::SCRIPT_TYPE::SYSTEMD_RESOLVED:
        dnsManager = kSystemdResolved;
        break;
    case DnsScripts_linux::SCRIPT_TYPE::RESOLV_CONF:
        dnsManager = kResolvConf;
        break;
    case DnsScripts_linux::SCRIPT_TYPE::NETWORK_MANAGER:
    default:
        dnsManager = kNetworkManager;
        break;
    }
#endif
    auto result = sendCommand(HelperCommand::executeOpenVPN, config.toStdString(), httpProxy.toStdString(), httpPort,
                              socksProxy.toStdString(), socksPort, dnsManager,
                              instanceName.toStdString(), fwmark);
    bool success = false;
    std::string detail;
    deserializeAnswer(result, success, detail);
    outDetail = QString::fromStdString(detail);
    return success;
}

bool Helper_posix::executeTaskKill(CmdKillTarget target)
{
    auto result = sendCommand(HelperCommand::executeTaskKill, target);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_posix::startWireGuard(bool isAmneziaWG, const QString &instanceName)
{
    // At this point in time, the macOS helper treats vanilla WG and AmneziaWG connections the same.
#if defined(Q_OS_LINUX)
    auto result = sendCommand(HelperCommand::startWireGuard, isAmneziaWG,
                              ExtraConfig::instance().getWireGuardVerboseLogging(),
                              instanceName.toStdString());
#else
    auto result = sendCommand(HelperCommand::startWireGuard,
                              ExtraConfig::instance().getWireGuardVerboseLogging(),
                              instanceName.toStdString());
#endif
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_posix::stopWireGuard(const QString &instanceName)
{
    auto result = sendCommand(HelperCommand::stopWireGuard, instanceName.toStdString());
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_posix::configureWireGuard(const WireGuardConfig &config, const QString &instanceName,
                                      uint32_t fwmark)
{
    if (!config.hasValidAmneziawgParams()) {
        return false;
    }
    std::string clientPrivateKey = QByteArray::fromBase64(config.clientPrivateKey().toLatin1()).toHex().data();
    std::string clientIpAddress = config.clientIpAddress().toLatin1().data();
    std::string clientDnsAddressList = config.clientDnsAddress().toLatin1().data();
    std::string peerPublicKey = QByteArray::fromBase64(config.peerPublicKey().toLatin1()).toHex().data();
    std::string peerPresharedKey = QByteArray::fromBase64(config.peerPresharedKey().toLatin1()).toHex().data();
    std::string peerEndpoint = config.peerEndpoint().toLatin1().data();
    std::string allowedIps = config.peerAllowedIps().toLatin1().data();
    uint16_t listenPort = config.clientListenPort().toUInt();

    CmdDnsManager dnsManager = kResolvConf;
#if defined(Q_OS_LINUX)
    switch (DnsScripts_linux::instance().dnsManager()) {
    case DnsScripts_linux::SCRIPT_TYPE::SYSTEMD_RESOLVED:
        dnsManager = kSystemdResolved;
        break;
    case DnsScripts_linux::SCRIPT_TYPE::RESOLV_CONF:
        dnsManager = kResolvConf;
        break;
    case DnsScripts_linux::SCRIPT_TYPE::NETWORK_MANAGER:
    default:
        dnsManager = kNetworkManager;
        break;
    }
#endif

    AmneziawgConfig amneziawgConfig = config.amneziawgParamToHelperConfig();

    auto result = sendCommand(HelperCommand::configureWireGuard, clientPrivateKey, clientIpAddress, clientDnsAddressList,
                              peerPublicKey, peerPresharedKey, peerEndpoint, allowedIps, listenPort, dnsManager, amneziawgConfig,
                              config.peerPersistentKeepalive().toStdString(), config.disconnectOnStaleHandshake(),
                              instanceName.toStdString(), fwmark);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_posix::getWireGuardStatus(types::WireGuardStatus *status, const QString &instanceName)
{
    if (status) {
        status->state = types::WireGuardState::NONE;
        status->errorCode = 0;
        status->bytesReceived = status->bytesTransmitted = 0;
    }
    auto result = sendCommand(HelperCommand::getWireGuardStatus, instanceName.toStdString());

    unsigned int errorCode = 0;
    WireGuardServiceState state = kWgStateNone;
    unsigned long long bytesReceived = 0, bytesTransmitted = 0;
    deserializeAnswer(result, errorCode, state, bytesReceived, bytesTransmitted);

    switch (state) {
    default:
    case kWgStateNone:
        status->state = types::WireGuardState::NONE;
        break;
    case kWgStateError:
        status->state = types::WireGuardState::FAILURE;
        status->errorCode = errorCode;
        break;
    case kWgStateStarting:
        status->state = types::WireGuardState::STARTING;
        break;
    case kWgStateListening:
        status->state = types::WireGuardState::LISTENING;
        break;
    case kWgStateConnecting:
        status->state = types::WireGuardState::CONNECTING;
        break;
    case kWgStateActive:
        status->state = types::WireGuardState::ACTIVE;
        status->bytesReceived = bytesReceived;
        status->bytesTransmitted = bytesTransmitted;
        break;
    }
    return true;
}

bool Helper_posix::startXray(const QString &outboundJson, int mtu, QString &outDetail,
                             const QString &instanceName, uint32_t mark)
{
    outDetail.clear();
    auto result = sendCommand(HelperCommand::startXray, outboundJson.toStdString(),
                              static_cast<uint32_t>(mtu > 0 ? mtu : 1420),
                              instanceName.toStdString(), mark);
    bool success = false;
    std::string detail;
    deserializeAnswer(result, success, detail);
    outDetail = QString::fromStdString(detail);
    return success;
}

bool Helper_posix::stopXray(const QString &instanceName)
{
    auto result = sendCommand(HelperCommand::stopXray, instanceName.toStdString());
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_posix::getXrayStatus(bool &running, const QString &instanceName)
{
    auto result = sendCommand(HelperCommand::getXrayStatus, instanceName.toStdString());
    bool status = false;
    deserializeAnswer(result, status);
    running = status;
    return true;
}

bool Helper_posix::resolveHopHostname(const QString &hostname, const QString &parentIface, uint32_t mark, QString &ipOut)
{
    ipOut.clear();
    auto result = sendCommand(HelperCommand::resolveHopHostname, hostname.toStdString(),
                              parentIface.toStdString(), mark);
    std::string ip;
    deserializeAnswer(result, ip);
    ipOut = QString::fromStdString(ip);
    return !ipOut.isEmpty();
}

bool Helper_posix::startCtrld(const QString &upstream1, const QString &upstream2, const QStringList &domains, bool isCreateLog)
{
    auto result = sendCommand(HelperCommand::startCtrld, upstream1.toStdString(), upstream2.toStdString(), toStdVector(domains), isCreateLog);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_posix::stopCtrld()
{
    return executeTaskKill(kTargetCtrld);
}

bool Helper_posix::checkFirewallState()
{
    auto result = sendCommand(HelperCommand::checkFirewallState);
    bool isEnabled = false;
    deserializeAnswer(result, isEnabled);
    return isEnabled;
}

bool Helper_posix::clearFirewallRules(bool isKeepPfEnabled)
{
    auto result = sendCommand(HelperCommand::clearFirewallRules, isKeepPfEnabled);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_posix::setFirewallRules(const FirewallConfig &config)
{
    auto result = sendCommand(HelperCommand::setFirewallRules, config);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_posix::getFirewallRules(CmdFirewallRulesQuery query, QString &rules)
{
    auto result = sendCommand(HelperCommand::getFirewallRules, query);
    std::string tempRules;
    deserializeAnswer(result, tempRules);
    rules = QString::fromStdString(tempRules);
    return true;
}

bool Helper_posix::setFirewallOnBoot(bool enabled, const QSet<QString> &ipTable, bool allowLanTraffic)
{
    std::vector<std::string> ips;
    ips.reserve(ipTable.size());
    for (const auto& ip : ipTable) {
        ips.push_back(ip.toStdString());
    }
    sendCommand(HelperCommand::setFirewallOnBoot, enabled, allowLanTraffic, ips);
    return true;
}

bool Helper_posix::startStunnel(const QString &hostname, unsigned int port, unsigned int localPort, bool extraPadding, const QString &customSni)
{
    auto result = sendCommand(HelperCommand::startStunnel, hostname.toStdString(), port, localPort, extraPadding, customSni.toStdString());
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_posix::startWstunnel(const QString &hostname, unsigned int port, unsigned int localPort, const QString &customSni)
{
    auto result = sendCommand(HelperCommand::startWstunnel, hostname.toStdString(), port, localPort, customSni.toStdString());
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

bool Helper_posix::clearWifiHistoryData()
{
    auto result = sendCommand(HelperCommand::clearWifiHistoryData);
    bool success = false;
    deserializeAnswer(result, success);
    return success;
}

void Helper_posix::installerCleanupStaged()
{
    sendCommand(HelperCommand::installerCleanupStaged);
}

