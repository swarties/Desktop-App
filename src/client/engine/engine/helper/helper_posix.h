#pragma once

#include "helper_base.h"
#include "types/protocol.h"
#include "../../helper/common/helper_commands.h"

class AdapterGatewayInfo;
class WireGuardConfig;
namespace types
{
struct WireGuardStatus;
}

// Posix (Mac and Linux) commands
class Helper_posix : public HelperBase
{
public:
    explicit Helper_posix(std::unique_ptr<IHelperBackend> backend, spdlog::logger *logger);

    QString getHelperVersion();

    void setSplitTunnelingSettings(bool isActive, bool isExclude, bool isAllowLanTraffic,
                                   const QStringList &files, const QStringList &ips,
                                   const QStringList &hosts);
    bool sendConnectStatus(bool isConnected, bool isTerminateSocket, bool isKeepLocalSocket,
                           const AdapterGatewayInfo &defaultAdapter, const AdapterGatewayInfo &vpnAdapter,
                           const QString &connectedIp, const types::Protocol &protocol,
                           const QStringList &dnsWhitelistIps = QStringList(),
                           const std::vector<HOP_ADAPTER_INFO> &hops = {});
    void changeMtu(const QString &adapter, int mtu);
    // On POSIX the management interface is a root-owned unix domain socket (fixed path), so unlike
    // Windows there is no port to choose or return.
    // outDetail receives the daemon's fatal text when OpenVPN exits before binding its management
    // socket. It is empty for every other failure.
    bool executeOpenVPN(const QString &config, const QString &httpProxy, unsigned int httpPort,
                        const QString &socksProxy, unsigned int socksPort, QString &outDetail,
                        const QString &instanceName = QStringLiteral("tun420"), uint32_t fwmark = 20310);

    bool executeTaskKill(CmdKillTarget target);

    bool startWireGuard(bool isAmneziaWG = false,
                        const QString &instanceName = QStringLiteral("utun420"));
    bool stopWireGuard(const QString &instanceName = QStringLiteral("utun420"));
    bool configureWireGuard(const WireGuardConfig &config,
                            const QString &instanceName = QStringLiteral("utun420"),
                            uint32_t fwmark = 51820);
    bool getWireGuardStatus(types::WireGuardStatus *status,
                            const QString &instanceName = QStringLiteral("utun420"));

    bool startXray(const QString &outboundJson, int mtu, QString &outDetail,
                   const QString &instanceName = QStringLiteral("xray0"), uint32_t mark = 20320);
    bool stopXray(const QString &instanceName = QStringLiteral("xray0"));
    bool getXrayStatus(bool &running, const QString &instanceName = QStringLiteral("xray0"));
    bool resolveHopHostname(const QString &hostname, const QString &parentIface, uint32_t mark, QString &ipOut);

    bool startCtrld(const QString &upstream1, const QString &upstream2, const QStringList &domains, bool isCreateLog);
    bool stopCtrld();

    bool checkFirewallState();
    bool clearFirewallRules(bool isKeepPfEnabled);
    bool setFirewallRules(const FirewallConfig &config);
    bool getFirewallRules(CmdFirewallRulesQuery query, QString &rules);
    bool setFirewallOnBoot(bool enabled, const QSet<QString>& ipTable, bool allowLanTraffic);
    bool startStunnel(const QString &hostname, unsigned int port, unsigned int localPort, bool extraPadding, const QString &customSni = QString());
    bool startWstunnel(const QString &hostname, unsigned int port, unsigned int localPort, const QString &customSni = QString());

    bool clearWifiHistoryData();

    void installerCleanupStaged();
};
