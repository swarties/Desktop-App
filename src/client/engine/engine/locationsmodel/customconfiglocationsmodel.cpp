#include "customconfiglocationsmodel.h"

#include <QDateTime>
#include <QFile>
#include <QSet>
#include <QTcpSocket>
#include <QTextStream>
#include <QTimer>
#include <QtSystemDetection>

#include "customconfiglocationinfo.h"
#include "engine/connectstatecontroller/iconnectstatecontroller.h"
#include "engine/networkdetectionmanager/inetworkdetectionmanager.h"
#include "engine/customconfigs/ovpncustomconfig.h"
#include "engine/customconfigs/wireguardcustomconfig.h"
#include "engine/customconfigs/xraycustomconfig.h"
#include "utils/log/categories.h"
#include "utils/networkingvalidation.h"
#include "utils/ws_assert.h"

namespace locationsmodel {

using namespace wsnet;

namespace {

constexpr int kTcpPingTimeoutMs = 2500;

uint configEndpointPort(const customconfigs::ICustomConfig *config)
{
    switch (config->type()) {
    case CUSTOM_CONFIG_OPENVPN: {
        const auto *ovpn = static_cast<const customconfigs::OvpnCustomConfig *>(config);
        uint port = ovpn->globalPort();
        if (port == 0 && !ovpn->remotes().isEmpty()) {
            port = ovpn->remotes().first().port;
        }
        return port;
    }
    case CUSTOM_CONFIG_WIREGUARD:
        return static_cast<const customconfigs::WireguardCustomConfig *>(config)->getEndpointPort();
    case CUSTOM_CONFIG_XRAY:
        return static_cast<const customconfigs::XrayCustomConfig *>(config)->getEndpointPort();
    default:
        return 0;
    }
}

} // namespace

CustomConfigLocationsModel::CustomConfigLocationsModel(QObject *parent, IConnectStateController *stateController, INetworkDetectionManager *networkDetectionManager) :
    QObject(parent),
    connectStateController_(stateController),
    networkDetectionManager_(networkDetectionManager)
{
    if (connectStateController_) {
        connect(connectStateController_, &IConnectStateController::stateChanged, this,
                [this](CONNECT_STATE state, DISCONNECT_REASON, ConnectError, const QString &, const LocationID &) {
            if (state == CONNECT_STATE_DISCONNECTED) {
                probeAllEndpoints();
            }
        });
    }
    if (networkDetectionManager_) {
        connect(networkDetectionManager_, &INetworkDetectionManager::onlineStateChanged, this,
                [this](bool isOnline) {
            if (isOnline) {
                probeAllEndpoints();
            }
        });
    }
}

void CustomConfigLocationsModel::setCustomConfigs(const QVector<QSharedPointer<const customconfigs::ICustomConfig> > &customConfigs)
{
    // todo synchronize ping time for two instances of PingIpsController
    // todo: check if configs actually changed
    // todo: dns-resolver cache

    cancelTcpProbes();

    QStringList hostnamesForResolve;
    // fill pingInfos_ array
    pingInfos_.clear();
    for (const auto &config : customConfigs)
    {
        CustomConfigWithPingInfo cc;
        cc.customConfig = config;
        cc.port = configEndpointPort(config.get());

        // fill remotes
        const QStringList hostnames = config->hostnames();
        for (const auto &hostname : hostnames)
        {
            // IPv6 endpoint connections are not implemented yet — skip literal v6 endpoints so
            // we don't ping/whitelist addresses we'll never connect to. Hostnames that *resolve*
            // to v6-only are handled in onDnsRequestFinished.
            if (NetworkingValidation::isIpv6(hostname))
            {
                qCWarning(LOG_BASIC) << "Custom config endpoint" << hostname
                                     << "is an IPv6 literal, skipping. IPv6 endpoint connections are not implemented yet.";
                continue;
            }

            RemoteItem ri;
            ri.ipOrHostname.ip = hostname;
            ri.isHostname = !NetworkingValidation::isIp(hostname);

            if (!ri.isHostname)
            {
                ri.ipOrHostname.pingTime = PingTime::NO_PING_INFO;
            }
            else
            {
                hostnamesForResolve << hostname;
            }

            cc.remotes << ri;
        }

        pingInfos_ << cc;
    }

    generateLocationsUpdated();

    auto callback = [this] (std::uint64_t requestId, const std::string &hostname, std::shared_ptr<WSNetDnsRequestResult> result)
    {
        QMetaObject::invokeMethod(this, [this, hostname, result] { // NOLINT: false positive for memory leak
            onDnsRequestFinished(QString::fromStdString(hostname), result);
        });

    };

    if (hostnamesForResolve.isEmpty())
    {
        startTcpPingAndWhitelistIps();
    }
    else
    {
        for (const QString &hostname : hostnamesForResolve)
        {
            // Custom configs may legitimately point at v6-only or dual-stack hostnames. Ask for
            // both families so we can surface a clear warning when only IPv6 is returned; the
            // VPN data path is still IPv4-only — see onDnsRequestFinished().
            WSNet::instance()->dnsResolver()->lookup(hostname.toStdString(), 0, IpFamily::kBoth, callback);
        }
    }
}

void CustomConfigLocationsModel::resendLocations()
{
    generateLocationsUpdated();
}

void CustomConfigLocationsModel::clear()
{
    cancelTcpProbes();
    pingInfos_.clear();
    QSharedPointer<types::Location> empty(new types::Location());
    emit locationsUpdated(empty);
}

QSharedPointer<BaseLocationInfo> CustomConfigLocationsModel::getMutableLocationInfoById(const LocationID &locationId)
{
    WS_ASSERT(locationId.isCustomConfigsLocation());

    for (const CustomConfigWithPingInfo &config : pingInfos_)
    {
#if !defined(Q_OS_LINUX)
        if (config.customConfig->type() == CUSTOM_CONFIG_XRAY) {
            continue;
        }
#endif
        if (LocationID::createCustomConfigLocationId(config.customConfig->filename()) == locationId)
        {
             QSharedPointer<BaseLocationInfo> bli(new CustomConfigLocationInfo(locationId, config.customConfig));
             return bli;
        }
    }

    return NULL;
}

void CustomConfigLocationsModel::onDnsRequestFinished(const QString &hostname, std::shared_ptr<wsnet::WSNetDnsRequestResult> result)
{
    // We request kBoth (see setCustomConfigs) so v6-only hostnames don't silently look like a
    // DNS failure. The VPN data path is still IPv4-only today, so keep only v4 results here and
    // log a clear warning when only IPv6 came back — that's the actionable signal for users
    // pointing custom configs at v6-only endpoints.
    QStringList ipv4Strings;
    QStringList ipv6Strings;
    for (const auto &ip : result->ips()) {
        const QString qip = QString::fromStdString(ip);
        if (NetworkingValidation::isIpv4(qip)) {
            ipv4Strings << qip;
        } else if (NetworkingValidation::isIpv6(qip)) {
            ipv6Strings << qip;
        }
    }

    if (ipv4Strings.isEmpty() && !ipv6Strings.isEmpty()) {
        qCWarning(LOG_BASIC) << "Custom config hostname:" << hostname
                             << "resolved only to IPv6 addresses, skipping. IPv6 endpoint connections are not implemented yet. Addresses:"
                             << ipv6Strings.join("; ");
    } else if (!ipv6Strings.isEmpty()) {
        qCInfo(LOG_BASIC) << "Custom config hostname:" << hostname
                          << "also has IPv6 addresses, ignored (IPv6 endpoints are not supported yet):"
                          << ipv6Strings.join("; ");
    }

    for (auto it = pingInfos_.begin(); it != pingInfos_.end(); ++it)
    {
        for (auto remoteIt = it->remotes.begin(); remoteIt != it->remotes.end(); ++remoteIt)
        {
            if (remoteIt->isHostname && remoteIt->ipOrHostname.ip == hostname)
            {
                remoteIt->isResolved = true;
                remoteIt->ips.clear();

                for (const QString &ip : ipv4Strings)
                {
                    IpItem ipItem;
                    ipItem.ip = ip;
                    ipItem.pingTime = PingTime::NO_PING_INFO;
                    remoteIt->ips << ipItem;
                }
            }
        }
    }
    if (isAllResolved())
    {
        startTcpPingAndWhitelistIps();
    }
}

bool CustomConfigLocationsModel::isAllResolved() const
{
    for (auto it = pingInfos_.begin(); it != pingInfos_.end(); ++it)
    {
        for (auto remoteIt = it->remotes.begin(); remoteIt != it->remotes.end(); ++remoteIt)
        {
            if (remoteIt->isHostname && !remoteIt->isResolved)
            {
                return false;
            }
        }
    }
    return true;
}

void CustomConfigLocationsModel::startTcpPingAndWhitelistIps()
{
    QStringList strListIps;
    for (const CustomConfigWithPingInfo &config : pingInfos_) {
        for (const RemoteItem &remote : config.remotes) {
            if (remote.isHostname) {
                for (const IpItem &ipItem : remote.ips) {
                    strListIps << ipItem.ip;
                }
            } else if (!remote.ipOrHostname.ip.isEmpty()) {
                strListIps << remote.ipOrHostname.ip;
            }
        }
    }
    emit whitelistIpsChanged(strListIps);
    probeAllEndpoints();
}

void CustomConfigLocationsModel::probeAllEndpoints()
{
    if (connectStateController_ && connectStateController_->currentState() != CONNECT_STATE_DISCONNECTED) {
        return;
    }
    if (networkDetectionManager_ && !networkDetectionManager_->isOnline()) {
        return;
    }

    QSet<QString> started;
    for (const CustomConfigWithPingInfo &config : pingInfos_) {
        if (!config.customConfig || !config.customConfig->isCorrect() || config.port == 0 || config.port > 65535) {
            continue;
        }
#if !defined(Q_OS_LINUX)
        if (config.customConfig->type() == CUSTOM_CONFIG_XRAY) {
            continue;
        }
#endif
        const auto probeIp = [&](const QString &ip) {
            if (ip.isEmpty()) {
                return;
            }
            const QString key = ip + QLatin1Char(':') + QString::number(config.port);
            if (started.contains(key)) {
                return;
            }
            started.insert(key);
            startTcpProbe(ip, config.port);
        };
        for (const RemoteItem &remote : config.remotes) {
            if (remote.isHostname) {
                if (remote.isResolved) {
                    for (const IpItem &ipItem : remote.ips) {
                        probeIp(ipItem.ip);
                    }
                }
            } else {
                probeIp(remote.ipOrHostname.ip);
            }
        }
    }
}

void CustomConfigLocationsModel::startTcpProbe(const QString &ip, uint port)
{
    if (ip.isEmpty() || port == 0 || port > 65535) {
        return;
    }
    const QString key = ip + QLatin1Char(':') + QString::number(port);
    if (activeTcpProbes_.contains(key)) {
        return;
    }

    auto *socket = new QTcpSocket(this);
    activeTcpProbes_.insert(key, socket);
    socket->setProperty("probeStartMs", QDateTime::currentMSecsSinceEpoch());

    connect(socket, &QTcpSocket::connected, this, [this, socket, key, ip, port]() {
        const qint64 started = socket->property("probeStartMs").toLongLong();
        const int elapsed = qMax(1, static_cast<int>(QDateTime::currentMSecsSinceEpoch() - started));
        finishTcpProbe(socket, key, ip, port, true, elapsed);
    });
    connect(socket, &QTcpSocket::errorOccurred, this,
            [this, socket, key, ip, port](QAbstractSocket::SocketError) {
        finishTcpProbe(socket, key, ip, port, false, 0);
    });

    auto *timer = new QTimer(socket);
    timer->setSingleShot(true);
    connect(timer, &QTimer::timeout, this, [this, socket, key, ip, port]() {
        finishTcpProbe(socket, key, ip, port, false, 0);
    });
    timer->start(kTcpPingTimeoutMs);

    socket->connectToHost(ip, static_cast<quint16>(port));
}

void CustomConfigLocationsModel::finishTcpProbe(QTcpSocket *socket, const QString &key, const QString &ip, uint port,
                                                bool success, int elapsedMs)
{
    if (activeTcpProbes_.value(key) != socket) {
        return;
    }
    activeTcpProbes_.remove(key);
    socket->disconnect(this);
    for (QTimer *timer : socket->findChildren<QTimer *>(QString(), Qt::FindDirectChildrenOnly)) {
        timer->stop();
    }
    socket->abort();
    socket->deleteLater();
    setTcpPingResult(ip, port, success ? PingTime(elapsedMs) : PingTime(PingTime::PING_FAILED));
}

void CustomConfigLocationsModel::setTcpPingResult(const QString &ip, uint port, PingTime pingTime)
{
    for (CustomConfigWithPingInfo &config : pingInfos_) {
        if (config.port != port) {
            continue;
        }
        bool changed = false;
        for (RemoteItem &remote : config.remotes) {
            if (!remote.isHostname) {
                if (remote.ipOrHostname.ip == ip) {
                    remote.ipOrHostname.pingTime = pingTime;
                    changed = true;
                }
            } else {
                for (IpItem &ipItem : remote.ips) {
                    if (ipItem.ip == ip) {
                        ipItem.pingTime = pingTime;
                        changed = true;
                    }
                }
            }
        }
        if (changed) {
            const PingTime result = config.getPing();
            qCDebug(LOG_BASIC) << "Custom config latency" << config.customConfig->filename()
                               << "port" << config.port << "result" << result.toInt();
            emit locationPingTimeChanged(
                LocationID::createCustomConfigLocationId(config.customConfig->filename()), result);
        }
    }
}

void CustomConfigLocationsModel::cancelTcpProbes()
{
    const auto sockets = activeTcpProbes_;
    activeTcpProbes_.clear();
    for (QTcpSocket *socket : sockets) {
        if (!socket) {
            continue;
        }
        socket->disconnect(this);
        socket->abort();
        socket->deleteLater();
    }
}

void CustomConfigLocationsModel::generateLocationsUpdated()
{
    QSharedPointer<types::Location> item(new types::Location());

    item->id = LocationID::createTopCustomConfigsLocationId();
    item->idNum = LocationID::customConfigsLocationIdNum();
    item->name = QObject::tr("Custom configs");
    item->countryCode = "noflag";
    item->isPremiumOnly = false;

    if (!pingInfos_.isEmpty())
    {
        for (const CustomConfigWithPingInfo &config : pingInfos_)
        {
            types::City city;
            city.id = LocationID::createCustomConfigLocationId(config.customConfig->filename());
            city.idNum = LocationID::customConfigCityIdNum(config.customConfig->filename());
            city.city = config.customConfig->name();
            city.nick = config.customConfig->nick();
            city.pingTimeMs = config.getPing();
            city.isPremiumOnly = false;
            city.isDisabled = false;

            city.customConfigType = config.customConfig->type();
            if (config.customConfig->type() == CUSTOM_CONFIG_OPENVPN) {
                const auto *ovpn = static_cast<const customconfigs::OvpnCustomConfig *>(config.customConfig.get());
                city.customConfigProtocol = (ovpn->globalProtocol() == "tcp") ? types::Protocol::OPENVPN_TCP : types::Protocol::OPENVPN_UDP;
                city.customConfigPort = config.port;
            } else if (config.customConfig->type() == CUSTOM_CONFIG_XRAY) {
                city.customConfigProtocol = types::Protocol::XRAY;
                city.customConfigPort = config.port;
            } else {
                city.customConfigProtocol = types::Protocol::WIREGUARD;
                city.customConfigPort = config.port;
            }
            city.customConfigIsCorrect = config.customConfig->isCorrect();
            city.customConfigErrorMessage = config.customConfig->getErrorForIncorrect();
#if !defined(Q_OS_LINUX)
            if (config.customConfig->type() == CUSTOM_CONFIG_XRAY) {
                city.customConfigIsCorrect = false;
                city.customConfigErrorMessage = QObject::tr("Xray custom configs are only supported on Linux.");
            }
#endif
            item->cities << city;
        }
    }

    emit locationsUpdated(item);
}

PingTime CustomConfigLocationsModel::CustomConfigWithPingInfo::getPing() const
{
    // return first not failed ping
    for (const RemoteItem &ri : remotes)
    {
        if (!ri.isHostname)
        {
            if (ri.ipOrHostname.pingTime != PingTime::PING_FAILED)
            {
                return ri.ipOrHostname.pingTime;
            }
        }
        else
        {
            if (ri.isResolved)
            {
                for (const IpItem &ipItem : ri.ips)
                {
                    if (ipItem.pingTime != PingTime::PING_FAILED)
                    {
                        return ipItem.pingTime;
                    }
                }
            }
            else
            {
                return PingTime::NO_PING_INFO;
            }
        }
    }

    return PingTime::PING_FAILED;
}


} //namespace locationsmodel
