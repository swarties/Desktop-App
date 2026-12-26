#pragma once

#include <QHash>
#include <QHostInfo>
#include <QObject>
#include <wsnet/WSNet.h>
#include "baselocationinfo.h"
#include "engine/customconfigs/icustomconfig.h"
#include "types/location.h"
#include "types/locationid.h"
#include "types/pingtime.h"
#include "wsnet/WSNetDnsRequestResult.h"

class IConnectStateController;
class INetworkDetectionManager;
class QTcpSocket;

namespace locationsmodel {

// Managing locations (generic API-locations and static IPs locations). Converts the apiinfo::Location vector to LocationItem vector.
// Detecting and adding best location. Makes and updates the ping for each location.
class CustomConfigLocationsModel : public QObject
{
    Q_OBJECT
public:
    explicit CustomConfigLocationsModel(QObject *parent, IConnectStateController *stateController, INetworkDetectionManager *networkDetectionManager);

    void setCustomConfigs(const QVector<QSharedPointer<const customconfigs::ICustomConfig>> &customConfigs);
    void resendLocations();
    void clear();

    QSharedPointer<BaseLocationInfo> getMutableLocationInfoById(const LocationID &locationId);

signals:
    void locationsUpdated( QSharedPointer<types::Location> location);
    void locationPingTimeChanged(const LocationID &id, PingTime timeMs);
    void whitelistIpsChanged(const QStringList &ips);

private:
    IConnectStateController *connectStateController_;
    INetworkDetectionManager *networkDetectionManager_;

    struct IpItem
    {
        QString ip;
        PingTime pingTime;
    };

    struct RemoteItem
    {
        IpItem ipOrHostname;       // hostname or ip depending isHostname value
        bool isHostname;

        // make sense only for hostname
        bool isResolved;
        QVector<IpItem> ips;

        RemoteItem() : isHostname(false), isResolved(false) {}
    };

    struct CustomConfigWithPingInfo
    {
        QSharedPointer<const customconfigs::ICustomConfig> customConfig;
        uint port = 0;

        QVector<RemoteItem> remotes;

        PingTime getPing() const;
    };

    QVector<CustomConfigWithPingInfo> pingInfos_;
    QHash<QString, QTcpSocket *> activeTcpProbes_;

    bool isAllResolved() const;
    void startTcpPingAndWhitelistIps();
    void probeAllEndpoints();
    void startTcpProbe(const QString &ip, uint port);
    void finishTcpProbe(QTcpSocket *socket, const QString &key, const QString &ip, uint port,
                        bool success, int elapsedMs);
    void setTcpPingResult(const QString &ip, uint port, PingTime pingTime);
    void cancelTcpProbes();
    void generateLocationsUpdated();
    void onDnsRequestFinished(const QString &hostname, std::shared_ptr<wsnet::WSNetDnsRequestResult> result);
};

} //namespace locationsmodel
