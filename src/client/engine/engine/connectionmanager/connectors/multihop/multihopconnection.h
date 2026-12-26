#pragma once

#include <QVector>

#include "engine/connectionmanager/connectrequest.h"
#include "engine/connectionmanager/connectors/iconnection.h"

class IConnectionFactory;
class IConnectionAttemptStrategy;
class IConnectionAttemptStrategyFactory;

// Orchestrates one connector per chain hop. Hops are prepared independently (each with its own
// location strategy and hostname resolution), then dialed in entry -> buffer... -> exit order.
class MultiHopConnection : public IConnection
{
    Q_OBJECT
public:
    MultiHopConnection(QObject *parent, types::Protocol firstProtocol, const ConnectRequest &request,
                       IConnectionFactory *connectionFactory,
                       IConnectionAttemptStrategyFactory *attemptStrategyFactory,
                       bool isFirewallAlwaysOnPlusEnabled, bool isLockdownMode);
    ~MultiHopConnection() override;

    void startConnect() override;
    void startDisconnect() override;
    bool isDisconnected() const override;
    void teardown() override;
    QVector<ConnectedHop> connectedHops() const override;
    QString effectiveHostname() const override;
    QString effectiveIp() const override;

protected:
    void prepareImpl() override;

private:
    enum class State { Preparing, Prepared, Connecting, Connected, Stopping, Disconnected };

    void onStrategyResolved(int hop);
    void onConnectorPrepared(int hop);
    void onConnectorPrepareFailed(int hop, ConnectError err);
    void onConnectorConnected(int hop, const AdapterGatewayInfo &info);
    void onConnectorDisconnected(int hop);
    void onConnectorError(int hop, ConnectError err);
    void failPrepare(ConnectError err);
    void startHop(int hop);
    void finishDisconnect();

    ConnectRequest request_;
    IConnectionFactory *connectionFactory_;
    IConnectionAttemptStrategyFactory *attemptStrategyFactory_;
    bool isFirewallAlwaysOnPlusEnabled_;
    bool isLockdownMode_;

    QVector<IConnectionAttemptStrategy *> strategies_;
    QVector<IConnection *> connectors_;
    QVector<CurrentConnectionDescr> descriptors_;
    QVector<AdapterGatewayInfo> adapters_;
    QVector<QString> connectedIps_;
    int preparedCount_ = 0;
    int currentHop_ = -1;
    int pendingStop_ = 0;
    State state_ = State::Preparing;
    bool failed_ = false;
    bool stopRequested_ = false;
    bool disconnectedEmitted_ = false;
};

QString multiHopInterfaceName(const types::Protocol &protocol, int hopIndex);
uint32_t multiHopFwmark(const types::Protocol &protocol, int hopIndex);
