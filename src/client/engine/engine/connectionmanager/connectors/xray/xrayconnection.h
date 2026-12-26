#pragma once

#include <atomic>
#include <QMutex>
#include <QSemaphore>

#include "engine/adaptergatewayinfo.h"
#include "engine/connectionmanager/connectors/iconnection.h"
#include "engine/helper/helper.h"

class XrayConnection : public IConnection
{
    Q_OBJECT

public:
    explicit XrayConnection(QObject *parent, Helper *helper, types::Protocol protocol);
    ~XrayConnection() override;

    void teardown() override;
    void startConnect() override;
    void startDisconnect() override;
    bool isDisconnected() const override;

    static QString getXrayAdapterName();
    QString adapterName() const;
    uint32_t fwmark() const;

protected:
    void prepareImpl() override;
    void run() override;

private:
    enum class ConnectionState { DISCONNECTED, CONNECTING, CONNECTED };

    ConnectionState getState() const;
    void setState(ConnectionState state);
    void setError(ConnectError err);

    Helper *helper_;
    QString outboundJson_;
    AdapterGatewayInfo adapterGatewayInfo_;
    mutable QMutex stateMutex_;
    ConnectionState state_ = ConnectionState::DISCONNECTED;
    std::atomic<bool> doStopThread_{false};
    std::atomic<bool> isTornDown_{false};
    QSemaphore stopSignal_;
    bool isDialed_ = false;
};
