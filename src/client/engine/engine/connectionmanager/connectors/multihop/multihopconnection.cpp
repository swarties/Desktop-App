#include "multihopconnection.h"

#include "engine/connectionmanager/attemptstrategy/iconnectionattemptstrategy.h"
#include "engine/connectionmanager/attemptstrategy/iconnectionattemptstrategyfactory.h"
#include "engine/connectionmanager/connectors/iconnectionfactory.h"
#include "utils/log/categories.h"

namespace {

ConnectRequest makeHopConnectRequest(const ChainHopRequest &hop)
{
    ConnectRequest req;
    req.openVpn = hop.openVpn;
    req.wireGuard = hop.wireGuard;
    req.ikev2 = hop.ikev2;
    req.bli = hop.bli;
    req.connectionSettings = hop.connectionSettings;
    req.portMap = hop.portMap;
    req.proxySettings = hop.proxySettings;
    req.ipStackEgress = hop.ipStackEgress;
    req.preferredNodeHostname = hop.preferredNodeHostname;
    return req;
}

} // namespace

QString multiHopInterfaceName(const types::Protocol &protocol, int hopIndex)
{
    if (protocol.isXrayProtocol()) {
        return QStringLiteral("xray") + QString::number(hopIndex);
    }
    if (protocol.isWireGuardProtocol()) {
        return QStringLiteral("utun") + QString::number(420 + hopIndex);
    }
    if (protocol.isOpenVpnProtocol() || protocol.isStunnelOrWStunnelProtocol()) {
        return QStringLiteral("tun") + QString::number(420 + hopIndex);
    }
    return QString();
}

uint32_t multiHopFwmark(const types::Protocol &protocol, int hopIndex)
{
    if (protocol.isXrayProtocol()) {
        return 20320u + static_cast<uint32_t>(hopIndex);
    }
    if (protocol.isWireGuardProtocol()) {
        return 51820u + static_cast<uint32_t>(hopIndex);
    }
    if (protocol.isOpenVpnProtocol() || protocol.isStunnelOrWStunnelProtocol()) {
        return 20310u + static_cast<uint32_t>(hopIndex);
    }
    return 0;
}

MultiHopConnection::MultiHopConnection(QObject *parent, types::Protocol firstProtocol, const ConnectRequest &request,
                                       IConnectionFactory *connectionFactory,
                                       IConnectionAttemptStrategyFactory *attemptStrategyFactory,
                                       bool isFirewallAlwaysOnPlusEnabled, bool isLockdownMode)
    : IConnection(parent, firstProtocol),
      request_(request),
      connectionFactory_(connectionFactory),
      attemptStrategyFactory_(attemptStrategyFactory),
      isFirewallAlwaysOnPlusEnabled_(isFirewallAlwaysOnPlusEnabled),
      isLockdownMode_(isLockdownMode)
{
    capabilities_.connectTimeoutMs = 60 * 1000;
    capabilities_.needsSystemDnsRestore = true;
    capabilities_.supportsCachedConfig = false;
}

MultiHopConnection::~MultiHopConnection()
{
    teardown();
}

void MultiHopConnection::prepareImpl()
{
    const int hopCount = request_.hopRequests.size();
    if (hopCount < 2) {
        emit prepareFailed(ConnectError::kLocationUnavailable);
        return;
    }

    strategies_.resize(hopCount);
    connectors_.resize(hopCount);
    descriptors_.resize(hopCount);
    adapters_.resize(hopCount);
    connectedIps_.resize(hopCount);
    const bool hasUsableStoredConfig = connectionFactory_->hasUsableStoredConfig();

    for (int i = 0; i < hopCount; ++i) {
        const ChainHopRequest &hop = request_.hopRequests[i];
        if (!hop.bli) {
            failPrepare(ConnectError::kLocationUnavailable);
            return;
        }
        IConnectionAttemptStrategy *strategy = attemptStrategyFactory_->createStrategy(
            hop.bli, hop.connectionSettings, hop.portMap, hop.proxySettings, hop.preferredNodeHostname,
            isFirewallAlwaysOnPlusEnabled_, hasUsableStoredConfig, isLockdownMode_);
        if (strategy == nullptr) {
            failPrepare(ConnectError::kLocationUnavailable);
            return;
        }
        strategy->setParent(this);
        strategies_[i] = strategy;
        connect(strategy, &IConnectionAttemptStrategy::hostnamesResolved, this, [this, i]() {
            onStrategyResolved(i);
        });
        strategy->resolveHostnames();
    }
}

void MultiHopConnection::onStrategyResolved(int hop)
{
    if (failed_ || stopRequested_ || hop < 0 || hop >= strategies_.size()) {
        return;
    }
    IConnectionAttemptStrategy *strategy = strategies_[hop];
    CurrentConnectionDescr descr = strategy->getCurrentConnectionSettings();
    if (descr.connectionNodeType == CONNECTION_NODE_ERROR) {
        const ConnectError err = strategy->giveUpError();
        failPrepare(err != ConnectError::kNoError ? err : ConnectError::kLocationUnavailable);
        return;
    }
    types::Protocol protocol = descr.protocol;
    if (protocol == types::Protocol::UNINITIALIZED) {
        protocol = strategy->preResolveProtocol();
    }
    descr.adapterName = multiHopInterfaceName(protocol, hop);
    descr.fwmark = multiHopFwmark(protocol, hop);
    descriptors_[hop] = descr;

    const ConnectRequest hopReq = makeHopConnectRequest(request_.hopRequests[hop]);
    IConnection *connector = connectionFactory_->createConnection(protocol, this, hopReq);
    if (connector == nullptr) {
        failPrepare(ConnectError::kLocalProcessLaunchFailure);
        return;
    }
    connectors_[hop] = connector;

    connect(connector, &IConnection::prepared, this, [this, hop]() { onConnectorPrepared(hop); });
    connect(connector, &IConnection::prepareFailed, this, [this, hop](ConnectError err) {
        onConnectorPrepareFailed(hop, err);
    });
    connect(connector, &IConnection::connected, this, [this, hop](const AdapterGatewayInfo &info) {
        onConnectorConnected(hop, info);
    });
    connect(connector, &IConnection::disconnected, this, [this, hop]()  { onConnectorDisconnected(hop); });
    connect(connector, &IConnection::error, this, [this, hop](ConnectError err) { onConnectorError(hop, err); });
    connect(connector, &IConnection::interfaceUpdated, this, &IConnection::interfaceUpdated);

    AttemptEnvironment env = env_;
    // Inner hops are dialed over the previous hop by helper policy routing; keep the physical adapter
    // as the base environment until the predecessor reports its adapter.
    connector->prepare(descr, env);
}

void MultiHopConnection::onConnectorPrepared(int hop)
{
    if (failed_ || stopRequested_ || state_ != State::Preparing) {
        return;
    }
    ++preparedCount_;
    if (preparedCount_ == request_.hopRequests.size()) {
        state_ = State::Prepared;
        emit prepared();
    }
}

void MultiHopConnection::onConnectorPrepareFailed(int hop, ConnectError err)
{
    Q_UNUSED(hop);
    failPrepare(err);
}

void MultiHopConnection::failPrepare(ConnectError err)
{
    if (failed_) {
        return;
    }
    failed_ = true;
    state_ = State::Disconnected;
    emit prepareFailed(err);
}

void MultiHopConnection::startConnect()
{
    if (stopRequested_ || state_ != State::Prepared) {
        if (state_ == State::Disconnected && !disconnectedEmitted_) {
            disconnectedEmitted_ = true;
            emit disconnected();
        }
        return;
    }
    state_ = State::Connecting;
    startHop(0);
}

void MultiHopConnection::startHop(int hop)
{
    if (stopRequested_ || failed_ || hop < 0 || hop >= connectors_.size() || connectors_[hop] == nullptr) {
        return;
    }
    currentHop_ = hop;
    connectors_[hop]->startConnect();
}

void MultiHopConnection::onConnectorConnected(int hop, const AdapterGatewayInfo &info)
{
    if (stopRequested_ || failed_) {
        return;
    }
    adapters_[hop] = info;
    connectedIps_[hop] = connectors_[hop] ? connectors_[hop]->effectiveIp() : QString();
    if (hop + 1 < connectors_.size()) {
        emit multiHopProgress();
        if (!stopRequested_ && !failed_) {
            startHop(hop + 1);
        }
        return;
    }
    state_ = State::Connected;
    emit connected(info);
}

void MultiHopConnection::onConnectorDisconnected(int hop)
{
    Q_UNUSED(hop);
    if (stopRequested_ || state_ == State::Stopping) {
        if (pendingStop_ > 0) {
            --pendingStop_;
        }
        if (pendingStop_ <= 0) {
            finishDisconnect();
        }
        return;
    }
    if (state_ == State::Connecting || state_ == State::Connected || state_ == State::Prepared) {
        state_ = State::Disconnected;
        if (!disconnectedEmitted_) {
            disconnectedEmitted_ = true;
            emit disconnected();
        }
    }
}

void MultiHopConnection::onConnectorError(int hop, ConnectError err)
{
    Q_UNUSED(hop);
    if (!stopRequested_ && !failed_) {
        emit error(err);
    }
}

void MultiHopConnection::startDisconnect()
{
    if (state_ == State::Disconnected || disconnectedEmitted_) {
        if (!disconnectedEmitted_) {
            disconnectedEmitted_ = true;
            emit disconnected();
        }
        return;
    }
    if (stopRequested_) {
        return;
    }
    stopRequested_ = true;
    state_ = State::Stopping;
    pendingStop_ = 0;
    for (IConnection *c : connectors_) {
        if (c != nullptr && !c->isDisconnected()) {
            ++pendingStop_;
        }
    }
    if (pendingStop_ == 0) {
        finishDisconnect();
        return;
    }
    for (IConnection *c : connectors_) {
        if (c != nullptr && !c->isDisconnected()) {
            c->startDisconnect();
        }
    }
}

void MultiHopConnection::finishDisconnect()
{
    state_ = State::Disconnected;
    if (!disconnectedEmitted_) {
        disconnectedEmitted_ = true;
        emit disconnected();
    }
}

bool MultiHopConnection::isDisconnected() const
{
    return state_ == State::Disconnected;
}

void MultiHopConnection::teardown()
{
    for (IConnection *c : connectors_) {
        if (c == nullptr) {
            continue;
        }
        if (!c->isDisconnected()) {
            c->startDisconnect();
        }
        c->wait(2000);
        c->teardown();
    }
}

QVector<ConnectedHop> MultiHopConnection::connectedHops() const
{
    QVector<ConnectedHop> result;
    const int count = descriptors_.size();
    for (int i = 0; i < count; ++i) {
        if (descriptors_[i].connectionNodeType == CONNECTION_NODE_ERROR ||
            adapters_[i].adapterName().isEmpty()) {
            continue;
        }
        ConnectedHop hop;
        hop.descr = descriptors_[i];
        hop.adapter = adapters_[i];
        hop.connectedIp = connectedIps_.value(i);
        if (i < request_.hopRequests.size()) {
            hop.role = request_.hopRequests[i].role;
        }
        result.push_back(hop);
    }
    return result;
}

QString MultiHopConnection::effectiveHostname() const
{
    if (!descriptors_.isEmpty() && !descriptors_.last().hostname.isEmpty()) {
        return descriptors_.last().hostname;
    }
    return descr_.hostname;
}

QString MultiHopConnection::effectiveIp() const
{
    if (!descriptors_.isEmpty() && !descriptors_.last().ip.isEmpty()) {
        return descriptors_.last().ip;
    }
    return descr_.ip;
}
