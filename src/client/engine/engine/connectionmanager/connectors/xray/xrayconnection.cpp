#include "xrayconnection.h"

#include "types/ipaddress.h"
#include "utils/log/categories.h"

namespace {

constexpr int kXrayDefaultMtu = 1420;
constexpr const char *kXrayAdapterName = "xray0";
constexpr int kXrayDefaultFwmark = 20320;
constexpr const char *kXrayTunAddressPrefix = "10.255.255.";

int xrayInstanceIndex(const QString &adapterName)
{
    const QString prefix = QStringLiteral("xray");
    if (!adapterName.startsWith(prefix)) {
        return -1;
    }
    bool ok = false;
    const int idx = adapterName.mid(prefix.size()).toInt(&ok);
    if (!ok || idx < 0 || idx >= 16) {
        return -1;
    }
    return idx;
}

QString xrayTunAddress(const QString &adapterName)
{
    const int idx = xrayInstanceIndex(adapterName);
    if (idx < 0) {
        return QString::fromLatin1(kXrayTunAddressPrefix) + QStringLiteral("1");
    }
    return QString::fromLatin1(kXrayTunAddressPrefix) + QString::number(1 + idx * 4);
}

ConnectorCapabilities xrayConnectorCapabilities()
{
    ConnectorCapabilities caps;
    caps.connectTimeoutMs = 30 * 1000;
    caps.supportsCachedConfig = false;
    caps.needsSystemDnsRestore = false;
    return caps;
}

} // namespace

XrayConnection::XrayConnection(QObject *parent, Helper *helper, types::Protocol protocol)
    : IConnection(parent, protocol), helper_(helper)
{
    capabilities_ = xrayConnectorCapabilities();
}

XrayConnection::~XrayConnection()
{
    isTornDown_ = true;
    doStopThread_ = true;
    stopSignal_.release();
    wait();
}

QString XrayConnection::getXrayAdapterName()
{
    return QString::fromLatin1(kXrayAdapterName);
}

QString XrayConnection::adapterName() const
{
    return descr_.adapterName.isEmpty() ? QString::fromLatin1(kXrayAdapterName) : descr_.adapterName;
}

uint32_t XrayConnection::fwmark() const
{
    return descr_.fwmark != 0 ? descr_.fwmark : static_cast<uint32_t>(kXrayDefaultFwmark);
}

void XrayConnection::teardown()
{
    isTornDown_ = true;
    doStopThread_ = true;
    stopSignal_.release();
    if (isRunning()) {
        wait();
    }
    if (isDialed_) {
        helper_->stopXray();
        isDialed_ = false;
    }
}

void XrayConnection::prepareImpl()
{
    if (descr_.connectionNodeType != CONNECTION_NODE_CUSTOM_CONFIG || descr_.xray.outboundJson.isEmpty()) {
        qCWarning(LOG_CONNECTION) << "Xray custom config is missing outbound JSON";
        emit prepareFailed(ConnectError::kCustomConfigInvalid);
        return;
    }
    outboundJson_ = descr_.xray.outboundJson;
    adapterGatewayInfo_.clear();
    const QString iface = adapterName();
    adapterGatewayInfo_.setAdapterName(iface);
    const types::IpAddress address(xrayTunAddress(iface).toStdString());
    if (address.isValid()) {
        adapterGatewayInfo_.addAdapterIp(address);
        adapterGatewayInfo_.addGatewayIp(address);
    }
    // DNS queries addressed to a public resolver are captured by the TUN and sent through the
    // outbound proxy; advertising it also whitelists the resolver in DNS-leak protection.
    adapterGatewayInfo_.addDnsServer(types::IpAddress("1.1.1.1"));
    emit prepared();
}

void XrayConnection::startConnect()
{
    if (isRunning()) {
        wait();
    }
    isTornDown_ = false;
    doStopThread_ = false;
    setState(ConnectionState::CONNECTING);
    while (stopSignal_.tryAcquire()) {
    }
    start(LowPriority);
}

void XrayConnection::startDisconnect()
{
    if (isDisconnected()) {
        emit disconnected();
        return;
    }
    doStopThread_ = true;
    stopSignal_.release();
}

bool XrayConnection::isDisconnected() const
{
    return getState() == ConnectionState::DISCONNECTED;
}

XrayConnection::ConnectionState XrayConnection::getState() const
{
    QMutexLocker lock(&stateMutex_);
    return state_;
}

void XrayConnection::setState(ConnectionState state)
{
    QMutexLocker lock(&stateMutex_);
    state_ = state;
}

void XrayConnection::setError(ConnectError err)
{
    emit error(err);
}

void XrayConnection::run()
{
    QString detail;
    if (doStopThread_) {
        setState(ConnectionState::DISCONNECTED);
        if (!isTornDown_) {
            emit disconnected();
        }
        return;
    }

    if (!helper_->startXray(outboundJson_, kXrayDefaultMtu, detail, adapterName(), fwmark())) {
        qCWarning(LOG_CONNECTION) << "Xray start failed:" << detail;
        setError(ConnectError::kTunnelEstablishmentFailure);
        setState(ConnectionState::DISCONNECTED);
        if (!isTornDown_) {
            emit disconnected();
        }
        return;
    }
    isDialed_ = true;

    emit interfaceUpdated(adapterName());
    setState(ConnectionState::CONNECTED);
    if (!isTornDown_) {
        emit connected(adapterGatewayInfo_);
    }

    while (!doStopThread_) {
        bool running = false;
        if (!helper_->getXrayStatus(running, adapterName()) || !running) {
            qCWarning(LOG_CONNECTION) << "Xray process exited unexpectedly";
            if (!doStopThread_ && !isTornDown_) {
                setError(ConnectError::kTunnelEstablishmentFailure);
            }
            break;
        }
        stopSignal_.tryAcquire(1, 250);
    }

    helper_->stopXray(adapterName());
    isDialed_ = false;
    setState(ConnectionState::DISCONNECTED);
    if (!isTornDown_) {
        emit disconnected();
    }
}
