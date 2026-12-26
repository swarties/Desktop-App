#pragma once

#include <QByteArray>
#include <QJsonObject>
#include <QString>
#include <QStringList>

#include "icustomconfig.h"

namespace customconfigs {

// Imported Xray outbound configuration: either an Xray outbound/full config JSON or a
// vless://, vmess://, trojan://, or ss:// share URI. Secrets remain in-memory in outbound_
// and are never written to logs; only hostname/port are exposed for UI and ping/latency.
class XrayCustomConfig : public ICustomConfig
{
public:
    XrayCustomConfig() = default;

    CUSTOM_CONFIG_TYPE type() const override;
    QString name() const override;
    QString nick() const override;
    QString filename() const override;
    QStringList hostnames() const override;
    bool isAllowFirewallAfterConnection() const override;

    bool isCorrect() const override;
    QString getErrorForIncorrect() const override;

    static ICustomConfig *makeFromFile(const QString &filepath);

    // Returns the sanitized outbound with the selected resolved endpoint substituted.
    QString outboundJsonForEndpoint(const QString &endpointIp, uint port) const;
    uint getEndpointPort() const { return endpointPort_; }

private:
    void loadFromFile(const QString &filepath);
    void parseJsonConfig(const QByteArray &input);
    void parseShareUri(QString uri);
    void setError(const QString &message);
    void setFromOutbound(const QJsonObject &outbound);

    bool isCorrect_ = false;
    QString errMessage_;
    QString name_;
    QString filename_;
    QString nick_;
    QString endpointHostname_;
    uint endpointPort_ = 0;
    QString outboundProtocol_;
    QJsonObject outbound_;
    bool isAllowFirewallAfterConnection_ = true;
};

} // namespace customconfigs
