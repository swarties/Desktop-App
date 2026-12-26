#include "xraycustomconfig.h"

#include <QByteArray>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QMap>
#include <QUrl>
#include <QUrlQuery>

namespace customconfigs {

namespace {

constexpr qint64 kMaxConfigFileSize = 512 * 1024;
constexpr int kMaxJsonDepth = 32;

bool isTruthy(const QString &value)
{
    const QString v = value.trimmed().toLower();
    return v == "1" || v == "true" || v == "yes";
}

bool isTruthy(const QJsonValue &value)
{
    if (value.isBool()) {
        return value.toBool();
    }
    if (value.isString()) {
        return isTruthy(value.toString());
    }
    if (value.isDouble()) {
        return value.toDouble() == 1.0;
    }
    return false;
}

QString percentDecode(const QString &value)
{
    return QUrl::fromPercentEncoding(value.toUtf8());
}

bool decodeBase64Any(const QString &input, QByteArray &out)
{
    QString cleaned;
    cleaned.reserve(input.size());
    for (const QChar ch : input) {
        if (!ch.isSpace()) {
            cleaned.append(ch);
        }
    }
    if (cleaned.isEmpty()) {
        return false;
    }
    cleaned.replace('-', '+');
    cleaned.replace('_', '/');
    while (cleaned.size() % 4 != 0) {
        cleaned.append('=');
    }
    const auto result = QByteArray::fromBase64Encoding(
        cleaned.toLatin1(),
        QByteArray::Base64Encoding | QByteArray::AbortOnBase64DecodingErrors);
    if (!result || result.decoded.isEmpty()) {
        return false;
    }
    out = result.decoded;
    return true;
}

bool isIpv6Host(const QString &host)
{
    return host.contains(':') || host.startsWith('[');
}

bool parsePortValue(const QJsonValue &value, uint &out)
{
    if (value.isDouble()) {
        const double d = value.toDouble();
        if (d < 1 || d > 65535 || d != static_cast<double>(static_cast<int>(d))) {
            return false;
        }
        out = static_cast<uint>(d);
        return true;
    }
    if (value.isString()) {
        bool ok = false;
        const uint p = value.toString().trimmed().toUInt(&ok);
        if (!ok || p == 0 || p > 65535) {
            return false;
        }
        out = p;
        return true;
    }
    return false;
}

bool parsePortString(const QString &value, uint &out)
{
    bool ok = false;
    const uint p = value.trimmed().toUInt(&ok);
    if (!ok || p == 0 || p > 65535) {
        return false;
    }
    out = p;
    return true;
}

bool validateHostForImport(const QString &host, QString &err)
{
    if (host.isEmpty() || host.size() > 253 || host.contains('/') || host.contains(' ') ||
        host.contains('\t') || host.contains('\r') || host.contains('\n') || host.contains('@')) {
        err = QStringLiteral("Invalid server hostname");
        return false;
    }
    if (isIpv6Host(host)) {
        err = QStringLiteral("IPv6 endpoints are not supported");
        return false;
    }
    return true;
}

bool parseQuery(const QUrl &url, QMap<QString, QString> &params, QString &err)
{
    const QString query = url.query(QUrl::FullyEncoded);
    if (!query.isEmpty()) {
        const QStringList pairs = query.split('&', Qt::SkipEmptyParts);
        for (const QString &pair : pairs) {
            const int eq = pair.indexOf('=');
            const QString key = percentDecode(eq >= 0 ? pair.left(eq) : pair);
            const QString value = percentDecode(eq >= 0 ? pair.mid(eq + 1) : QString());
            if (key.isEmpty()) {
                continue;
            }
            params.insert(key, value);
        }
    }

    if (params.contains("allowInsecure") && isTruthy(params.value("allowInsecure"))) {
        err = QStringLiteral("Insecure TLS option rejected; use certificate pinning or verifyPeerCertByName");
        return false;
    }
    if (params.contains("insecure") && isTruthy(params.value("insecure"))) {
        err = QStringLiteral("Insecure TLS option rejected; use certificate pinning or verifyPeerCertByName");
        return false;
    }
    params.remove("allowInsecure");
    params.remove("insecure");

    const QStringList oldPinKeys = {
        QStringLiteral("pinnedPeerCertificateChainSha256"),
        QStringLiteral("pinnedPeerCertificatePublicKeySha256"),
    };
    for (const QString &oldKey : oldPinKeys) {
        if (params.contains(oldKey)) {
            const QString value = params.take(oldKey);
            if (!params.contains(QStringLiteral("pinnedPeerCertSha256"))) {
                params.insert(QStringLiteral("pinnedPeerCertSha256"), value);
            }
        }
    }
    if (params.contains(QStringLiteral("verifyPeerCertInNames"))) {
        const QString value = params.take(QStringLiteral("verifyPeerCertInNames"));
        if (!params.contains(QStringLiteral("verifyPeerCertByName"))) {
            params.insert(QStringLiteral("verifyPeerCertByName"), value);
        }
    }
    return true;
}

bool buildStreamSettings(const QString &host,
                         const QMap<QString, QString> &params,
                         const QString &defaultSecurity,
                         QJsonObject &stream,
                         QString &err)
{
    const QString network = params.value(QStringLiteral("type"), QStringLiteral("tcp")).trimmed().toLower();
    const QString security = params.value(QStringLiteral("security"), defaultSecurity).trimmed().toLower();
    QString sni = params.value(QStringLiteral("sni"));
    if (sni.isEmpty()) {
        sni = params.value(QStringLiteral("peer"));
    }
    if (sni.isEmpty()) {
        sni = host;
    }
    QString fingerprint = params.value(QStringLiteral("fp")).trimmed();
    const QString pinned = params.value(QStringLiteral("pinnedPeerCertSha256")).trimmed();
    const QString verifiedName = params.value(QStringLiteral("verifyPeerCertByName")).trimmed();
    if (fingerprint.isEmpty() && (security == QStringLiteral("reality") || security == QStringLiteral("tls"))) {
        // Match Amnezia/Hiddify: avoid Go's distinguishable default ClientHello when a URI omits fp.
        fingerprint = QStringLiteral("chrome");
    }

    stream.insert(QStringLiteral("network"), network);
    if (security == QStringLiteral("reality")) {
        const QString publicKey = params.value(QStringLiteral("pbk")).trimmed();
        if (publicKey.isEmpty()) {
            err = QStringLiteral("Reality URI is missing public key");
            return false;
        }
        QJsonObject reality;
        reality.insert(QStringLiteral("serverName"), sni);
        reality.insert(QStringLiteral("publicKey"), publicKey);
        reality.insert(QStringLiteral("shortId"), params.value(QStringLiteral("sid")));
        if (!fingerprint.isEmpty()) {
            reality.insert(QStringLiteral("fingerprint"), fingerprint);
        }
        if (!params.value(QStringLiteral("spx")).isEmpty()) {
            reality.insert(QStringLiteral("spiderX"), params.value(QStringLiteral("spx")));
        }
        stream.insert(QStringLiteral("security"), QStringLiteral("reality"));
        stream.insert(QStringLiteral("realitySettings"), reality);
    } else if (security == QStringLiteral("tls")) {
        QJsonObject tls;
        tls.insert(QStringLiteral("serverName"), sni);
        const QString alpn = params.value(QStringLiteral("alpn"));
        if (!alpn.isEmpty()) {
            QJsonArray values;
            for (const QString &part : alpn.split(',', Qt::SkipEmptyParts)) {
                const QString trimmed = part.trimmed();
                if (!trimmed.isEmpty()) {
                    values.append(trimmed);
                }
            }
            if (!values.isEmpty()) {
                tls.insert(QStringLiteral("alpn"), values);
            }
        }
        if (!fingerprint.isEmpty()) {
            tls.insert(QStringLiteral("fingerprint"), fingerprint);
        }
        if (!pinned.isEmpty()) {
            tls.insert(QStringLiteral("pinnedPeerCertSha256"), pinned);
        }
        if (!verifiedName.isEmpty()) {
            tls.insert(QStringLiteral("verifyPeerCertByName"), verifiedName);
        }
        stream.insert(QStringLiteral("security"), QStringLiteral("tls"));
        stream.insert(QStringLiteral("tlsSettings"), tls);
    } else if (security.isEmpty() || security == QStringLiteral("none")) {
        stream.insert(QStringLiteral("security"), QStringLiteral("none"));
    } else {
        err = QStringLiteral("Unsupported URI security mode");
        return false;
    }

    const QString hostHeader = params.value(QStringLiteral("host")).trimmed();
    QString path = params.value(QStringLiteral("path")).trimmed();
    if (path.isEmpty()) {
        path = params.value(QStringLiteral("serviceName")).trimmed();
    }

    if (network == QStringLiteral("ws")) {
        QJsonObject ws;
        ws.insert(QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path);
        if (!hostHeader.isEmpty()) {
            QJsonObject headers;
            headers.insert(QStringLiteral("Host"), hostHeader);
            ws.insert(QStringLiteral("headers"), headers);
        }
        stream.insert(QStringLiteral("wsSettings"), ws);
    } else if (network == QStringLiteral("grpc") || network == QStringLiteral("gun")) {
        QJsonObject grpc;
        grpc.insert(QStringLiteral("serviceName"), path);
        stream.insert(QStringLiteral("grpcSettings"), grpc);
    } else if (network == QStringLiteral("xhttp") || network == QStringLiteral("splithttp")) {
        QJsonObject xhttp;
        xhttp.insert(QStringLiteral("path"), path.isEmpty() ? QStringLiteral("/") : path);
        if (!hostHeader.isEmpty()) {
            xhttp.insert(QStringLiteral("host"), hostHeader);
        }
        stream.insert(QStringLiteral("xhttpSettings"), xhttp);
    } else if (network == QStringLiteral("tcp") &&
               params.value(QStringLiteral("headerType")).compare(QStringLiteral("http"), Qt::CaseInsensitive) == 0) {
        QJsonObject request;
        QJsonArray paths;
        paths.append(path.isEmpty() ? QStringLiteral("/") : path);
        QJsonObject headers;
        QJsonArray hosts;
        hosts.append(hostHeader.isEmpty() ? host : hostHeader);
        headers.insert(QStringLiteral("Host"), hosts);
        request.insert(QStringLiteral("path"), paths);
        request.insert(QStringLiteral("headers"), headers);
        QJsonObject header;
        header.insert(QStringLiteral("type"), QStringLiteral("http"));
        header.insert(QStringLiteral("request"), request);
        QJsonObject tcp;
        tcp.insert(QStringLiteral("header"), header);
        stream.insert(QStringLiteral("tcpSettings"), tcp);
    }
    return true;
}

QJsonObject buildOutbound(const QString &protocol, const QJsonObject &settings, const QJsonObject &stream)
{
    QJsonObject outbound;
    outbound.insert(QStringLiteral("tag"), QStringLiteral("proxy"));
    outbound.insert(QStringLiteral("protocol"), protocol);
    outbound.insert(QStringLiteral("settings"), settings);
    outbound.insert(QStringLiteral("streamSettings"), stream);
    return outbound;
}

bool portFromUrl(const QUrl &url, uint &port, QString &err)
{
    const int p = url.port(443);
    if (p <= 0 || p > 65535) {
        err = QStringLiteral("Invalid endpoint port");
        return false;
    }
    port = static_cast<uint>(p);
    return true;
}

bool parseVless(const QUrl &url, QJsonObject &outbound, QString &host, uint &port, QString &err)
{
    if (!portFromUrl(url, port, err)) {
        return false;
    }
    host = url.host(QUrl::FullyDecoded);
    if (!validateHostForImport(host, err)) {
        return false;
    }
    const QString uuid = percentDecode(url.userName(QUrl::FullyEncoded));
    if (uuid.isEmpty()) {
        err = QStringLiteral("VLESS URI is missing a user id");
        return false;
    }
    QMap<QString, QString> params;
    if (!parseQuery(url, params, err)) {
        return false;
    }
    QJsonObject stream;
    if (!buildStreamSettings(host, params, QStringLiteral("none"), stream, err)) {
        return false;
    }

    QJsonObject user;
    user.insert(QStringLiteral("id"), uuid);
    const QString encryption = params.value(QStringLiteral("encryption"));
    user.insert(QStringLiteral("encryption"), encryption.isEmpty() ? QStringLiteral("none") : encryption);
    const QString flow = params.value(QStringLiteral("flow"));
    if (!flow.isEmpty()) {
        user.insert(QStringLiteral("flow"), flow);
    }
    QJsonArray users;
    users.append(user);
    QJsonObject server;
    server.insert(QStringLiteral("address"), host);
    server.insert(QStringLiteral("port"), static_cast<int>(port));
    server.insert(QStringLiteral("users"), users);
    QJsonArray vnext;
    vnext.append(server);
    QJsonObject settings;
    settings.insert(QStringLiteral("vnext"), vnext);
    outbound = buildOutbound(QStringLiteral("vless"), settings, stream);
    return true;
}

bool parseTrojan(const QUrl &url, QJsonObject &outbound, QString &host, uint &port, QString &err)
{
    if (!portFromUrl(url, port, err)) {
        return false;
    }
    host = url.host(QUrl::FullyDecoded);
    if (!validateHostForImport(host, err)) {
        return false;
    }
    const QString password = percentDecode(url.userInfo(QUrl::FullyEncoded));
    if (password.isEmpty()) {
        err = QStringLiteral("Trojan URI is missing a password");
        return false;
    }
    QMap<QString, QString> params;
    if (!parseQuery(url, params, err)) {
        return false;
    }
    QJsonObject stream;
    if (!buildStreamSettings(host, params, QStringLiteral("tls"), stream, err)) {
        return false;
    }
    QJsonObject server;
    server.insert(QStringLiteral("address"), host);
    server.insert(QStringLiteral("port"), static_cast<int>(port));
    server.insert(QStringLiteral("password"), password);
    QJsonArray servers;
    servers.append(server);
    QJsonObject settings;
    settings.insert(QStringLiteral("servers"), servers);
    outbound = buildOutbound(QStringLiteral("trojan"), settings, stream);
    return true;
}

bool parseVmess(const QString &uri, QJsonObject &outbound, QString &host, uint &port, QString &err)
{
    const QString prefix = QStringLiteral("vmess://");
    if (!uri.startsWith(prefix, Qt::CaseInsensitive)) {
        err = QStringLiteral("Invalid vmess URI");
        return false;
    }
    QString rest = uri.mid(prefix.size());
    const int hash = rest.indexOf('#');
    if (hash >= 0) {
        rest = rest.left(hash);
    }
    QByteArray decoded;
    if (!decodeBase64Any(rest, decoded)) {
        err = QStringLiteral("Invalid vmess payload encoding");
        return false;
    }
    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(decoded, &parseError);
    if (parseError.error != QJsonParseError::NoError || !doc.isObject()) {
        err = QStringLiteral("Invalid vmess payload");
        return false;
    }
    const QJsonObject obj = doc.object();
    host = obj.value(QStringLiteral("add")).toString().trimmed();
    if (!validateHostForImport(host, err)) {
        return false;
    }
    if (!parsePortValue(obj.value(QStringLiteral("port")), port)) {
        err = QStringLiteral("Invalid vmess port");
        return false;
    }
    const QString uuid = obj.value(QStringLiteral("id")).toString().trimmed();
    if (uuid.isEmpty()) {
        err = QStringLiteral("VMess payload is missing an id");
        return false;
    }
    if (obj.contains(QStringLiteral("allowInsecure")) && isTruthy(obj.value(QStringLiteral("allowInsecure")))) {
        err = QStringLiteral("Insecure TLS option rejected");
        return false;
    }

    QMap<QString, QString> params;
    params.insert(QStringLiteral("type"), obj.value(QStringLiteral("net")).toString(QStringLiteral("tcp")));
    params.insert(QStringLiteral("security"), QStringLiteral("none"));
    params.insert(QStringLiteral("headerType"), obj.value(QStringLiteral("type")).toString(QStringLiteral("none")));
    const QString tls = obj.value(QStringLiteral("tls")).toString().trimmed().toLower();
    if (tls == QStringLiteral("tls")) {
        params.insert(QStringLiteral("security"), QStringLiteral("tls"));
    } else if (tls == QStringLiteral("reality")) {
        params.insert(QStringLiteral("security"), QStringLiteral("reality"));
    } else if (!tls.isEmpty() && tls != QStringLiteral("none")) {
        err = QStringLiteral("Unsupported vmess TLS mode");
        return false;
    }
    for (const QString &key : {QStringLiteral("host"), QStringLiteral("path"), QStringLiteral("sni"),
                               QStringLiteral("alpn"), QStringLiteral("fp"), QStringLiteral("pbk"),
                               QStringLiteral("sid"), QStringLiteral("spx")}) {
        const QString value = obj.value(key).toString();
        if (!value.isEmpty()) {
            params.insert(key, value);
        }
    }
    QJsonObject stream;
    if (!buildStreamSettings(host, params, QStringLiteral("none"), stream, err)) {
        return false;
    }
    QJsonObject user;
    user.insert(QStringLiteral("id"), uuid);
    uint alterId = 0;
    if (obj.contains(QStringLiteral("aid"))) {
        parsePortValue(obj.value(QStringLiteral("aid")), alterId);
    }
    user.insert(QStringLiteral("alterId"), static_cast<int>(alterId));
    user.insert(QStringLiteral("security"), obj.value(QStringLiteral("scy")).toString(QStringLiteral("auto")));
    user.insert(QStringLiteral("level"), 0);
    QJsonArray users;
    users.append(user);
    QJsonObject server;
    server.insert(QStringLiteral("address"), host);
    server.insert(QStringLiteral("port"), static_cast<int>(port));
    server.insert(QStringLiteral("users"), users);
    QJsonArray vnext;
    vnext.append(server);
    QJsonObject settings;
    settings.insert(QStringLiteral("vnext"), vnext);
    outbound = buildOutbound(QStringLiteral("vmess"), settings, stream);
    return true;
}

bool parseSs(const QString &uri, QJsonObject &outbound, QString &host, uint &port, QString &err)
{
    const QString prefix = QStringLiteral("ss://");
    if (!uri.startsWith(prefix, Qt::CaseInsensitive)) {
        err = QStringLiteral("Invalid shadowsocks URI");
        return false;
    }
    QString rest = uri.mid(prefix.size());
    const int hash = rest.indexOf('#');
    if (hash >= 0) {
        rest = rest.left(hash);
    }
    const int queryPos = rest.indexOf('?');
    if (queryPos >= 0) {
        rest = rest.left(queryPos);
    }
    if (rest.isEmpty()) {
        err = QStringLiteral("Invalid shadowsocks URI");
        return false;
    }

    auto parseHostAndPort = [&](const QString &hostPort, QString &outHost, uint &outPort) -> bool {
        if (hostPort.isEmpty() || hostPort.startsWith('[') || hostPort.count(':') != 1) {
            err = QStringLiteral("Invalid shadowsocks endpoint");
            return false;
        }
        const int colon = hostPort.lastIndexOf(':');
        if (colon <= 0 || colon == hostPort.size() - 1) {
            err = QStringLiteral("Invalid shadowsocks endpoint");
            return false;
        }
        const QString h = hostPort.left(colon);
        if (!validateHostForImport(h, err)) {
            return false;
        }
        uint p = 0;
        if (!parsePortString(hostPort.mid(colon + 1), p)) {
            err = QStringLiteral("Invalid shadowsocks port");
            return false;
        }
        outHost = h;
        outPort = p;
        return true;
    };

    QString credentialsText;
    QString hostPort;
    const int at = rest.indexOf('@');
    if (at >= 0) {
        const QString userPart = rest.left(at);
        hostPort = rest.mid(at + 1);
        QByteArray decoded;
        if (decodeBase64Any(userPart, decoded)) {
            credentialsText = QString::fromUtf8(decoded);
        } else {
            credentialsText = percentDecode(userPart);
        }
    } else {
        QByteArray decoded;
        if (!decodeBase64Any(rest, decoded)) {
            err = QStringLiteral("Invalid shadowsocks payload encoding");
            return false;
        }
        const QString full = percentDecode(QString::fromUtf8(decoded));
        const int splitAt = full.lastIndexOf('@');
        if (splitAt <= 0) {
            err = QStringLiteral("Invalid shadowsocks payload");
            return false;
        }
        credentialsText = full.left(splitAt);
        hostPort = full.mid(splitAt + 1);
    }

    const int methodColon = credentialsText.indexOf(':');
    if (methodColon <= 0 || methodColon == credentialsText.size() - 1) {
        err = QStringLiteral("Invalid shadowsocks credentials");
        return false;
    }
    const QString method = credentialsText.left(methodColon).trimmed();
    const QString password = credentialsText.mid(methodColon + 1);
    if (method.isEmpty() || password.isEmpty()) {
        err = QStringLiteral("Invalid shadowsocks credentials");
        return false;
    }
    if (!parseHostAndPort(hostPort, host, port)) {
        return false;
    }

    QJsonObject stream;
    stream.insert(QStringLiteral("network"), QStringLiteral("tcp"));
    stream.insert(QStringLiteral("security"), QStringLiteral("none"));
    QJsonObject server;
    server.insert(QStringLiteral("address"), host);
    server.insert(QStringLiteral("port"), static_cast<int>(port));
    server.insert(QStringLiteral("method"), method);
    server.insert(QStringLiteral("password"), password);
    QJsonArray servers;
    servers.append(server);
    QJsonObject settings;
    settings.insert(QStringLiteral("servers"), servers);
    outbound = buildOutbound(QStringLiteral("shadowsocks"), settings, stream);
    return true;
}

bool sanitizeObject(QJsonObject &obj, QString &err, int depth);

bool sanitizeValue(const QJsonValue &value, QJsonValue &result, QString &err, int depth)
{
    if (depth > kMaxJsonDepth) {
        err = QStringLiteral("Xray config is too deeply nested");
        return false;
    }
    if (value.isObject()) {
        QJsonObject obj = value.toObject();
        if (!sanitizeObject(obj, err, depth + 1)) {
            return false;
        }
        result = obj;
        return true;
    }
    if (value.isArray()) {
        QJsonArray array;
        const QJsonArray source = value.toArray();
        for (const QJsonValue &item : source) {
            QJsonValue sanitized;
            if (!sanitizeValue(item, sanitized, err, depth + 1)) {
                return false;
            }
            array.append(sanitized);
        }
        result = array;
        return true;
    }
    result = value;
    return true;
}

bool sanitizeObject(QJsonObject &obj, QString &err, int depth)
{
    for (const QString &unsafeKey : {QStringLiteral("autoSystemRoutingTable"),
                                      QStringLiteral("autoOutboundsInterface"),
                                      QStringLiteral("autoSystemDnsToGateway")}) {
        obj.remove(unsafeKey);
    }
    if (obj.contains(QStringLiteral("allowInsecure"))) {
        if (isTruthy(obj.value(QStringLiteral("allowInsecure")))) {
            err = QStringLiteral("Insecure TLS option rejected; use certificate pinning or verifyPeerCertByName");
            return false;
        }
        obj.remove(QStringLiteral("allowInsecure"));
    }
    for (const QString &oldKey : {QStringLiteral("pinnedPeerCertificateChainSha256"),
                                    QStringLiteral("pinnedPeerCertificatePublicKeySha256")}) {
        if (obj.contains(oldKey)) {
            const QJsonValue value = obj.take(oldKey);
            if (!obj.contains(QStringLiteral("pinnedPeerCertSha256"))) {
                obj.insert(QStringLiteral("pinnedPeerCertSha256"), value);
            }
        }
    }
    if (obj.contains(QStringLiteral("verifyPeerCertInNames"))) {
        const QJsonValue value = obj.take(QStringLiteral("verifyPeerCertInNames"));
        if (!obj.contains(QStringLiteral("verifyPeerCertByName"))) {
            obj.insert(QStringLiteral("verifyPeerCertByName"), value);
        }
    }
    const QStringList keys = obj.keys();
    for (const QString &key : keys) {
        QJsonValue sanitized;
        if (!sanitizeValue(obj.value(key), sanitized, err, depth)) {
            return false;
        }
        obj.insert(key, sanitized);
    }
    return true;
}

bool selectOutbound(const QJsonValue &root, QJsonObject &outbound, QString &err)
{
    if (root.isObject()) {
        const QJsonObject obj = root.toObject();
        if (obj.contains(QStringLiteral("outbounds"))) {
            const QJsonArray arr = obj.value(QStringLiteral("outbounds")).toArray();
            for (const QJsonValue &value : arr) {
                if (!value.isObject()) {
                    continue;
                }
                const QJsonObject candidate = value.toObject();
                const QString protocol = candidate.value(QStringLiteral("protocol")).toString();
                if (!protocol.isEmpty() && protocol != QStringLiteral("freedom") &&
                    protocol != QStringLiteral("blackhole") && protocol != QStringLiteral("dns") &&
                    protocol != QStringLiteral("loopback")) {
                    outbound = candidate;
                    return true;
                }
            }
            err = QStringLiteral("No proxy outbound found in config");
            return false;
        }
        if (obj.contains(QStringLiteral("protocol"))) {
            outbound = obj;
            return true;
        }
    }
    err = QStringLiteral("Expected an Xray outbound or config with outbounds");
    return false;
}

bool findServer(const QJsonObject &outbound, QJsonObject &server, bool &fromVnext)
{
    const QJsonObject settings = outbound.value(QStringLiteral("settings")).toObject();
    const QJsonArray vnext = settings.value(QStringLiteral("vnext")).toArray();
    if (!vnext.isEmpty() && vnext.first().isObject()) {
        server = vnext.first().toObject();
        fromVnext = true;
        return true;
    }
    const QJsonArray servers = settings.value(QStringLiteral("servers")).toArray();
    if (!servers.isEmpty() && servers.first().isObject()) {
        server = servers.first().toObject();
        fromVnext = false;
        return true;
    }
    if (settings.contains(QStringLiteral("address")) && settings.contains(QStringLiteral("port"))) {
        server = settings;
        fromVnext = false;
        return true;
    }
    return false;
}

bool extractEndpoint(const QJsonObject &outbound, QString &host, uint &port, QString &err)
{
    QJsonObject server;
    bool fromVnext = false;
    if (!findServer(outbound, server, fromVnext)) {
        err = QStringLiteral("Outbound is missing a server endpoint");
        return false;
    }
    host = server.value(QStringLiteral("address")).toString().trimmed();
    if (!validateHostForImport(host, err)) {
        return false;
    }
    if (!parsePortValue(server.value(QStringLiteral("port")), port)) {
        err = QStringLiteral("Outbound server port is invalid");
        return false;
    }
    return true;
}

bool replaceEndpoint(QJsonObject &outbound, const QString &host, uint port)
{
    QJsonObject server;
    bool fromVnext = false;
    if (!findServer(outbound, server, fromVnext)) {
        return false;
    }
    server.insert(QStringLiteral("address"), host);
    server.insert(QStringLiteral("port"), static_cast<int>(port));
    QJsonObject settings = outbound.value(QStringLiteral("settings")).toObject();
    if (settings.contains(QStringLiteral("vnext")) && !settings.value(QStringLiteral("vnext")).toArray().isEmpty()) {
        QJsonArray vnext = settings.value(QStringLiteral("vnext")).toArray();
        vnext.replace(0, server);
        settings.insert(QStringLiteral("vnext"), vnext);
    } else if (settings.contains(QStringLiteral("servers")) && !settings.value(QStringLiteral("servers")).toArray().isEmpty()) {
        QJsonArray servers = settings.value(QStringLiteral("servers")).toArray();
        servers.replace(0, server);
        settings.insert(QStringLiteral("servers"), servers);
    } else {
        settings = server;
    }
    outbound.insert(QStringLiteral("settings"), settings);
    return true;
}

} // namespace

CUSTOM_CONFIG_TYPE XrayCustomConfig::type() const
{
    return CUSTOM_CONFIG_XRAY;
}

QString XrayCustomConfig::name() const
{
    return name_;
}

QString XrayCustomConfig::nick() const
{
    return nick_;
}

QString XrayCustomConfig::filename() const
{
    return filename_;
}

QStringList XrayCustomConfig::hostnames() const
{
    QStringList list;
    if (!endpointHostname_.isEmpty()) {
        list << endpointHostname_;
    }
    return list;
}

bool XrayCustomConfig::isAllowFirewallAfterConnection() const
{
    return isAllowFirewallAfterConnection_;
}

bool XrayCustomConfig::isCorrect() const
{
    return isCorrect_;
}

QString XrayCustomConfig::getErrorForIncorrect() const
{
    return errMessage_;
}

QString XrayCustomConfig::outboundJsonForEndpoint(const QString &endpointIp, uint port) const
{
    if (!isCorrect_ || endpointIp.isEmpty() || port == 0 || port > 65535) {
        return QString();
    }
    QJsonObject outbound = outbound_;
    if (!replaceEndpoint(outbound, endpointIp, port)) {
        return QString();
    }
    QString err;
    const QJsonValue raw = outbound;
    QJsonValue value;
    if (!sanitizeValue(raw, value, err, 0) || !value.isObject()) {
        return QString();
    }
    const QJsonObject sanitized = value.toObject();
    return QString::fromUtf8(QJsonDocument(sanitized).toJson(QJsonDocument::Compact));
}

void XrayCustomConfig::setError(const QString &message)
{
    errMessage_ = message;
    isCorrect_ = false;
}

void XrayCustomConfig::setFromOutbound(const QJsonObject &outbound)
{
    outbound_ = outbound;
    outboundProtocol_ = outbound_.value(QStringLiteral("protocol")).toString();
    if (outboundProtocol_.isEmpty()) {
        setError(QStringLiteral("Xray outbound is missing protocol"));
        return;
    }
    QString host;
    uint port = 0;
    if (!extractEndpoint(outbound_, host, port, errMessage_)) {
        isCorrect_ = false;
        return;
    }
    endpointHostname_ = host;
    endpointPort_ = port;
    if (nick_.isEmpty()) {
        nick_ = host;
    }
    isCorrect_ = true;
    errMessage_.clear();
}

ICustomConfig *XrayCustomConfig::makeFromFile(const QString &filepath)
{
    auto *config = new XrayCustomConfig();
    QFileInfo fi(filepath);
    config->name_ = fi.completeBaseName();
    config->filename_ = fi.fileName();
    if (fi.size() > kMaxConfigFileSize) {
        config->setError(QStringLiteral("Config file too large"));
        return config;
    }
    config->loadFromFile(filepath);
    return config;
}

void XrayCustomConfig::loadFromFile(const QString &filepath)
{
    QFile file(filepath);
    if (!file.open(QIODevice::ReadOnly)) {
        setError(QStringLiteral("Failed to open file"));
        return;
    }
    const QByteArray data = file.read(kMaxConfigFileSize + 1);
    if (data.size() > kMaxConfigFileSize) {
        setError(QStringLiteral("Config file too large"));
        return;
    }
    const QString text = QString::fromUtf8(data).trimmed();
    if (text.isEmpty()) {
        setError(QStringLiteral("Config file is empty"));
        return;
    }
    const QString firstLine = text.section('\n', 0, 0).trimmed();
    if (firstLine.startsWith(QStringLiteral("vless://"), Qt::CaseInsensitive) ||
        firstLine.startsWith(QStringLiteral("vmess://"), Qt::CaseInsensitive) ||
        firstLine.startsWith(QStringLiteral("trojan://"), Qt::CaseInsensitive) ||
        firstLine.startsWith(QStringLiteral("ss://"), Qt::CaseInsensitive)) {
        parseShareUri(firstLine);
        return;
    }
    parseJsonConfig(data);
}

void XrayCustomConfig::parseJsonConfig(const QByteArray &input)
{
    QJsonParseError parseError;
    const QJsonDocument doc = QJsonDocument::fromJson(input, &parseError);
    if (parseError.error != QJsonParseError::NoError || doc.isNull()) {
        setError(QStringLiteral("Invalid Xray JSON config"));
        return;
    }
    QJsonValue rootValue = doc.isObject() ? QJsonValue(doc.object()) : QJsonValue(doc.array());
    QJsonObject outbound;
    QString err;
    if (!selectOutbound(rootValue, outbound, err)) {
        setError(err);
        return;
    }
    const QJsonValue raw = outbound;
    QJsonValue value;
    if (!sanitizeValue(raw, value, err, 0) || !value.isObject()) {
        setError(err.isEmpty() ? QStringLiteral("Invalid Xray outbound") : err);
        return;
    }
    setFromOutbound(value.toObject());
}

void XrayCustomConfig::parseShareUri(QString uri)
{
    uri = uri.trimmed();
    QJsonObject outbound;
    QString host;
    uint port = 0;
    QString err;
    bool parsed = false;
    if (uri.startsWith(QStringLiteral("vless://"), Qt::CaseInsensitive)) {
        const QUrl url(uri);
        if (!url.isValid()) {
            setError(QStringLiteral("Invalid VLESS URI"));
            return;
        }
        parsed = parseVless(url, outbound, host, port, err);
    } else if (uri.startsWith(QStringLiteral("vmess://"), Qt::CaseInsensitive)) {
        parsed = parseVmess(uri, outbound, host, port, err);
    } else if (uri.startsWith(QStringLiteral("trojan://"), Qt::CaseInsensitive)) {
        const QUrl url(uri);
        if (!url.isValid()) {
            setError(QStringLiteral("Invalid Trojan URI"));
            return;
        }
        parsed = parseTrojan(url, outbound, host, port, err);
    } else if (uri.startsWith(QStringLiteral("ss://"), Qt::CaseInsensitive)) {
        parsed = parseSs(uri, outbound, host, port, err);
    } else {
        setError(QStringLiteral("Unsupported share URI scheme"));
        return;
    }
    if (!parsed) {
        setError(err.isEmpty() ? QStringLiteral("Invalid share URI") : err);
        return;
    }
    const QJsonValue raw = outbound;
    QJsonValue value;
    if (!sanitizeValue(raw, value, err, 0) || !value.isObject()) {
        setError(err.isEmpty() ? QStringLiteral("Invalid Xray outbound") : err);
        return;
    }
    setFromOutbound(value.toObject());
}

} // namespace customconfigs
