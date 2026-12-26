#include "xraycustomconfig.test.h"

#include <QDir>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTemporaryFile>
#include <QTextStream>
#include <memory>

#include "engine/customconfigs/xraycustomconfig.h"

namespace {

std::unique_ptr<customconfigs::XrayCustomConfig> loadRaw(const QString &contents, const QString &suffix)
{
    QTemporaryFile tmp(QDir::tempPath() + "/xraytest_XXXXXX." + suffix);
    if (!tmp.open()) {
        return nullptr;
    }
    QTextStream ts(&tmp);
    ts << contents;
    ts.flush();
    const QString path = tmp.fileName();
    tmp.close();
    std::unique_ptr<customconfigs::ICustomConfig> base(customconfigs::XrayCustomConfig::makeFromFile(path));
    return std::unique_ptr<customconfigs::XrayCustomConfig>(
        dynamic_cast<customconfigs::XrayCustomConfig *>(base.release()));
}

QJsonObject outboundOf(const customconfigs::XrayCustomConfig &config, const QString &endpointIp = "198.51.100.10")
{
    const QJsonDocument doc = QJsonDocument::fromJson(config.outboundJsonForEndpoint(endpointIp, config.getEndpointPort()).toUtf8());
    return doc.object();
}

} // namespace

void TestXrayCustomConfig::testVlessTlsAndEndpointRewrite()
{
    const QString uri =
        "vless://11111111-1111-4111-8111-111111111111@vpn.example.com:8443"
        "?encryption=none&security=tls&sni=edge.example.com&type=ws&host=cdn.example.com&path=%2Fws"
        "&pinnedPeerCertSha256=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        "&verifyPeerCertByName=edge.example.com&flow=xtls-rprx-vision#My%20Node";
    auto cfg = loadRaw(uri, "vless");
    QVERIFY(cfg != nullptr);
    QVERIFY2(cfg->isCorrect(), qPrintable(cfg->getErrorForIncorrect()));
    QCOMPARE(cfg->type(), CUSTOM_CONFIG_XRAY);
    QCOMPARE(cfg->nick(), QStringLiteral("vpn.example.com"));
    QCOMPARE(cfg->hostnames(), QStringList() << QStringLiteral("vpn.example.com"));
    QCOMPARE(cfg->getEndpointPort(), 8443u);

    const QJsonObject out = outboundOf(*cfg);
    QCOMPARE(out.value("protocol").toString(), QStringLiteral("vless"));
    const QJsonObject vnext = out.value("settings").toObject().value("vnext").toArray().first().toObject();
    QCOMPARE(vnext.value("address").toString(), QStringLiteral("198.51.100.10"));
    QCOMPARE(vnext.value("port").toInt(), 8443);
    const QJsonObject user = vnext.value("users").toArray().first().toObject();
    QCOMPARE(user.value("id").toString(), QStringLiteral("11111111-1111-4111-8111-111111111111"));
    QCOMPARE(user.value("flow").toString(), QStringLiteral("xtls-rprx-vision"));
    const QJsonObject stream = out.value("streamSettings").toObject();
    QCOMPARE(stream.value("network").toString(), QStringLiteral("ws"));
    QCOMPARE(stream.value("security").toString(), QStringLiteral("tls"));
    const QJsonObject tls = stream.value("tlsSettings").toObject();
    QCOMPARE(tls.value("serverName").toString(), QStringLiteral("edge.example.com"));
    QCOMPARE(tls.value("verifyPeerCertByName").toString(), QStringLiteral("edge.example.com"));
    QCOMPARE(tls.value("fingerprint").toString(), QStringLiteral("chrome"));
    QVERIFY(tls.contains("pinnedPeerCertSha256"));
    QVERIFY(!tls.contains("allowInsecure"));
    const QJsonObject ws = stream.value("wsSettings").toObject();
    QCOMPARE(ws.value("path").toString(), QStringLiteral("/ws"));
    QCOMPARE(ws.value("headers").toObject().value("Host").toString(), QStringLiteral("cdn.example.com"));
}

void TestXrayCustomConfig::testVlessRejectsAllowInsecureWithoutLeakingSecret()
{
    const QString secret = "11111111-1111-4111-8111-111111111111";
    auto cfg = loadRaw(QStringLiteral("vless://%1@vpn.example.com:443?allowInsecure=1&security=tls").arg(secret), "vless");
    QVERIFY(cfg != nullptr);
    QVERIFY(!cfg->isCorrect());
    QVERIFY(!cfg->getErrorForIncorrect().contains(secret));
    QVERIFY(cfg->getErrorForIncorrect().contains("Insecure TLS", Qt::CaseInsensitive));
}

void TestXrayCustomConfig::testVlessMigratesDeprecatedTlsPinFields()
{
    auto cfg = loadRaw(
        "vless://11111111-1111-4111-8111-111111111111@vpn.example.com:443?security=tls"
        "&pinnedPeerCertificateChainSha256=BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
        "&verifyPeerCertInNames=edge.example.com",
        "vless");
    QVERIFY(cfg && cfg->isCorrect());
    const QJsonObject tls = outboundOf(*cfg).value("streamSettings").toObject().value("tlsSettings").toObject();
    QVERIFY(tls.contains("pinnedPeerCertSha256"));
    QVERIFY(!tls.contains("pinnedPeerCertificateChainSha256"));
    QCOMPARE(tls.value("verifyPeerCertByName").toString(), QStringLiteral("edge.example.com"));
    QVERIFY(!tls.contains("verifyPeerCertInNames"));
}

void TestXrayCustomConfig::testVmessUri()
{
    QJsonObject vm;
    vm.insert("v", "2");
    vm.insert("ps", "Test");
    vm.insert("add", "vmess.example.com");
    vm.insert("port", "443");
    vm.insert("id", "22222222-2222-4222-8222-222222222222");
    vm.insert("aid", "0");
    vm.insert("net", "ws");
    vm.insert("type", "none");
    vm.insert("host", "h.example.com");
    vm.insert("path", "/p");
    vm.insert("tls", "tls");
    const QString encoded = QString::fromLatin1(QJsonDocument(vm).toJson(QJsonDocument::Compact).toBase64());
    auto cfg = loadRaw("vmess://" + encoded, "vmess");
    QVERIFY2(cfg && cfg->isCorrect(), cfg ? qPrintable(cfg->getErrorForIncorrect()) : "null");
    QCOMPARE(cfg->getEndpointPort(), 443u);
    const QJsonObject out = outboundOf(*cfg);
    QCOMPARE(out.value("protocol").toString(), QStringLiteral("vmess"));
    const QJsonObject stream = out.value("streamSettings").toObject();
    QCOMPARE(stream.value("network").toString(), QStringLiteral("ws"));
    QCOMPARE(stream.value("security").toString(), QStringLiteral("tls"));
    QCOMPARE(stream.value("tlsSettings").toObject().value("fingerprint").toString(), QStringLiteral("chrome"));
}

void TestXrayCustomConfig::testVmessRejectsAllowInsecure()
{
    QJsonObject vm;
    vm.insert("add", "vmess.example.com");
    vm.insert("port", 443);
    vm.insert("id", "22222222-2222-4222-8222-222222222222");
    vm.insert("allowInsecure", true);
    const QString encoded = QString::fromLatin1(QJsonDocument(vm).toJson(QJsonDocument::Compact).toBase64());
    auto cfg = loadRaw("vmess://" + encoded, "vmess");
    QVERIFY(cfg != nullptr);
    QVERIFY(!cfg->isCorrect());
    QVERIFY(!cfg->getErrorForIncorrect().contains("22222222-2222-4222-8222-222222222222"));
}

void TestXrayCustomConfig::testTrojanUri()
{
    auto cfg = loadRaw("trojan://secret-pass@trojan.example.com:443?security=tls&sni=trojan.example.com&type=grpc&serviceName=svc", "trojan");
    QVERIFY2(cfg && cfg->isCorrect(), cfg ? qPrintable(cfg->getErrorForIncorrect()) : "null");
    const QJsonObject out = outboundOf(*cfg);
    QCOMPARE(out.value("protocol").toString(), QStringLiteral("trojan"));
    const QJsonObject server = out.value("settings").toObject().value("servers").toArray().first().toObject();
    QCOMPARE(server.value("password").toString(), QStringLiteral("secret-pass"));
    QCOMPARE(server.value("address").toString(), QStringLiteral("198.51.100.10"));
    const QJsonObject stream = out.value("streamSettings").toObject();
    QCOMPARE(stream.value("security").toString(), QStringLiteral("tls"));
    QCOMPARE(stream.value("tlsSettings").toObject().value("fingerprint").toString(), QStringLiteral("chrome"));
    QCOMPARE(stream.value("grpcSettings").toObject().value("serviceName").toString(), QStringLiteral("svc"));
}

void TestXrayCustomConfig::testShadowsocksSip002Uri()
{
    const QString userInfo = QString::fromLatin1(QByteArray("aes-256-gcm:secret").toBase64());
    auto cfg = loadRaw(QStringLiteral("ss://%1@ss.example.com:8388#SS").arg(userInfo), "ss");
    QVERIFY2(cfg && cfg->isCorrect(), cfg ? qPrintable(cfg->getErrorForIncorrect()) : "null");
    const QJsonObject out = outboundOf(*cfg);
    QCOMPARE(out.value("protocol").toString(), QStringLiteral("shadowsocks"));
    const QJsonObject server = out.value("settings").toObject().value("servers").toArray().first().toObject();
    QCOMPARE(server.value("method").toString(), QStringLiteral("aes-256-gcm"));
    QCOMPARE(server.value("password").toString(), QStringLiteral("secret"));
    QCOMPARE(cfg->getEndpointPort(), 8388u);
}

void TestXrayCustomConfig::testXrayJsonOutboundAndFullConfig()
{
    const QString full = QStringLiteral(R"({
        "inbounds": [{"protocol": "tun", "settings": {"name": "xray0", "autoSystemRoutingTable": ["0.0.0.0/0"], "autoSystemDnsToGateway": true}}],
        "outbounds": [
            {"protocol": "freedom", "tag": "direct"},
            {"protocol": "vless", "settings": {"vnext": [{"address": "json.example.com", "port": "443", "users": [{"id": "33333333-3333-4333-8333-333333333333", "encryption": "none"}]}]},
             "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "json.example.com", "pinnedPeerCertificateChainSha256": "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"}}}
        ]
    })");
    auto cfg = loadRaw(full, "json");
    QVERIFY2(cfg && cfg->isCorrect(), cfg ? qPrintable(cfg->getErrorForIncorrect()) : "null");
    QCOMPARE(cfg->nick(), QStringLiteral("json.example.com"));
    const QJsonObject out = outboundOf(*cfg);
    QCOMPARE(out.value("protocol").toString(), QStringLiteral("vless"));
    QVERIFY(!out.contains("autoSystemRoutingTable"));
    const QJsonObject tls = out.value("streamSettings").toObject().value("tlsSettings").toObject();
    QVERIFY(tls.contains("pinnedPeerCertSha256"));
    QVERIFY(!tls.contains("pinnedPeerCertificateChainSha256"));

    const QString single = QStringLiteral(R"({"protocol":"trojan","settings":{"servers":[{"address":"1.2.3.4","port":443,"password":"pw"}]},"streamSettings":{"security":"tls","tlsSettings":{"allowInsecure":false,"verifyPeerCertInNames":"name.example"}}})");
    auto cfg2 = loadRaw(single, "json");
    QVERIFY2(cfg2 && cfg2->isCorrect(), cfg2 ? qPrintable(cfg2->getErrorForIncorrect()) : "null");
    const QJsonObject out2 = outboundOf(*cfg2);
    const QJsonObject tls2 = out2.value("streamSettings").toObject().value("tlsSettings").toObject();
    QVERIFY(!tls2.contains("allowInsecure"));
    QCOMPARE(tls2.value("verifyPeerCertByName").toString(), QStringLiteral("name.example"));
}

void TestXrayCustomConfig::testXrayJsonRejectsInsecureAndStripsUnsafeDirectives()
{
    const QString insecure = QStringLiteral(R"({"protocol":"trojan","settings":{"servers":[{"address":"1.2.3.4","port":443,"password":"pw"}]},"streamSettings":{"tlsSettings":{"allowInsecure":true}}})");
    auto cfg = loadRaw(insecure, "json");
    QVERIFY(cfg != nullptr);
    QVERIFY(!cfg->isCorrect());
    QVERIFY(!cfg->getErrorForIncorrect().contains("pw"));

    const QString unsafe = QStringLiteral(R"({"protocol":"vless","settings":{"vnext":[{"address":"1.2.3.4","port":443,"users":[{"id":"u"}]}]},"autoSystemRoutingTable":true,"autoOutboundsInterface":"eth0","autoSystemDnsToGateway":true})");
    auto cfg2 = loadRaw(unsafe, "json");
    QVERIFY2(cfg2 && cfg2->isCorrect(), cfg2 ? qPrintable(cfg2->getErrorForIncorrect()) : "null");
    const QJsonObject out = outboundOf(*cfg2);
    QVERIFY(!out.contains("autoSystemRoutingTable"));
    QVERIFY(!out.contains("autoOutboundsInterface"));
    QVERIFY(!out.contains("autoSystemDnsToGateway"));
}

void TestXrayCustomConfig::testInvalidPayloadDoesNotEchoSecrets()
{
    const QString secret = "secret-password-value";
    auto cfg = loadRaw("trojan://" + secret + "@bad host:443", "trojan");
    QVERIFY(cfg != nullptr);
    if (!cfg->isCorrect()) {
        QVERIFY(!cfg->getErrorForIncorrect().contains(secret));
    }
    auto cfg2 = loadRaw("vless://not-a-valid-uri", "vless");
    QVERIFY(cfg2 != nullptr);
    QVERIFY(!cfg2->isCorrect());
    QVERIFY(!cfg2->getErrorForIncorrect().contains("not-a-valid-uri"));
}

QTEST_MAIN(TestXrayCustomConfig)
