#pragma once

#include <QObject>
#include <QTest>

class TestXrayCustomConfig : public QObject
{
    Q_OBJECT

private slots:
    void testVlessTlsAndEndpointRewrite();
    void testVlessRejectsAllowInsecureWithoutLeakingSecret();
    void testVlessMigratesDeprecatedTlsPinFields();
    void testVmessUri();
    void testVmessRejectsAllowInsecure();
    void testTrojanUri();
    void testShadowsocksSip002Uri();
    void testXrayJsonOutboundAndFullConfig();
    void testXrayJsonRejectsInsecureAndStripsUnsafeDirectives();
    void testInvalidPayloadDoesNotEchoSecrets();
};
