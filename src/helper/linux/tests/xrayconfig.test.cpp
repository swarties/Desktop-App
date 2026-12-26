#include <cstdio>
#include <string>

#include "../xray/xrayconfig.h"

namespace {

int g_failures = 0;

void check(bool ok, const char *expr, int line)
{
    if (!ok) {
        ++g_failures;
        fprintf(stderr, "FAILED line %d: %s\n", line, expr);
    }
}

#define VERIFY(expr) check(!!(expr), #expr, __LINE__)

} // namespace

int main()
{
    const char *okOutbound = R"({
        "tag": "proxy",
        "protocol": "vless",
        "autoSystemRoutingTable": true,
        "autoOutboundsInterface": "eth0",
        "autoSystemDnsToGateway": true,
        "settings": {"vnext": [{"address": "example.com", "port": 443, "users": [{"id": "u", "encryption": "none"}]}]},
        "streamSettings": {
            "network": "tcp",
            "security": "tls",
            "tlsSettings": {
                "serverName": "example.com",
                "allowInsecure": false,
                "pinnedPeerCertificateChainSha256": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "verifyPeerCertInNames": "example.com"
            }
        }
    })";
    std::string rendered, error;
    VERIFY(xrayconfig::sanitizeAndRender(okOutbound, "xray0", 1420, 20320, rendered, error));
    VERIFY(rendered.find("autoSystemRoutingTable") == std::string::npos);
    VERIFY(rendered.find("autoOutboundsInterface") == std::string::npos);
    VERIFY(rendered.find("autoSystemDnsToGateway") == std::string::npos);
    VERIFY(rendered.find("allowInsecure") == std::string::npos);
    VERIFY(rendered.find("pinnedPeerCertSha256") != std::string::npos);
    VERIFY(rendered.find("pinnedPeerCertificateChainSha256") == std::string::npos);
    VERIFY(rendered.find("verifyPeerCertByName") != std::string::npos);
    VERIFY(rendered.find("verifyPeerCertInNames") == std::string::npos);
    VERIFY(rendered.find("\"mark\":20320") != std::string::npos);
    VERIFY(rendered.find("\"fingerprint\":\"chrome\"") != std::string::npos);
    VERIFY(rendered.find("\"protocol\":\"tun\"") != std::string::npos);
    VERIFY(rendered.find("\"name\":\"xray0\"") != std::string::npos);
    VERIFY(rendered.find("\"mtu\":1420") != std::string::npos);

    const char *explicitFp = R"({"protocol":"vless","settings":{},"streamSettings":{"security":"tls","tlsSettings":{"fingerprint":"firefox"}}})";
    std::string fpOut, fpErr;
    VERIFY(xrayconfig::sanitizeAndRender(explicitFp, "xray0", 1420, 20320, fpOut, fpErr));
    VERIFY(fpOut.find("\"fingerprint\":\"firefox\"") != std::string::npos);

    const char *emptyFp = R"({"protocol":"vless","settings":{},"streamSettings":{"security":"reality","realitySettings":{"fingerprint":"","serverName":"example.com"}}})";
    VERIFY(xrayconfig::sanitizeAndRender(emptyFp, "xray0", 1420, 20320, fpOut, fpErr));
    VERIFY(fpOut.find("\"fingerprint\":\"chrome\"") != std::string::npos);

    const char *vision = R"({"protocol":"vless","settings":{"vnext":[{"address":"example.com","port":443,"users":[{"id":"u","encryption":"none","flow":"xtls-rprx-vision"}]}]}})";
    std::string visionOut, visionErr;
    VERIFY(xrayconfig::sanitizeAndRender(vision, "xray0", 1420, 20320, visionOut, visionErr));
    VERIFY(visionOut.find("\"flow\":\"xtls-rprx-vision-udp443\"") != std::string::npos);
    VERIFY(visionOut.find("\"flow\":\"xtls-rprx-vision\"") == std::string::npos);

    const char *insecure = R"({"protocol":"vless","settings":{},"streamSettings":{"tlsSettings":{"allowInsecure":true}}})";
    std::string badOut, badErr;
    VERIFY(!xrayconfig::sanitizeAndRender(insecure, "xray0", 1420, 20320, badOut, badErr));
    VERIFY(badErr.find("Insecure TLS") != std::string::npos);

    const char *missingProto = R"({"tag":"proxy","settings":{}})";
    VERIFY(!xrayconfig::sanitizeAndRender(missingProto, "xray0", 1420, 20320, badOut, badErr));

    if (g_failures != 0) {
        fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    printf("xrayconfig tests passed\n");
    return 0;
}
