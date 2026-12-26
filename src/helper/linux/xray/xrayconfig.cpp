#include "xrayconfig.h"

#include <rapidjson/document.h>
#include <rapidjson/stringbuffer.h>
#include <rapidjson/writer.h>

namespace xrayconfig {

namespace {

constexpr int kMaxDepth = 32;

bool isTruthy(const rapidjson::Value &value)
{
    if (value.IsBool()) {
        return value.GetBool();
    }
    if (value.IsString()) {
        const std::string s(value.GetString(), value.GetStringLength());
        return s == "1" || s == "true" || s == "TRUE" || s == "True" || s == "yes" || s == "YES";
    }
    if (value.IsNumber()) {
        return value.GetDouble() == 1.0;
    }
    return false;
}

bool sanitizeValue(rapidjson::Value &value,
                   rapidjson::Document::AllocatorType &alloc,
                   int depth,
                   std::string &error);

bool migrateMember(rapidjson::Value &obj,
                   rapidjson::Document::AllocatorType &alloc,
                   const char *oldKey,
                   const char *newKey)
{
    auto oldIt = obj.FindMember(oldKey);
    if (oldIt == obj.MemberEnd()) {
        return true;
    }
    if (obj.FindMember(newKey) == obj.MemberEnd()) {
        rapidjson::Value moved(rapidjson::kNullType);
        moved.Swap(oldIt->value);
        obj.RemoveMember(oldIt);
        obj.AddMember(rapidjson::StringRef(newKey), moved, alloc);
    } else {
        obj.RemoveMember(oldIt);
    }
    return true;
}

void ensureDefaultFingerprint(rapidjson::Value &obj,
                              rapidjson::Document::AllocatorType &alloc)
{
    auto securityIt = obj.FindMember("security");
    if (securityIt == obj.MemberEnd() || !securityIt->value.IsString()) {
        return;
    }
    const char *settingsKey = nullptr;
    const std::string security(securityIt->value.GetString(), securityIt->value.GetStringLength());
    if (security == "tls") {
        settingsKey = "tlsSettings";
    } else if (security == "reality") {
        settingsKey = "realitySettings";
    } else {
        return;
    }
    auto settingsIt = obj.FindMember(settingsKey);
    if (settingsIt == obj.MemberEnd() || !settingsIt->value.IsObject()) {
        return;
    }
    auto &settings = settingsIt->value;
    auto fpIt = settings.FindMember("fingerprint");
    if (fpIt == settings.MemberEnd()) {
        settings.AddMember("fingerprint", rapidjson::Value("chrome", alloc), alloc);
    } else if (fpIt->value.IsString() && fpIt->value.GetStringLength() == 0) {
        fpIt->value.SetString("chrome", alloc);
    }
}

bool sanitizeObject(rapidjson::Value &obj,
                    rapidjson::Document::AllocatorType &alloc,
                    int depth,
                    std::string &error)
{
    if (depth > kMaxDepth) {
        error = "Xray config is too deeply nested";
        return false;
    }

    for (const char *unsafeKey : {"autoSystemRoutingTable",
                                  "autoOutboundsInterface",
                                  "autoSystemDnsToGateway"}) {
        while (obj.HasMember(unsafeKey)) {
            obj.RemoveMember(unsafeKey);
        }
    }

    auto insecureIt = obj.FindMember("allowInsecure");
    if (insecureIt != obj.MemberEnd()) {
        if (isTruthy(insecureIt->value)) {
            error = "Insecure TLS option rejected; use pinnedPeerCertSha256 or verifyPeerCertByName";
            return false;
        }
        obj.RemoveMember(insecureIt);
    }

    migrateMember(obj, alloc, "pinnedPeerCertificateChainSha256", "pinnedPeerCertSha256");
    migrateMember(obj, alloc, "pinnedPeerCertificatePublicKeySha256", "pinnedPeerCertSha256");
    migrateMember(obj, alloc, "verifyPeerCertInNames", "verifyPeerCertByName");
    ensureDefaultFingerprint(obj, alloc);

    // A system-wide TUN VPN must carry QUIC and WireGuard-over-443 inside the Xray entry hop.
    // Plain xtls-rprx-vision drops all UDP/443 traffic; the udp443 variant keeps Vision but allows it.
    auto flowIt = obj.FindMember("flow");
    if (flowIt != obj.MemberEnd() && flowIt->value.IsString()) {
        const std::string flow(flowIt->value.GetString(), flowIt->value.GetStringLength());
        if (flow == "xtls-rprx-vision") {
            flowIt->value.SetString("xtls-rprx-vision-udp443", alloc);
        }
    }

    for (auto it = obj.MemberBegin(); it != obj.MemberEnd(); ++it) {
        if (!sanitizeValue(it->value, alloc, depth + 1, error)) {
            return false;
        }
    }
    return true;
}

bool sanitizeValue(rapidjson::Value &value,
                   rapidjson::Document::AllocatorType &alloc,
                   int depth,
                   std::string &error)
{
    if (value.IsObject()) {
        return sanitizeObject(value, alloc, depth, error);
    }
    if (value.IsArray()) {
        for (auto it = value.Begin(); it != value.End(); ++it) {
            if (!sanitizeValue(*it, alloc, depth + 1, error)) {
                return false;
            }
        }
    }
    return true;
}

bool ensureSockoptMark(rapidjson::Value &outbound,
                       rapidjson::Document::AllocatorType &alloc,
                       uint32_t fwmark,
                       std::string &error)
{
    auto streamIt = outbound.FindMember("streamSettings");
    if (streamIt == outbound.MemberEnd()) {
        rapidjson::Value stream(rapidjson::kObjectType);
        outbound.AddMember("streamSettings", stream, alloc);
        streamIt = outbound.FindMember("streamSettings");
    }
    if (!streamIt->value.IsObject()) {
        error = "Xray streamSettings must be an object";
        return false;
    }

    auto sockoptIt = streamIt->value.FindMember("sockopt");
    if (sockoptIt == streamIt->value.MemberEnd()) {
        rapidjson::Value sockopt(rapidjson::kObjectType);
        streamIt->value.AddMember("sockopt", sockopt, alloc);
        sockoptIt = streamIt->value.FindMember("sockopt");
    }
    if (!sockoptIt->value.IsObject()) {
        error = "Xray streamSettings.sockopt must be an object";
        return false;
    }
    auto markIt = sockoptIt->value.FindMember("mark");
    if (markIt != sockoptIt->value.MemberEnd()) {
        markIt->value.SetUint(fwmark);
    } else {
        sockoptIt->value.AddMember("mark", rapidjson::Value(fwmark), alloc);
    }
    return true;
}

} // namespace

bool sanitizeAndRender(const std::string &outboundJson,
                       const std::string &iface,
                       uint32_t mtu,
                       uint32_t fwmark,
                       std::string &renderedJson,
                       std::string &error)
{
    error.clear();
    renderedJson.clear();

    if (outboundJson.empty() || outboundJson.size() > 512 * 1024) {
        error = "Invalid Xray outbound payload";
        return false;
    }
    if (iface.empty() || iface.size() >= 16) {
        error = "Invalid Xray interface name";
        return false;
    }
    if (mtu < 576 || mtu > 9000) {
        error = "Invalid Xray MTU";
        return false;
    }

    rapidjson::Document outbound;
    outbound.Parse(outboundJson.data(), outboundJson.size());
    if (outbound.HasParseError() || !outbound.IsObject()) {
        error = "Invalid Xray outbound JSON";
        return false;
    }
    if (!sanitizeValue(outbound, outbound.GetAllocator(), 0, error)) {
        return false;
    }
    auto protocolIt = outbound.FindMember("protocol");
    if (protocolIt == outbound.MemberEnd() || !protocolIt->value.IsString() ||
        protocolIt->value.GetStringLength() == 0) {
        error = "Xray outbound is missing protocol";
        return false;
    }
    if (!ensureSockoptMark(outbound, outbound.GetAllocator(), fwmark, error)) {
        return false;
    }

    rapidjson::Document root;
    root.SetObject();
    auto &alloc = root.GetAllocator();

    rapidjson::Value log(rapidjson::kObjectType);
    log.AddMember("loglevel", rapidjson::Value("warning", alloc), alloc);
    root.AddMember("log", log, alloc);

    rapidjson::Value tunSettings(rapidjson::kObjectType);
    tunSettings.AddMember("name", rapidjson::Value(iface.c_str(), alloc), alloc);
    tunSettings.AddMember("mtu", rapidjson::Value(mtu), alloc);
    rapidjson::Value tunInbound(rapidjson::kObjectType);
    tunInbound.AddMember("tag", rapidjson::Value("tun-in", alloc), alloc);
    tunInbound.AddMember("protocol", rapidjson::Value("tun", alloc), alloc);
    tunInbound.AddMember("settings", tunSettings, alloc);
    rapidjson::Value inbounds(rapidjson::kArrayType);
    inbounds.PushBack(tunInbound, alloc);
    root.AddMember("inbounds", inbounds, alloc);

    rapidjson::Value outboundCopy;
    outboundCopy.CopyFrom(outbound, alloc, true);
    rapidjson::Value outbounds(rapidjson::kArrayType);
    outbounds.PushBack(outboundCopy, alloc);
    root.AddMember("outbounds", outbounds, alloc);

    rapidjson::StringBuffer buffer;
    rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
    if (!root.Accept(writer)) {
        error = "Failed to render Xray config";
        return false;
    }
    renderedJson.assign(buffer.GetString(), buffer.GetLength());
    return true;
}

} // namespace xrayconfig
