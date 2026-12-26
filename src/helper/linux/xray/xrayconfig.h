#pragma once

#include <cstdint>
#include <string>

namespace xrayconfig {

// Validates and sanitizes an Xray outbound JSON for the 2026 TLS/TUN schema:
// - rejects allowInsecure: true and removes allowInsecure: false
// - migrates deprecated pin fields to pinnedPeerCertSha256 / verifyPeerCertByName
// - removes Xray-owned routing/DNS directives (the helper owns routing and DNS)
// - tags outbound sockets with the helper's fwmark
// - wraps the outbound with a TUN inbound using the helper-owned XRAY_TUN_FD
// Error strings never contain tokens, UUIDs, keys, or raw config contents.
bool sanitizeAndRender(const std::string &outboundJson,
                       const std::string &iface,
                       uint32_t mtu,
                       uint32_t fwmark,
                       std::string &renderedJson,
                       std::string &error);

} // namespace xrayconfig
