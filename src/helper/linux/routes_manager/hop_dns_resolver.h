#pragma once

#include <cstdint>
#include <string>

namespace hopdns {

// Resolves a hop hostname to an IPv4 address strictly through parentIface using SO_BINDTODEVICE
// and SO_MARK, with a temporary nftables allow rule installed only while the query is in flight.
// The returned address is empty on failure; error never contains query payloads or secrets.
bool resolveHostA(const std::string &hostname,
                  const std::string &parentIface,
                  uint32_t mark,
                  std::string &ipOut,
                  std::string &error);

} // namespace hopdns
