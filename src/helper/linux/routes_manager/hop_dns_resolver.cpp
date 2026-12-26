#include "hop_dns_resolver.h"

#include <arpa/inet.h>
#include <atomic>
#include <cstring>
#include <netinet/in.h>
#include <spdlog/spdlog.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <vector>

#include "../../common/validation_posix.h"
#include "../firewallcontroller.h"
#include "../nftables/nftablescontroller.h"
#include "../utils.h"

namespace hopdns {

namespace {

constexpr const char *kProbeDnsServer = "1.1.1.1";
constexpr uint16_t kProbeDnsPort = 53;
std::atomic<uint64_t> g_probeCounter{0};

class TempFirewallRule
{
public:
    TempFirewallRule(const std::string &iface, uint32_t mark, std::string &error)
        : iface_(iface), mark_(mark)
    {
        if (!FirewallController::instance().enabled()) {
            return;
        }
        const uint64_t id = g_probeCounter.fetch_add(1);
        comment_ = "rs-hopdns-" + std::to_string(getpid()) + "-" + std::to_string(id);
        const std::string base = "ip daddr " + std::string(kProbeDnsServer) + " udp dport 53";
        std::string outExpr = base + " accept";
        if (mark_ != 0) {
            outExpr = "meta mark " + std::to_string(mark_) + " oifname \"" + iface_ + "\" " + outExpr;
        } else if (!iface_.empty()) {
            outExpr = "oifname \"" + iface_ + "\" " + outExpr;
        }
        outExpr += " comment \"" + comment_ + "-out\"";
        std::string inExpr = "ip saddr " + std::string(kProbeDnsServer) + " udp sport 53 accept comment \"" +
                             comment_ + "-in\"";
        const std::string cmds = nft::addTable() + nft::rule("output", outExpr) + nft::rule("input", inExpr);
        if (!NftablesController::instance().run(cmds)) {
            error = "Failed to install temporary hop DNS allow rule";
            return;
        }
        installed_ = true;
    }

    ~TempFirewallRule()
    {
        if (installed_) {
            removeRule("output", comment_ + "-out");
            removeRule("input", comment_ + "-in");
        }
    }

private:
    static void removeRule(const char *chain, const std::string &comment)
    {
        std::string output;
        if (Utils::executeCommand("nft", {"-a", "list", "chain", "inet", WS_PRODUCT_NAME_LOWER, chain},
                                  &output, false) != 0) {
            return;
        }
        std::string handle;
        size_t lineStart = 0;
        while (lineStart < output.size()) {
            size_t lineEnd = output.find('\n', lineStart);
            if (lineEnd == std::string::npos) {
                lineEnd = output.size();
            }
            const std::string line = output.substr(lineStart, lineEnd - lineStart);
            if (line.find(comment) != std::string::npos) {
                const size_t pos = line.rfind("# handle ");
                if (pos != std::string::npos) {
                    handle = line.substr(pos + 9);
                    while (!handle.empty() && (handle.back() == '\r' || handle.back() == ' ')) {
                        handle.pop_back();
                    }
                }
            }
            lineStart = lineEnd + 1;
        }
        if (!handle.empty()) {
            Utils::executeCommand("nft", {"delete", "rule", "inet", WS_PRODUCT_NAME_LOWER, chain, "handle", handle}, nullptr, false);
        }
    }

    std::string iface_;
    uint32_t mark_ = 0;
    std::string comment_;
    bool installed_ = false;
};

bool buildQuery(const std::string &hostname, uint16_t id, std::vector<uint8_t> &out)
{
    out.clear();
    out.reserve(512);
    out.push_back(static_cast<uint8_t>(id >> 8));
    out.push_back(static_cast<uint8_t>(id & 0xff));
    out.push_back(0x01);
    out.push_back(0x00); // RD
    out.push_back(0x00);
    out.push_back(0x01);
    out.push_back(0x00);
    out.push_back(0x00);
    out.push_back(0x00);
    out.push_back(0x00);
    out.push_back(0x00);
    out.push_back(0x00);
    if (hostname.size() > 253) {
        return false;
    }
    size_t start = 0;
    while (start < hostname.size()) {
        size_t dot = hostname.find('.', start);
        if (dot == std::string::npos) {
            dot = hostname.size();
        }
        const size_t len = dot - start;
        if (len == 0 || len > 63) {
            return false;
        }
        out.push_back(static_cast<uint8_t>(len));
        for (size_t i = start; i < dot; ++i) {
            out.push_back(static_cast<uint8_t>(hostname[i]));
        }
        start = dot + 1;
    }
    out.push_back(0);
    out.push_back(0x00);
    out.push_back(0x01); // A
    out.push_back(0x00);
    out.push_back(0x01); // IN
    return true;
}

bool skipName(const std::vector<uint8_t> &buf, size_t &pos)
{
    int jumps = 0;
    while (pos < buf.size()) {
        const uint8_t len = buf[pos];
        if (len == 0) {
            ++pos;
            return true;
        }
        if ((len & 0xC0) == 0xC0) {
            if (pos + 1 >= buf.size()) {
                return false;
            }
            pos += 2;
            return true;
        }
        if (len > 63 || pos + 1 + len > buf.size()) {
            return false;
        }
        pos += 1 + len;
        if (++jumps > 128) {
            return false;
        }
    }
    return false;
}

bool parseResponse(const std::vector<uint8_t> &buf, uint16_t id, std::string &ip)
{
    if (buf.size() < 12 || buf[0] != static_cast<uint8_t>(id >> 8) ||
        buf[1] != static_cast<uint8_t>(id & 0xff) || (buf[2] & 0x80) == 0 || (buf[3] & 0x0f) != 0) {
        return false;
    }
    const uint16_t qdcount = static_cast<uint16_t>((buf[4] << 8) | buf[5]);
    const uint16_t ancount = static_cast<uint16_t>((buf[6] << 8) | buf[7]);
    size_t pos = 12;
    for (uint16_t i = 0; i < qdcount; ++i) {
        if (!skipName(buf, pos) || pos + 4 > buf.size()) {
            return false;
        }
        pos += 4;
    }
    for (uint16_t i = 0; i < ancount; ++i) {
        if (!skipName(buf, pos) || pos + 10 > buf.size()) {
            return false;
        }
        const uint16_t type = static_cast<uint16_t>((buf[pos] << 8) | buf[pos + 1]);
        const uint16_t cls = static_cast<uint16_t>((buf[pos + 2] << 8) | buf[pos + 3]);
        const uint16_t rdlen = static_cast<uint16_t>((buf[pos + 8] << 8) | buf[pos + 9]);
        pos += 10;
        if (pos + rdlen > buf.size()) {
            return false;
        }
        if (type == 1 && cls == 1 && rdlen == 4) {
            char text[INET_ADDRSTRLEN] = {};
            struct in_addr addr = {};
            std::memcpy(&addr, &buf[pos], 4);
            if (inet_ntop(AF_INET, &addr, text, sizeof(text)) != nullptr) {
                ip = text;
                return true;
            }
        }
        pos += rdlen;
    }
    return false;
}

} // namespace

bool resolveHostA(const std::string &hostname,
                  const std::string &parentIface,
                  uint32_t mark,
                  std::string &ipOut,
                  std::string &error)
{
    ipOut.clear();
    error.clear();
    if (hostname.empty() || hostname.size() > 253) {
        error = "Invalid hop hostname";
        return false;
    }
    if (Validation::isValidIpv4Address(hostname)) {
        ipOut = hostname;
        return true;
    }
    if (!Validation::isValidDomain(hostname)) {
        error = "Invalid hop hostname";
        return false;
    }
    if (!parentIface.empty() && !Validation::isValidInterfaceName(parentIface)) {
        error = "Invalid parent interface";
        return false;
    }

    TempFirewallRule tempRule(parentIface, mark, error);
    if (!error.empty()) {
        return false;
    }

    const int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        error = "Failed to create hop DNS socket";
        return false;
    }
    struct timeval timeout = {2, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
    if (!parentIface.empty()) {
        setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, parentIface.c_str(), static_cast<socklen_t>(parentIface.size() + 1));
    }
    if (mark != 0) {
        setsockopt(fd, SOL_SOCKET, SO_MARK, &mark, sizeof(mark));
    }

    const uint16_t id = static_cast<uint16_t>((getpid() ^ g_probeCounter.fetch_add(1)) & 0xffff);
    std::vector<uint8_t> query;
    if (!buildQuery(hostname, id, query)) {
        close(fd);
        error = "Invalid hop hostname";
        return false;
    }
    sockaddr_in server = {};
    server.sin_family = AF_INET;
    server.sin_port = htons(kProbeDnsPort);
    if (inet_pton(AF_INET, kProbeDnsServer, &server.sin_addr) != 1) {
        close(fd);
        error = "Invalid hop DNS server";
        return false;
    }
    bool ok = false;
    for (int attempt = 0; attempt < 2 && !ok; ++attempt) {
        if (sendto(fd, query.data(), query.size(), 0, reinterpret_cast<sockaddr *>(&server), sizeof(server)) < 0) {
            continue;
        }
        std::vector<uint8_t> response(1024);
        const ssize_t n = recv(fd, response.data(), response.size(), 0);
        if (n <= 0) {
            continue;
        }
        response.resize(static_cast<size_t>(n));
        ok = parseResponse(response, id, ipOut);
    }
    close(fd);
    if (!ok) {
        error = "Hop hostname resolution failed";
        ipOut.clear();
        return false;
    }
    return true;
}

} // namespace hopdns
