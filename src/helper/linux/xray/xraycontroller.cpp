#include "xraycontroller.h"

#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <linux/if_tun.h>
#include <net/if.h>
#include <spdlog/spdlog.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <thread>
#include <unistd.h>

#include "../../common/io_posix.h"
#include "../../common/spawn_posix.h"
#include "../network_marks.h"
#include "../tunnel_interface_names.h"
#include "../utils.h"
#include "xrayconfig.h"

namespace {

constexpr const char *kXrayConfigDir = WS_LINUX_RUN_DIR "/";
constexpr const char *kXrayTunAddressPrefix = "10.255.255.";
constexpr int kMaxXrayInstances = 16;

bool parseXrayMajor(const std::string &output, int &major)
{
    const size_t pos = output.find("Xray ");
    if (pos == std::string::npos) {
        return false;
    }
    const std::string rest = output.substr(pos + 5);
    const size_t dot = rest.find('.');
    if (dot == std::string::npos || dot == 0) {
        return false;
    }
    try {
        major = std::stoi(rest.substr(0, dot));
        return major > 0;
    } catch (...) {
        return false;
    }
}

int parseInstanceIndex(const std::string &instanceName)
{
    const std::string prefix = "xray";
    if (instanceName.size() <= prefix.size() || instanceName.compare(0, prefix.size(), prefix) != 0) {
        return -1;
    }
    const std::string suffix = instanceName.substr(prefix.size());
    if (suffix.empty() || suffix.size() > 2) {
        return -1;
    }
    for (char c : suffix) {
        if (c < '0' || c > '9') {
            return -1;
        }
    }
    try {
        const int idx = std::stoi(suffix);
        if (idx < 0 || idx >= kMaxXrayInstances) {
            return -1;
        }
        return idx;
    } catch (...) {
        return -1;
    }
}

} // namespace

XrayController::~XrayController()
{
    stopAll();
}

bool XrayController::isValidInstanceName(const std::string &instanceName)
{
    return parseInstanceIndex(instanceName) >= 0;
}

int XrayController::instanceIndex(const std::string &instanceName)
{
    return parseInstanceIndex(instanceName);
}

std::string XrayController::tunAddress(const std::string &instanceName)
{
    const int idx = parseInstanceIndex(instanceName);
    if (idx < 0) {
        return "";
    }
    return std::string(kXrayTunAddressPrefix) + std::to_string(1 + idx * 4) + "/30";
}

std::string XrayController::adapterName(const std::string &instanceName) const
{
    return isValidInstanceName(instanceName) ? instanceName : TunnelInterfaceNames::kXray;
}

bool XrayController::locateXray(std::string &path) const
{
    std::string candidate;
    if (Utils::locateHelperExecutable(WS_PRODUCT_NAME_LOWER "xray", candidate) &&
        access(candidate.c_str(), X_OK) == 0) {
        path = candidate;
        return true;
    }

    // Root-owned system install fallback for development/source builds. Refuse group/world-writable
    // binaries because the privileged helper executes this path as root.
    for (const char *c : {"/usr/bin/xray", "/usr/local/bin/xray"}) {
        char *resolved = realpath(c, nullptr);
        if (!resolved) {
            continue;
        }
        struct stat st = {};
        const bool ok = stat(resolved, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 &&
                        (st.st_mode & (S_IWGRP | S_IWOTH)) == 0 &&
                        access(resolved, X_OK) == 0;
        if (ok) {
            path = resolved;
        }
        free(resolved);
        if (ok) {
            return true;
        }
    }
    return false;
}

bool XrayController::createTun(const std::string &iface, Instance &inst, std::string &error)
{
    if (if_nametoindex(iface.c_str()) != 0) {
        Utils::executeCommand("ip", {"link", "del", iface});
    }

    const int fd = ::open("/dev/net/tun", O_RDWR | O_CLOEXEC);
    if (fd < 0) {
        error = "Failed to open /dev/net/tun";
        return false;
    }
    struct ifreq ifr = {};
    ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
    std::strncpy(ifr.ifr_name, iface.c_str(), IFNAMSIZ - 1);
    if (::ioctl(fd, TUNSETIFF, &ifr) < 0) {
        ::close(fd);
        error = "Failed to create TUN interface";
        return false;
    }
    inst.tunFd = fd;
    return true;
}

bool XrayController::writeConfig(const std::string &iface, const std::string &rendered,
                                 std::string &path, std::string &error)
{
    path = std::string(kXrayConfigDir) + "xray-" + iface + ".json";
    ::unlink(path.c_str());
    const int fd = ::open(path.c_str(), O_CREAT | O_WRONLY | O_TRUNC | O_CLOEXEC, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        error = "Failed to write Xray config";
        return false;
    }
    const bool written = IO::writeAll(fd, rendered);
    ::close(fd);
    if (!written) {
        ::unlink(path.c_str());
        error = "Failed to write Xray config";
        return false;
    }
    return true;
}

bool XrayController::validateConfig(const std::string &xrayPath, const std::string &path,
                                    std::string &error) const
{
    std::string output;
    // Never log output: it is derived from config contents and may contain sensitive material.
    const int rc = Spawn::runCommand(xrayPath, {"run", "-test", "-c", path}, &output, true);
    if (rc != 0) {
        error = "Xray config validation failed";
        return false;
    }
    return true;
}

void XrayController::cleanupInstanceLocked(const std::string &iface, Instance &inst)
{
    if (inst.pid > 0) {
        kill(-inst.pid, SIGTERM);
        kill(inst.pid, SIGTERM);
        bool waited = false;
        for (int i = 0; i < 150; ++i) {
            int status = 0;
            const pid_t r = waitpid(inst.pid, &status, WNOHANG);
            if (r == inst.pid || (r < 0 && errno == ECHILD)) {
                waited = true;
                break;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        if (!waited) {
            kill(-inst.pid, SIGKILL);
            kill(inst.pid, SIGKILL);
            int status = 0;
            while (waitpid(inst.pid, &status, 0) < 0 && errno == EINTR) {
            }
        }
        inst.pid = -1;
    }
    if (inst.tunFd >= 0) {
        ::close(inst.tunFd);
        inst.tunFd = -1;
    }
    if (!inst.configPath.empty()) {
        ::unlink(inst.configPath.c_str());
        inst.configPath.clear();
    }
    if (if_nametoindex(iface.c_str()) != 0) {
        Utils::executeCommand("ip", {"link", "del", iface});
    }
}

void XrayController::reapIfExitedLocked(const std::string &iface, Instance &inst)
{
    (void)iface;
    if (inst.pid <= 0) {
        return;
    }
    int status = 0;
    const pid_t r = waitpid(inst.pid, &status, WNOHANG);
    if (r == inst.pid || (r < 0 && errno == ECHILD)) {
        inst.pid = -1;
        if (inst.tunFd >= 0) {
            ::close(inst.tunFd);
            inst.tunFd = -1;
        }
        if (!inst.configPath.empty()) {
            ::unlink(inst.configPath.c_str());
            inst.configPath.clear();
        }
    }
}

bool XrayController::start(const std::string &instanceName, const std::string &outboundJson, uint32_t mtu,
                           uint32_t mark, std::string &error)
{
    std::lock_guard<std::mutex> lock(mutex_);
    error.clear();
    const std::string iface = adapterName(instanceName);
    if (!isValidInstanceName(iface)) {
        error = "Invalid Xray interface name";
        return false;
    }

    // Retire any previous instance on this interface before recreating it.
    auto existing = instances_.find(iface);
    if (existing != instances_.end()) {
        cleanupInstanceLocked(iface, existing->second);
        instances_.erase(existing);
    }

    std::string xrayPath;
    if (!locateXray(xrayPath)) {
        error = "xray 26.x executable not found";
        return false;
    }

    std::string versionOutput;
    if (Spawn::runCommand(xrayPath, {"version"}, &versionOutput, true) != 0) {
        error = "Failed to query xray version";
        return false;
    }
    int major = 0;
    if (!parseXrayMajor(versionOutput, major) || major < 26) {
        error = "xray 26.x or newer is required";
        return false;
    }

    const uint32_t effectiveMtu = mtu > 0 ? mtu : 1420;
    const uint32_t effectiveMark = mark != 0 ? mark : marks::kXrayFwMark;
    std::string rendered;
    std::string configError;
    if (!xrayconfig::sanitizeAndRender(outboundJson, iface, effectiveMtu, effectiveMark, rendered, configError)) {
        error = configError;
        return false;
    }

    Instance inst;
    if (!writeConfig(iface, rendered, inst.configPath, error)) {
        return false;
    }
    if (!validateConfig(xrayPath, inst.configPath, error)) {
        cleanupInstanceLocked(iface, inst);
        return false;
    }

    if (!createTun(iface, inst, error)) {
        cleanupInstanceLocked(iface, inst);
        return false;
    }

    const std::string tunAddr = tunAddress(iface);
    if (Utils::executeCommand("ip", {"-4", "addr", "add", tunAddr, "dev", iface}) != 0 ||
        Utils::executeCommand("ip", {"link", "set", "dev", iface, "mtu", std::to_string(effectiveMtu)}) != 0 ||
        Utils::executeCommand("ip", {"link", "set", "dev", iface, "up"}) != 0) {
        error = "Failed to configure Xray TUN interface";
        cleanupInstanceLocked(iface, inst);
        return false;
    }

    Spawn::ChildOptions opts;
    opts.extraEnv = {{"XRAY_TUN_FD", "3"}};
    opts.inheritedFd = inst.tunFd;
    opts.childFd = 3;
    pid_t pid = 0;
    if (!Spawn::spawnChild(xrayPath, {"run", "-c", inst.configPath}, opts, &pid)) {
        error = "Failed to start xray process";
        cleanupInstanceLocked(iface, inst);
        return false;
    }
    inst.pid = pid;

    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    int status = 0;
    const pid_t exited = waitpid(inst.pid, &status, WNOHANG);
    if (exited == inst.pid || (exited < 0 && errno == ECHILD)) {
        error = "xray exited during startup";
        cleanupInstanceLocked(iface, inst);
        return false;
    }

    instances_.emplace(iface, inst);
    spdlog::info("Xray started on {} (pid={}, fwmark={})", iface, inst.pid, effectiveMark);
    return true;
}

bool XrayController::stop(const std::string &instanceName)
{
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string iface = adapterName(instanceName);
    auto it = instances_.find(iface);
    if (it != instances_.end()) {
        cleanupInstanceLocked(iface, it->second);
        instances_.erase(it);
    } else if (isValidInstanceName(iface) && if_nametoindex(iface.c_str()) != 0) {
        Utils::executeCommand("ip", {"link", "del", iface});
    }
    return true;
}

bool XrayController::stopAll()
{
    std::lock_guard<std::mutex> lock(mutex_);
    for (auto &entry : instances_) {
        cleanupInstanceLocked(entry.first, entry.second);
    }
    instances_.clear();
    return true;
}

bool XrayController::isRunning(const std::string &instanceName)
{
    std::lock_guard<std::mutex> lock(mutex_);
    const std::string iface = adapterName(instanceName);
    auto it = instances_.find(iface);
    if (it == instances_.end()) {
        return false;
    }
    reapIfExitedLocked(iface, it->second);
    if (it->second.pid <= 0) {
        instances_.erase(it);
        return false;
    }
    return true;
}
