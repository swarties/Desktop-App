#pragma once

#include <cstdint>
#include <map>
#include <mutex>
#include <string>
#include <sys/types.h>

// Owns helper-created TUN fds and supervises xray child processes directly (no shell).
// Runs one independent instance per hop interface (xray0, xray1, ...).
class XrayController
{
public:
    static XrayController &instance()
    {
        static XrayController controller;
        return controller;
    }

    bool start(const std::string &instanceName, const std::string &outboundJson, uint32_t mtu, uint32_t mark,
               std::string &error);
    bool stop(const std::string &instanceName);
    bool stopAll();
    bool isRunning(const std::string &instanceName);

    std::string adapterName(const std::string &instanceName) const;

    // Interface name validation/address helpers shared by helper routing and the client connector.
    static bool isValidInstanceName(const std::string &instanceName);
    static int instanceIndex(const std::string &instanceName);
    static std::string tunAddress(const std::string &instanceName);

private:
    struct Instance
    {
        pid_t pid = -1;
        int tunFd = -1;
        std::string configPath;
    };

    XrayController() = default;
    ~XrayController();

    XrayController(const XrayController &) = delete;
    XrayController &operator=(const XrayController &) = delete;

    bool locateXray(std::string &path) const;
    bool createTun(const std::string &iface, Instance &inst, std::string &error);
    bool writeConfig(const std::string &iface, const std::string &rendered, std::string &path, std::string &error);
    bool validateConfig(const std::string &xrayPath, const std::string &path, std::string &error) const;
    void cleanupInstanceLocked(const std::string &iface, Instance &inst);
    void reapIfExitedLocked(const std::string &iface, Instance &inst);

    std::mutex mutex_;
    std::map<std::string, Instance> instances_;
};
