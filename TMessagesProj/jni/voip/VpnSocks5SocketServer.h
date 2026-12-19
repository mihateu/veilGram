#pragma once

#include "VpnSocks5Transport.h"
#include "rtc_base/socket_server.h"

#include <memory>
#include <mutex>
#include <optional>

namespace tgvpn {

class VpnSocks5SocketServer final : public webrtc::SocketServer {
public:
    explicit VpnSocks5SocketServer(std::unique_ptr<webrtc::SocketServer> underlying);
    VpnSocks5SocketServer(std::unique_ptr<webrtc::SocketServer> underlying,
                          Socks5Config overrideConfig);
    ~VpnSocks5SocketServer() override = default;

    void SetConfig(const Socks5Config& cfg);
    void ClearConfigOverride();

    webrtc::Socket* CreateSocket(int family, int type) override;
    void SetMessageQueue(webrtc::Thread* queue) override;
    bool Wait(webrtc::TimeDelta max_wait_duration, bool process_io) override;
    void WakeUp() override;
    bool CanCreateSockets() const override;

private:
    Socks5Config CurrentConfig() const;

    std::unique_ptr<webrtc::SocketServer> underlying_;
    mutable std::mutex configMutex_;
    std::optional<Socks5Config> overrideConfig_;
};

// Idempotently installs tgcalls::StaticThreads::getThreads() backed by
// VpnSocks5SocketServer on the "tgc-net" network thread.
void InstallProxiedStaticThreads();

} // namespace tgvpn
