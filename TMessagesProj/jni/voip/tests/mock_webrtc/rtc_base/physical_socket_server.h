#pragma once

#include "rtc_base/socket_server.h"

#include <memory>

namespace webrtc {

class PhysicalSocketServer final : public SocketServer {
public:
    PhysicalSocketServer();
    ~PhysicalSocketServer() override;

    Socket* CreateSocket(int family, int type) override;
    void SetMessageQueue(Thread* queue) override;
    bool Wait(TimeDelta max_wait_duration, bool process_io) override;
    void WakeUp() override;

private:
    std::unique_ptr<SocketServer> impl_;
};

} // namespace webrtc
