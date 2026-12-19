#pragma once

#include "rtc_base/buffer.h"
#include "rtc_base/socket.h"

#include <memory>

namespace webrtc {

class Thread;

class SocketServer {
public:
    virtual ~SocketServer() = default;

    static std::unique_ptr<SocketServer> CreateDefault();

    virtual Socket* CreateSocket(int family, int type) = 0;
    virtual void SetMessageQueue(Thread* queue) = 0;
    virtual bool Wait(TimeDelta max_wait_duration, bool process_io) = 0;
    virtual void WakeUp() = 0;
    virtual bool CanCreateSockets() const {
        return true;
    }
};

} // namespace webrtc
