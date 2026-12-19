#pragma once

#include "rtc_base/socket_server.h"

#include <memory>
#include <string>

namespace webrtc {

class Thread {
public:
    explicit Thread(SocketServer* ss)
        : raw_ss_(ss) {}
    explicit Thread(std::unique_ptr<SocketServer> ss)
        : owned_ss_(std::move(ss)), raw_ss_(owned_ss_.get()) {}
    ~Thread() {
        Stop();
    }

    static std::unique_ptr<Thread> Create() {
        return std::make_unique<Thread>(SocketServer::CreateDefault());
    }

    bool SetName(const std::string& name, const void*) {
        name_ = name;
        return true;
    }

    bool Start() {
        started_ = true;
        return true;
    }

    void Stop() {
        started_ = false;
    }

    void AllowInvokesToThread(Thread*) {}

    SocketServer* socketserver() const {
        return raw_ss_;
    }

    const std::string& name() const {
        return name_;
    }

    bool is_started() const {
        return started_;
    }

private:
    std::unique_ptr<SocketServer> owned_ss_;
    SocketServer* raw_ss_ = nullptr;
    std::string name_;
    bool started_ = false;
};

} // namespace webrtc
