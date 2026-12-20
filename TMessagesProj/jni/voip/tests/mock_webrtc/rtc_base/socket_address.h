#pragma once

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cstdint>
#include <sstream>
#include <string>

namespace webrtc {

class IPAddress {
public:
    IPAddress() = default;
    explicit IPAddress(const std::string& ip) {
        struct in_addr v4 {};
        struct in6_addr v6 {};
        if (::inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
            family_ = AF_INET;
            ip_ = ip;
        } else if (::inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
            family_ = AF_INET6;
            ip_ = ip;
        } else {
            family_ = AF_UNSPEC;
        }
    }

    int family() const {
        return family_;
    }

    std::string ToString() const {
        return family_ == AF_UNSPEC ? std::string() : ip_;
    }

    bool IsNil() const {
        return family_ == AF_UNSPEC;
    }

    bool operator==(const IPAddress& other) const {
        return family_ == other.family_ && ip_ == other.ip_;
    }

private:
    int family_ = AF_UNSPEC;
    std::string ip_;
};

class SocketAddress {
public:
    SocketAddress() = default;
    SocketAddress(const std::string& hostname, int port)
        : hostname_(hostname), ip_(hostname), port_(static_cast<uint16_t>(port)) {}
    SocketAddress(const IPAddress& ip, int port)
        : hostname_(ip.ToString()), ip_(ip), port_(static_cast<uint16_t>(port)) {}

    const IPAddress& ipaddr() const {
        return ip_;
    }

    const std::string& hostname() const {
        return hostname_;
    }

    uint16_t port() const {
        return port_;
    }

    void SetPort(int port) {
        port_ = static_cast<uint16_t>(port);
    }

    int family() const {
        return ip_.family();
    }

    bool IsNil() const {
        return hostname_.empty() && ip_.family() == AF_UNSPEC && port_ == 0;
    }

    std::string ToString() const {
        std::ostringstream oss;
        if (ip_.family() == AF_INET6) {
            oss << "[" << ip_.ToString() << "]:" << port_;
        } else {
            oss << (ip_.family() != AF_UNSPEC ? ip_.ToString() : hostname_) << ":" << port_;
        }
        return oss.str();
    }

    bool operator==(const SocketAddress& other) const {
        return port_ == other.port_ && ip_ == other.ip_ && hostname_ == other.hostname_;
    }

private:
    std::string hostname_;
    IPAddress ip_;
    uint16_t port_ = 0;
};

} // namespace webrtc
