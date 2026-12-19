#pragma once

#include "rtc_base/buffer.h"
#include "rtc_base/socket_address.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <utility>
#include <vector>

namespace webrtc {

enum class EcnMarking : uint8_t {
    kNotEct = 0,
    kEct1 = 1,
    kEct0 = 2,
    kCe = 3,
};

class Socket {
public:
    enum ConnState {
        CS_CLOSED,
        CS_CONNECTING,
        CS_CONNECTED,
    };

    enum Option {
        OPT_DONTFRAGMENT,
        OPT_RCVBUF,
        OPT_SNDBUF,
        OPT_NODELAY,
        OPT_IPV6_V6ONLY,
        OPT_DSCP,
        OPT_RTP_SENDTIME_EXTN_ID,
    };

    struct ReceiveBuffer {
        explicit ReceiveBuffer(Buffer& payload) : payload(payload) {}
        std::optional<Timestamp> arrival_time;
        SocketAddress source_address;
        EcnMarking ecn = EcnMarking::kNotEct;
        Buffer& payload;
    };

    virtual ~Socket() = default;

    virtual SocketAddress GetLocalAddress() const = 0;
    virtual SocketAddress GetRemoteAddress() const = 0;
    virtual int Bind(const SocketAddress& addr) = 0;
    virtual int Connect(const SocketAddress& addr) = 0;
    virtual int Send(const void* pv, size_t cb) = 0;
    virtual int SendTo(const void* pv, size_t cb, const SocketAddress& addr) = 0;
    virtual int Recv(void* pv, size_t cb, int64_t* timestamp) = 0;
    virtual int RecvFrom(ReceiveBuffer& buffer) = 0;
    virtual int Listen(int backlog) = 0;
    virtual Socket* Accept(SocketAddress* paddr) = 0;
    virtual int Close() = 0;
    virtual int GetError() const = 0;
    virtual void SetError(int error) = 0;
    virtual ConnState GetState() const = 0;
    virtual int GetOption(Option opt, int* value) = 0;
    virtual int SetOption(Option opt, int value) = 0;

    void SubscribeReadEvent(const void* tag, std::function<void(Socket*)> cb) {
        read_cbs_.push_back({tag, std::move(cb)});
    }
    void UnsubscribeReadEvent(const void* tag) {
        eraseTag(read_cbs_, tag);
    }

    void SubscribeWriteEvent(const void* tag, std::function<void(Socket*)> cb) {
        write_cbs_.push_back({tag, std::move(cb)});
    }
    void UnsubscribeWriteEvent(const void* tag) {
        eraseTag(write_cbs_, tag);
    }

    void SubscribeConnectEvent(const void* tag, std::function<void(Socket*)> cb) {
        connect_cbs_.push_back({tag, std::move(cb)});
    }
    void UnsubscribeConnectEvent(const void* tag) {
        eraseTag(connect_cbs_, tag);
    }

    void SubscribeCloseEvent(const void* tag, std::function<void(Socket*, int)> cb) {
        close_cbs_.push_back({tag, std::move(cb)});
    }
    void UnsubscribeCloseEvent(const void* tag) {
        eraseTag(close_cbs_, tag);
    }

protected:
    void NotifyReadEvent(Socket* s) {
        auto copy = read_cbs_;
        for (auto& item : copy) {
            if (item.cb) item.cb(s);
        }
    }
    void NotifyWriteEvent(Socket* s) {
        auto copy = write_cbs_;
        for (auto& item : copy) {
            if (item.cb) item.cb(s);
        }
    }
    void NotifyConnectEvent(Socket* s) {
        auto copy = connect_cbs_;
        for (auto& item : copy) {
            if (item.cb) item.cb(s);
        }
    }
    void NotifyCloseEvent(Socket* s, int err) {
        auto copy = close_cbs_;
        for (auto& item : copy) {
            if (item.cb) item.cb(s, err);
        }
    }

private:
    template <typename T>
    struct Entry {
        const void* tag;
        T cb;
    };

    template <typename T>
    static void eraseTag(std::vector<Entry<T>>& vec, const void* tag) {
        for (auto it = vec.begin(); it != vec.end();) {
            if (it->tag == tag) {
                it = vec.erase(it);
            } else {
                ++it;
            }
        }
    }

    std::vector<Entry<std::function<void(Socket*)>>> read_cbs_;
    std::vector<Entry<std::function<void(Socket*)>>> write_cbs_;
    std::vector<Entry<std::function<void(Socket*)>>> connect_cbs_;
    std::vector<Entry<std::function<void(Socket*, int)>>> close_cbs_;
};

} // namespace webrtc
