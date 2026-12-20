#include "rtc_base/physical_socket_server.h"
#include "rtc_base/socket_server.h"
#include "rtc_base/thread.h"
#include "tgcalls/StaticThreads.h"

#include <arpa/inet.h>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <vector>

namespace webrtc {
namespace {

bool ToSockAddr(const SocketAddress& addr, sockaddr_storage* ss, socklen_t* len) {
    std::memset(ss, 0, sizeof(*ss));
    std::string ip = addr.ipaddr().ToString();
    if (ip.empty()) {
        ip = addr.hostname();
    }
    struct in_addr v4 {};
    struct in6_addr v6 {};
    if (::inet_pton(AF_INET, ip.c_str(), &v4) == 1) {
        auto* sin = reinterpret_cast<sockaddr_in*>(ss);
        sin->sin_family = AF_INET;
        sin->sin_addr = v4;
        sin->sin_port = htons(addr.port());
        *len = sizeof(sockaddr_in);
        return true;
    }
    if (::inet_pton(AF_INET6, ip.c_str(), &v6) == 1) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = v6;
        sin6->sin6_port = htons(addr.port());
        *len = sizeof(sockaddr_in6);
        return true;
    }
    return false;
}

SocketAddress FromSockAddr(const sockaddr_storage& ss) {
    char buf[INET6_ADDRSTRLEN] = {};
    if (ss.ss_family == AF_INET) {
        const auto* sin = reinterpret_cast<const sockaddr_in*>(&ss);
        ::inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf));
        return SocketAddress(buf, ntohs(sin->sin_port));
    }
    if (ss.ss_family == AF_INET6) {
        const auto* sin6 = reinterpret_cast<const sockaddr_in6*>(&ss);
        ::inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf));
        return SocketAddress(buf, ntohs(sin6->sin6_port));
    }
    return SocketAddress();
}

class MockPosixSocketServer;

class MockPosixSocket final : public Socket {
public:
    MockPosixSocket(MockPosixSocketServer* server, int family, int type);
    ~MockPosixSocket() override;

    int fd() const { return fd_; }
    bool is_connecting() const { return state_ == CS_CONNECTING; }
    void DispatchPollEvents(short revents);

    SocketAddress GetLocalAddress() const override {
        if (fd_ < 0) return {};
        sockaddr_storage ss {};
        socklen_t len = sizeof(ss);
        if (::getsockname(fd_, reinterpret_cast<sockaddr*>(&ss), &len) != 0) {
            return {};
        }
        return FromSockAddr(ss);
    }

    SocketAddress GetRemoteAddress() const override {
        return remote_addr_;
    }

    int Bind(const SocketAddress& addr) override {
        if (fd_ < 0) {
            err_ = EBADF;
            return -1;
        }
        sockaddr_storage ss {};
        socklen_t len = 0;
        if (!ToSockAddr(addr, &ss, &len)) {
            err_ = EINVAL;
            return -1;
        }
        if (::bind(fd_, reinterpret_cast<sockaddr*>(&ss), len) != 0) {
            err_ = errno;
            return -1;
        }
        return 0;
    }

    int Connect(const SocketAddress& addr) override {
        if (fd_ < 0) {
            err_ = EBADF;
            return -1;
        }
        sockaddr_storage ss {};
        socklen_t len = 0;
        if (!ToSockAddr(addr, &ss, &len)) {
            err_ = EINVAL;
            return -1;
        }
        remote_addr_ = addr;
        int rc = ::connect(fd_, reinterpret_cast<sockaddr*>(&ss), len);
        if (rc == 0) {
            state_ = CS_CONNECTED;
            err_ = 0;
            NotifyConnectEvent(this);
            return 0;
        }
        if (errno == EINPROGRESS) {
            state_ = CS_CONNECTING;
            err_ = EINPROGRESS;
            return 0;
        }
        err_ = errno;
        return -1;
    }

    int Send(const void* pv, size_t cb) override {
        if (fd_ < 0) {
            err_ = EBADF;
            return -1;
        }
        ssize_t n = ::send(fd_, pv, cb, MSG_NOSIGNAL);
        if (n < 0) {
            err_ = errno;
            return -1;
        }
        return static_cast<int>(n);
    }

    int SendTo(const void* pv, size_t cb, const SocketAddress& addr) override {
        if (fd_ < 0) {
            err_ = EBADF;
            return -1;
        }
        sockaddr_storage ss {};
        socklen_t len = 0;
        if (!ToSockAddr(addr, &ss, &len)) {
            err_ = EINVAL;
            return -1;
        }
        ssize_t n = ::sendto(fd_, pv, cb, MSG_NOSIGNAL, reinterpret_cast<sockaddr*>(&ss), len);
        if (n < 0) {
            err_ = errno;
            return -1;
        }
        return static_cast<int>(n);
    }

    int Recv(void* pv, size_t cb, int64_t* timestamp) override {
        if (timestamp) *timestamp = 0;
        if (fd_ < 0) {
            err_ = EBADF;
            return -1;
        }
        ssize_t n = ::recv(fd_, pv, cb, 0);
        if (n < 0) {
            err_ = errno;
            return -1;
        }
        if (n == 0) {
            state_ = CS_CLOSED;
        }
        return static_cast<int>(n);
    }

    int RecvFrom(ReceiveBuffer& buffer) override {
        if (fd_ < 0) {
            err_ = EBADF;
            return -1;
        }
        uint8_t tmp[65536];
        sockaddr_storage ss {};
        socklen_t len = sizeof(ss);
        ssize_t n = ::recvfrom(fd_, tmp, sizeof(tmp), 0, reinterpret_cast<sockaddr*>(&ss), &len);
        if (n < 0) {
            err_ = errno;
            return -1;
        }
        buffer.payload.SetData(tmp, static_cast<size_t>(n));
        buffer.source_address = FromSockAddr(ss);
        buffer.arrival_time = Timestamp::Micros(12345);
        buffer.ecn = EcnMarking::kNotEct;
        return static_cast<int>(n);
    }

    int Listen(int backlog) override {
        if (fd_ < 0) {
            err_ = EBADF;
            return -1;
        }
        if (::listen(fd_, backlog) != 0) {
            err_ = errno;
            return -1;
        }
        return 0;
    }

    Socket* Accept(SocketAddress*) override {
        err_ = EOPNOTSUPP;
        return nullptr;
    }

    int Close() override {
        if (fd_ >= 0) {
            ::close(fd_);
            fd_ = -1;
        }
        state_ = CS_CLOSED;
        return 0;
    }

    int GetError() const override { return err_; }
    void SetError(int error) override { err_ = error; }
    ConnState GetState() const override { return state_; }

    int GetOption(Option opt, int* value) override {
        if (fd_ < 0 || !value) {
            err_ = EINVAL;
            return -1;
        }
        if (opt == OPT_NODELAY) {
            socklen_t len = sizeof(*value);
            if (::getsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, value, &len) != 0) {
                err_ = errno;
                return -1;
            }
            return 0;
        }
        *value = 0;
        return 0;
    }

    int SetOption(Option opt, int value) override {
        if (fd_ < 0) {
            err_ = EBADF;
            return -1;
        }
        if (opt == OPT_NODELAY) {
            if (::setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &value, sizeof(value)) != 0) {
                err_ = errno;
                return -1;
            }
            return 0;
        }
        return 0;
    }

private:
    MockPosixSocketServer* server_;
    int fd_ = -1;
    int err_ = 0;
    ConnState state_ = CS_CLOSED;
    SocketAddress remote_addr_;
};

class MockPosixSocketServer final : public SocketServer {
public:
    Socket* CreateSocket(int family, int type) override {
        auto* sock = new MockPosixSocket(this, family, type);
        if (sock->fd() < 0) {
            delete sock;
            return nullptr;
        }
        sockets_.push_back(sock);
        return sock;
    }

    void RemoveSocket(MockPosixSocket* sock) {
        sockets_.erase(std::remove(sockets_.begin(), sockets_.end(), sock), sockets_.end());
    }

    void SetMessageQueue(Thread*) override {}

    bool Wait(TimeDelta max_wait_duration, bool process_io) override {
        if (!process_io || sockets_.empty()) {
            return true;
        }
        std::vector<pollfd> pfds;
        std::vector<MockPosixSocket*> live;
        for (auto* s : sockets_) {
            if (s->fd() >= 0) {
                pollfd p {};
                p.fd = s->fd();
                p.events = POLLIN | (s->is_connecting() ? POLLOUT : 0);
                pfds.push_back(p);
                live.push_back(s);
            }
        }
        if (pfds.empty()) {
            return true;
        }
        int timeoutMs = static_cast<int>(max_wait_duration.ms());
        int rc = ::poll(pfds.data(), pfds.size(), timeoutMs);
        if (rc > 0) {
            for (size_t i = 0; i < live.size(); ++i) {
                if (pfds[i].revents != 0) {
                    // Check socket still exists in sockets_ before dispatching
                    if (std::find(sockets_.begin(), sockets_.end(), live[i]) != sockets_.end()) {
                        live[i]->DispatchPollEvents(pfds[i].revents);
                    }
                }
            }
        }
        return true;
    }

    void WakeUp() override {}

private:
    std::vector<MockPosixSocket*> sockets_;
};

MockPosixSocket::MockPosixSocket(MockPosixSocketServer* server, int family, int type)
    : server_(server) {
    fd_ = ::socket(family, type, 0);
    if (fd_ >= 0) {
        int flags = ::fcntl(fd_, F_GETFL, 0);
        if (flags >= 0) {
            ::fcntl(fd_, F_SETFL, flags | O_NONBLOCK);
        }
    } else {
        err_ = errno;
    }
}

MockPosixSocket::~MockPosixSocket() {
    if (server_) {
        server_->RemoveSocket(this);
    }
    Close();
}

void MockPosixSocket::DispatchPollEvents(short revents) {
    if (state_ == CS_CONNECTING && (revents & (POLLOUT | POLLERR | POLLHUP))) {
        int so_err = 0;
        socklen_t len = sizeof(so_err);
        ::getsockopt(fd_, SOL_SOCKET, SO_ERROR, &so_err, &len);
        if (so_err == 0 && !(revents & POLLERR)) {
            state_ = CS_CONNECTED;
            err_ = 0;
            NotifyConnectEvent(this);
        } else {
            err_ = so_err != 0 ? so_err : ECONNREFUSED;
            state_ = CS_CLOSED;
            NotifyCloseEvent(this, err_);
            return;
        }
    }
    if (revents & POLLIN) {
        NotifyReadEvent(this);
    }
    if (revents & (POLLERR | POLLHUP)) {
        if (state_ != CS_CLOSED) {
            NotifyCloseEvent(this, err_);
        }
    }
}

} // namespace

std::unique_ptr<SocketServer> SocketServer::CreateDefault() {
    return std::make_unique<MockPosixSocketServer>();
}

PhysicalSocketServer::PhysicalSocketServer()
    : impl_(SocketServer::CreateDefault()) {}

PhysicalSocketServer::~PhysicalSocketServer() = default;

Socket* PhysicalSocketServer::CreateSocket(int family, int type) {
    return impl_->CreateSocket(family, type);
}

void PhysicalSocketServer::SetMessageQueue(Thread* queue) {
    impl_->SetMessageQueue(queue);
}

bool PhysicalSocketServer::Wait(TimeDelta max_wait_duration, bool process_io) {
    return impl_->Wait(max_wait_duration, process_io);
}

void PhysicalSocketServer::WakeUp() {
    impl_->WakeUp();
}

} // namespace webrtc

namespace tgcalls {
namespace {

class DefaultMockThreads final : public Threads {
public:
    DefaultMockThreads() {
        network_ = webrtc::Thread::Create();
        network_->SetName("tgc-default-net", nullptr);
        network_->Start();
        media_ = webrtc::Thread::Create();
        media_->SetName("tgc-default-media", nullptr);
        media_->Start();
    }

    webrtc::Thread* getNetworkThread() override { return network_.get(); }
    webrtc::Thread* getMediaThread() override { return media_.get(); }
    webrtc::Thread* getWorkerThread() override { return network_.get(); }

private:
    std::unique_ptr<webrtc::Thread> network_;
    std::unique_ptr<webrtc::Thread> media_;
};

} // namespace

std::shared_ptr<Threads>& StaticThreads::getThreads() {
    static std::shared_ptr<Threads> instance = std::make_shared<DefaultMockThreads>();
    return instance;
}

} // namespace tgcalls
