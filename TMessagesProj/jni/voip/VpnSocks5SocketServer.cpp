#include "VpnSocks5SocketServer.h"

#include "rtc_base/buffer.h"
#include "rtc_base/physical_socket_server.h"
#include "rtc_base/socket.h"
#include "rtc_base/socket_address.h"
#include "rtc_base/thread.h"
#include "tgcalls/StaticThreads.h"

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <memory>
#include <mutex>
#include <string>
#include <sys/socket.h>
#include <utility>
#include <vector>

namespace tgvpn {
namespace {

bool IsRetryErrno(int err) {
    return err == EAGAIN || err == EWOULDBLOCK;
}

std::string ExtractTargetHost(const webrtc::SocketAddress& addr) {
    std::string host = addr.ipaddr().ToString();
    if (host.empty()) {
        host = addr.hostname();
    }
    return host;
}

int ProxyFamilyForHost(const std::string& host) {
    return host.find(':') != std::string::npos ? AF_INET6 : AF_INET;
}

class VpnSocks5Socket final : public webrtc::Socket {
public:
    VpnSocks5Socket(std::unique_ptr<webrtc::Socket> inner,
                    Socks5Config cfg,
                    int socketType,
                    int proxyFamily)
        : inner_(std::move(inner)),
          cfg_(std::move(cfg)),
          socketType_(socketType),
          proxyFamily_(proxyFamily) {
        if (inner_) {
            inner_->SubscribeReadEvent(this, [this](webrtc::Socket*) { OnInnerRead(); });
            inner_->SubscribeWriteEvent(this, [this](webrtc::Socket*) { OnInnerWrite(); });
            inner_->SubscribeConnectEvent(this, [this](webrtc::Socket*) { OnInnerConnect(); });
            inner_->SubscribeCloseEvent(this, [this](webrtc::Socket*, int err) { OnInnerClose(err); });
        }
    }

    ~VpnSocks5Socket() override {
        if (inner_) {
            inner_->UnsubscribeReadEvent(this);
            inner_->UnsubscribeWriteEvent(this);
            inner_->UnsubscribeConnectEvent(this);
            inner_->UnsubscribeCloseEvent(this);
        }
        udpSession_.Close();
        inner_.reset();
    }

    webrtc::SocketAddress GetLocalAddress() const override {
        if (!inner_) {
            return {};
        }
        if (hasVirtualLocalAddr_) {
            return virtualLocalAddr_;
        }
        return inner_->GetLocalAddress();
    }

    webrtc::SocketAddress GetRemoteAddress() const override {
        return remoteAddr_;
    }

    int Bind(const webrtc::SocketAddress& addr) override {
        if (IsFailClosedBlocked()) {
            err_ = ENETUNREACH;
            return -1;
        }
        const char* loopbackIp = (proxyFamily_ == AF_INET6) ? "::1" : "127.0.0.1";
        int rc = -1;
        const std::string requestedHost = ExtractTargetHost(addr);
        if (addr.port() > 0 && VpnSocks5Transport::IsLoopbackHost(requestedHost)) {
            rc = inner_->Bind(webrtc::SocketAddress(loopbackIp, addr.port()));
            if (rc < 0 && inner_->GetError() == EADDRINUSE) {
                rc = inner_->Bind(webrtc::SocketAddress(loopbackIp, 0));
            }
        } else {
            rc = inner_->Bind(webrtc::SocketAddress(loopbackIp, 0));
        }
        if (rc < 0) {
            err_ = inner_->GetError();
            return rc;
        }
        const uint16_t boundPort = inner_->GetLocalAddress().port();
        if (!addr.ipaddr().IsNil()) {
            virtualLocalAddr_ = webrtc::SocketAddress(addr.ipaddr(), boundPort);
            hasVirtualLocalAddr_ = true;
        } else if (!addr.IsNil()) {
            virtualLocalAddr_ = webrtc::SocketAddress(addr.hostname(), boundPort);
            hasVirtualLocalAddr_ = true;
        } else {
            hasVirtualLocalAddr_ = false;
        }
        err_ = 0;
        return 0;
    }

    int Connect(const webrtc::SocketAddress& addr) override {
        if (IsFailClosedBlocked()) {
            err_ = ENETUNREACH;
            return -1;
        }
        remoteAddr_ = addr;

        if (socketType_ == SOCK_DGRAM) {
            if (!EnsureUdpAssociate()) {
                return -1;
            }
            udpConnected_ = true;
            err_ = 0;
            NotifyConnectEvent(this);
            return 0;
        }

        if (socketType_ != SOCK_STREAM) {
            err_ = EPROTONOSUPPORT;
            return -1;
        }

        targetHost_ = ExtractTargetHost(addr);
        targetPort_ = addr.port();
        if (targetHost_.empty() || targetPort_ == 0) {
            err_ = EINVAL;
            return -1;
        }

        hsSendBuf_.clear();
        hsSendOffset_ = 0;
        hsRecvBuf_.clear();
        appReadBuf_.clear();
        tcpState_ = TcpState::TcpConnecting;

        webrtc::SocketAddress proxyAddr(cfg_.host, cfg_.port);
        int rc = inner_->Connect(proxyAddr);
        if (rc < 0) {
            int innerErr = inner_->GetError();
            if (innerErr != EINPROGRESS) {
                err_ = innerErr != 0 ? innerErr : ECONNREFUSED;
                tcpState_ = TcpState::Failed;
                return -1;
            }
        } else if (inner_->GetState() == CS_CONNECTED && tcpState_ == TcpState::TcpConnecting) {
            OnInnerConnect();
        }
        return 0;
    }

    int Send(const void* pv, size_t cb) override {
        if (IsFailClosedBlocked()) {
            err_ = ENETUNREACH;
            return -1;
        }
        if (socketType_ == SOCK_DGRAM) {
            if (!udpConnected_) {
                err_ = ENOTCONN;
                return -1;
            }
            return SendTo(pv, cb, remoteAddr_);
        }
        if (tcpState_ != TcpState::Connected) {
            err_ = (tcpState_ == TcpState::Failed || tcpState_ == TcpState::Closed)
                       ? ENOTCONN
                       : EAGAIN;
            return -1;
        }
        int n = inner_->Send(pv, cb);
        if (n < 0) {
            err_ = inner_->GetError();
        }
        return n;
    }

    int SendTo(const void* pv, size_t cb, const webrtc::SocketAddress& addr) override {
        if (IsFailClosedBlocked()) {
            err_ = ENETUNREACH;
            return -1;
        }
        if (socketType_ != SOCK_DGRAM) {
            err_ = EOPNOTSUPP;
            return -1;
        }
        if (!EnsureUdpAssociate()) {
            return -1;
        }

        std::string dstHost = ExtractTargetHost(addr);
        uint16_t dstPort = addr.port();
        std::vector<uint8_t> pkt;
        if (!VpnSocks5Transport::WrapUdpDatagram(dstHost, dstPort, pv, cb, pkt)) {
            err_ = EINVAL;
            return -1;
        }

        webrtc::SocketAddress relayAddr(udpSession_.relayHost(), udpSession_.relayPort());
        int res = inner_->SendTo(pkt.data(), pkt.size(), relayAddr);
        if (res == static_cast<int>(pkt.size())) {
            err_ = 0;
            return static_cast<int>(cb);
        }
        if (res < 0) {
            err_ = inner_->GetError();
            return -1;
        }
        err_ = EMSGSIZE;
        return -1;
    }

    int Recv(void* pv, size_t cb, int64_t* timestamp) override {
        if (timestamp) {
            *timestamp = 0;
        }
        if (IsFailClosedBlocked()) {
            err_ = ENETUNREACH;
            return -1;
        }
        if (socketType_ == SOCK_DGRAM) {
            webrtc::Buffer buf;
            webrtc::Socket::ReceiveBuffer recvBuf(buf);
            int n = RecvFrom(recvBuf);
            if (n < 0) {
                return -1;
            }
            size_t copyLen = std::min(cb, buf.size());
            if (copyLen > 0 && pv != nullptr) {
                std::memcpy(pv, buf.data(), copyLen);
            }
            if (timestamp && recvBuf.arrival_time.has_value()) {
                *timestamp = recvBuf.arrival_time->us();
            }
            return static_cast<int>(copyLen);
        }
        if (tcpState_ != TcpState::Connected) {
            err_ = (tcpState_ == TcpState::Failed || tcpState_ == TcpState::Closed)
                       ? ENOTCONN
                       : EAGAIN;
            return -1;
        }
        if (!appReadBuf_.empty()) {
            size_t copyLen = std::min(cb, appReadBuf_.size());
            if (copyLen > 0 && pv != nullptr) {
                std::memcpy(pv, appReadBuf_.data(), copyLen);
            }
            appReadBuf_.erase(appReadBuf_.begin(),
                              appReadBuf_.begin() + static_cast<std::ptrdiff_t>(copyLen));
            return static_cast<int>(copyLen);
        }
        int n = inner_->Recv(pv, cb, timestamp);
        if (n < 0) {
            err_ = inner_->GetError();
        }
        return n;
    }

    int RecvFrom(ReceiveBuffer& buffer) override {
        if (IsFailClosedBlocked()) {
            err_ = ENETUNREACH;
            return -1;
        }
        if (socketType_ != SOCK_DGRAM) {
            err_ = EOPNOTSUPP;
            return -1;
        }
        webrtc::Buffer rawBuf;
        webrtc::Socket::ReceiveBuffer rawRecv(rawBuf);
        int n = inner_->RecvFrom(rawRecv);
        if (n < 0) {
            err_ = inner_->GetError();
            return -1;
        }
        if (udpSession_.IsValid()) {
            const std::string srcRelayHost = ExtractTargetHost(rawRecv.source_address);
            if (srcRelayHost != udpSession_.relayHost() ||
                rawRecv.source_address.port() != udpSession_.relayPort()) {
                err_ = EAGAIN;
                return -1;
            }
        }
        if (n == 0 && rawBuf.empty()) {
            return 0;
        }

        std::string srcIp;
        uint16_t srcPort = 0;
        const uint8_t* payloadPtr = nullptr;
        size_t payloadLen = 0;
        if (!VpnSocks5Transport::UnwrapUdpDatagram(
                rawBuf.data(), rawBuf.size(), srcIp, srcPort, payloadPtr, payloadLen)) {
            err_ = EPROTO;
            return -1;
        }

        buffer.payload.SetData(payloadPtr, payloadLen);
        buffer.source_address = webrtc::SocketAddress(srcIp, srcPort);
        buffer.arrival_time = rawRecv.arrival_time;
        buffer.ecn = rawRecv.ecn;
        err_ = 0;
        return static_cast<int>(payloadLen);
    }

    int Listen(int backlog) override {
        (void)backlog;
        err_ = EOPNOTSUPP;
        return -1;
    }

    webrtc::Socket* Accept(webrtc::SocketAddress* paddr) override {
        (void)paddr;
        err_ = EOPNOTSUPP;
        return nullptr;
    }

    int Close() override {
        udpSession_.Close();
        udpConnected_ = false;
        tcpState_ = TcpState::Closed;
        if (!inner_) {
            return 0;
        }
        return inner_->Close();
    }

    int GetError() const override {
        return err_;
    }

    void SetError(int error) override {
        err_ = error;
        if (inner_) {
            inner_->SetError(error);
        }
    }

    ConnState GetState() const override {
        if (!inner_) {
            return CS_CLOSED;
        }
        if (socketType_ == SOCK_DGRAM) {
            return udpConnected_ ? CS_CONNECTED : CS_CLOSED;
        }
        switch (tcpState_) {
            case TcpState::TcpConnecting:
            case TcpState::SendingGreeting:
            case TcpState::ReadingMethod:
            case TcpState::SendingAuth:
            case TcpState::ReadingAuth:
            case TcpState::SendingConnect:
            case TcpState::ReadingConnect:
                return CS_CONNECTING;
            case TcpState::Connected:
                return CS_CONNECTED;
            case TcpState::Idle:
            case TcpState::Failed:
            case TcpState::Closed:
            default:
                return CS_CLOSED;
        }
    }

    int GetOption(Option opt, int* value) override {
        if (!inner_) {
            err_ = ENETUNREACH;
            return -1;
        }
        int rc = inner_->GetOption(opt, value);
        if (rc < 0) {
            err_ = inner_->GetError();
        }
        return rc;
    }

    int SetOption(Option opt, int value) override {
        if (!inner_) {
            err_ = ENETUNREACH;
            return -1;
        }
        int rc = inner_->SetOption(opt, value);
        if (rc < 0) {
            err_ = inner_->GetError();
        }
        return rc;
    }

private:
    enum class TcpState {
        Idle,
        TcpConnecting,
        SendingGreeting,
        ReadingMethod,
        SendingAuth,
        ReadingAuth,
        SendingConnect,
        ReadingConnect,
        Connected,
        Failed,
        Closed,
    };

    bool IsFailClosedBlocked() const {
        if (!inner_) {
            return true;
        }
        int cfgErr = 0;
        return !VpnSocks5Transport::ValidateConfig(cfg_, cfgErr);
    }

    bool EnsureUdpAssociate() {
        if (udpSession_.IsValid()) {
            return true;
        }
        auto res = VpnSocks5Transport::OpenUdpAssociateSession(cfg_);
        if (!res.session.IsValid()) {
            err_ = res.errNo != 0 ? res.errNo : ECONNREFUSED;
            return false;
        }
        udpSession_ = std::move(res.session);
        return true;
    }

    void FailTcpHandshake(int error) {
        err_ = error != 0 ? error : ECONNREFUSED;
        tcpState_ = TcpState::Failed;
        if (inner_) {
            inner_->Close();
        }
        NotifyCloseEvent(this, err_);
    }

    void OnInnerConnect() {
        if (socketType_ != SOCK_STREAM) {
            return;
        }
        if (tcpState_ != TcpState::TcpConnecting) {
            return;
        }
        VpnSocks5Transport::BuildGreeting(hsSendBuf_);
        hsSendOffset_ = 0;
        tcpState_ = TcpState::SendingGreeting;
        PumpHandshakeWrite();
    }

    void OnInnerWrite() {
        if (socketType_ == SOCK_DGRAM) {
            NotifyWriteEvent(this);
            return;
        }
        if (tcpState_ == TcpState::SendingGreeting ||
            tcpState_ == TcpState::SendingAuth ||
            tcpState_ == TcpState::SendingConnect) {
            PumpHandshakeWrite();
            return;
        }
        if (tcpState_ == TcpState::Connected) {
            NotifyWriteEvent(this);
        }
    }

    void OnInnerRead() {
        if (socketType_ == SOCK_DGRAM) {
            NotifyReadEvent(this);
            return;
        }
        if (tcpState_ == TcpState::ReadingMethod ||
            tcpState_ == TcpState::ReadingAuth ||
            tcpState_ == TcpState::ReadingConnect) {
            PumpHandshakeRead();
            return;
        }
        if (tcpState_ == TcpState::Connected) {
            NotifyReadEvent(this);
        }
    }

    void OnInnerClose(int err) {
        if (socketType_ == SOCK_STREAM && tcpState_ != TcpState::Closed) {
            err_ = err;
            tcpState_ = TcpState::Closed;
        }
        NotifyCloseEvent(this, err);
    }

    void PumpHandshakeWrite() {
        while (hsSendOffset_ < hsSendBuf_.size()) {
            const uint8_t* ptr = hsSendBuf_.data() + hsSendOffset_;
            size_t rem = hsSendBuf_.size() - hsSendOffset_;
            int n = inner_->Send(ptr, rem);
            if (n > 0) {
                hsSendOffset_ += static_cast<size_t>(n);
                continue;
            }
            if (n < 0 && IsRetryErrno(inner_->GetError())) {
                return;
            }
            FailTcpHandshake(inner_->GetError());
            return;
        }

        hsSendBuf_.clear();
        hsSendOffset_ = 0;
        if (tcpState_ == TcpState::SendingGreeting) {
            tcpState_ = TcpState::ReadingMethod;
            PumpHandshakeRead();
        } else if (tcpState_ == TcpState::SendingAuth) {
            tcpState_ = TcpState::ReadingAuth;
            PumpHandshakeRead();
        } else if (tcpState_ == TcpState::SendingConnect) {
            tcpState_ = TcpState::ReadingConnect;
            PumpHandshakeRead();
        }
    }

    void PumpHandshakeRead() {
        uint8_t buf[1024];
        while (tcpState_ == TcpState::ReadingMethod ||
               tcpState_ == TcpState::ReadingAuth ||
               tcpState_ == TcpState::ReadingConnect) {
            int n = inner_->Recv(buf, sizeof(buf), nullptr);
            if (n > 0) {
                hsRecvBuf_.insert(hsRecvBuf_.end(), buf, buf + n);
                if (!AdvanceHandshakeRead()) {
                    return;
                }
                continue;
            }
            if (n == 0) {
                FailTcpHandshake(ECONNRESET);
                return;
            }
            int innerErr = inner_->GetError();
            if (IsRetryErrno(innerErr)) {
                return;
            }
            FailTcpHandshake(innerErr);
            return;
        }
    }

    bool AdvanceHandshakeRead() {
        if (tcpState_ == TcpState::ReadingMethod) {
            if (hsRecvBuf_.size() < 2) {
                return true;
            }
            uint8_t ver = hsRecvBuf_[0];
            uint8_t method = hsRecvBuf_[1];
            hsRecvBuf_.erase(hsRecvBuf_.begin(), hsRecvBuf_.begin() + 2);
            if (ver != 0x05 || method != 0x02) {
                FailTcpHandshake(EACCES);
                return false;
            }
            if (!VpnSocks5Transport::BuildUserPassAuth(cfg_.username, cfg_.password, hsSendBuf_)) {
                FailTcpHandshake(EINVAL);
                return false;
            }
            hsSendOffset_ = 0;
            tcpState_ = TcpState::SendingAuth;
            PumpHandshakeWrite();
            return false;
        }

        if (tcpState_ == TcpState::ReadingAuth) {
            if (hsRecvBuf_.size() < 2) {
                return true;
            }
            uint8_t ver = hsRecvBuf_[0];
            uint8_t status = hsRecvBuf_[1];
            hsRecvBuf_.erase(hsRecvBuf_.begin(), hsRecvBuf_.begin() + 2);
            if (ver != 0x01 || status != 0x00) {
                FailTcpHandshake(EACCES);
                return false;
            }
            if (!VpnSocks5Transport::BuildRequest(0x01, targetHost_, targetPort_, hsSendBuf_)) {
                FailTcpHandshake(EINVAL);
                return false;
            }
            hsSendOffset_ = 0;
            tcpState_ = TcpState::SendingConnect;
            PumpHandshakeWrite();
            return false;
        }

        if (tcpState_ == TcpState::ReadingConnect) {
            size_t consumed = 0;
            uint8_t rep = 0;
            std::string bndHost;
            uint16_t bndPort = 0;
            auto status = VpnSocks5Transport::ParseReply(
                hsRecvBuf_.data(), hsRecvBuf_.size(), consumed, rep, bndHost, bndPort);
            if (status == Socks5ParseStatus::NeedMoreData) {
                return true;
            }
            if (status == Socks5ParseStatus::ProtocolError) {
                FailTcpHandshake(EPROTO);
                return false;
            }
            if (rep != 0x00) {
                FailTcpHandshake(VpnSocks5Transport::Socks5ReplyToErrno(rep));
                return false;
            }
            hsRecvBuf_.erase(hsRecvBuf_.begin(),
                             hsRecvBuf_.begin() + static_cast<std::ptrdiff_t>(consumed));
            if (!hsRecvBuf_.empty()) {
                appReadBuf_.insert(appReadBuf_.end(), hsRecvBuf_.begin(), hsRecvBuf_.end());
                hsRecvBuf_.clear();
            }
            tcpState_ = TcpState::Connected;
            err_ = 0;
            NotifyConnectEvent(this);
            if (!appReadBuf_.empty()) {
                NotifyReadEvent(this);
            }
            return false;
        }

        return false;
    }

    std::unique_ptr<webrtc::Socket> inner_;
    Socks5Config cfg_;
    int socketType_;
    int proxyFamily_;
    int err_ = 0;
    webrtc::SocketAddress remoteAddr_;
    webrtc::SocketAddress virtualLocalAddr_;
    bool hasVirtualLocalAddr_ = false;

    // UDP ASSOCIATE state
    UdpAssociateSession udpSession_;
    bool udpConnected_ = false;

    // TCP CONNECT handshake state
    TcpState tcpState_ = TcpState::Idle;
    std::string targetHost_;
    uint16_t targetPort_ = 0;
    std::vector<uint8_t> hsSendBuf_;
    size_t hsSendOffset_ = 0;
    std::vector<uint8_t> hsRecvBuf_;
    std::vector<uint8_t> appReadBuf_;
};

class ProxiedStaticThreads final : public tgcalls::Threads {
public:
    ProxiedStaticThreads() {
        network_ = std::make_unique<webrtc::Thread>(
            std::make_unique<VpnSocks5SocketServer>(
                std::make_unique<webrtc::PhysicalSocketServer>()));
        network_->SetName("tgc-net", nullptr);
        network_->Start();

        media_ = webrtc::Thread::Create();
        media_->SetName("tgc-media", nullptr);
        media_->Start();
        media_->AllowInvokesToThread(network_.get());
    }

    ~ProxiedStaticThreads() override {
        if (media_) {
            media_->Stop();
        }
        if (network_) {
            network_->Stop();
        }
    }

    webrtc::Thread* getNetworkThread() override {
        return network_.get();
    }

    webrtc::Thread* getMediaThread() override {
        return media_.get();
    }

    webrtc::Thread* getWorkerThread() override {
        return network_.get();
    }

private:
    std::unique_ptr<webrtc::Thread> network_;
    std::unique_ptr<webrtc::Thread> media_;
};

} // namespace

VpnSocks5SocketServer::VpnSocks5SocketServer(std::unique_ptr<webrtc::SocketServer> underlying)
    : underlying_(std::move(underlying)) {}

VpnSocks5SocketServer::VpnSocks5SocketServer(std::unique_ptr<webrtc::SocketServer> underlying,
                                             Socks5Config overrideConfig)
    : underlying_(std::move(underlying)), overrideConfig_(std::move(overrideConfig)) {}

void VpnSocks5SocketServer::SetConfig(const Socks5Config& cfg) {
    std::lock_guard<std::mutex> lock(configMutex_);
    overrideConfig_ = cfg;
}

void VpnSocks5SocketServer::ClearConfigOverride() {
    std::lock_guard<std::mutex> lock(configMutex_);
    overrideConfig_.reset();
}

Socks5Config VpnSocks5SocketServer::CurrentConfig() const {
    std::lock_guard<std::mutex> lock(configMutex_);
    if (overrideConfig_.has_value()) {
        return *overrideConfig_;
    }
    return VpnSocks5Transport::GetGlobalConfig();
}

webrtc::Socket* VpnSocks5SocketServer::CreateSocket(int family, int type) {
    if (!underlying_) {
        return nullptr;
    }
    Socks5Config cfg = CurrentConfig();
    if (!cfg.bypassEnabled) {
        return underlying_->CreateSocket(family, type);
    }

    int cfgErr = 0;
    if (!VpnSocks5Transport::ValidateConfig(cfg, cfgErr)) {
        // Fail-closed: return a blocked wrapper with null inner socket, never a direct socket.
        return new VpnSocks5Socket(nullptr, cfg, type, AF_INET);
    }

    int proxyFamily = ProxyFamilyForHost(cfg.host);
    std::unique_ptr<webrtc::Socket> inner(underlying_->CreateSocket(proxyFamily, type));
    if (!inner) {
        return new VpnSocks5Socket(nullptr, cfg, type, proxyFamily);
    }
    return new VpnSocks5Socket(std::move(inner), std::move(cfg), type, proxyFamily);
}

void VpnSocks5SocketServer::SetMessageQueue(webrtc::Thread* queue) {
    if (underlying_) {
        underlying_->SetMessageQueue(queue);
    }
}

bool VpnSocks5SocketServer::Wait(webrtc::TimeDelta max_wait_duration, bool process_io) {
    if (!underlying_) {
        return false;
    }
    return underlying_->Wait(max_wait_duration, process_io);
}

void VpnSocks5SocketServer::WakeUp() {
    if (underlying_) {
        underlying_->WakeUp();
    }
}

bool VpnSocks5SocketServer::CanCreateSockets() const {
    return underlying_ ? underlying_->CanCreateSockets() : false;
}

void InstallProxiedStaticThreads() {
    static std::mutex installMutex;
    std::lock_guard<std::mutex> lock(installMutex);
    auto& slot = tgcalls::StaticThreads::getThreads();
    if (dynamic_cast<ProxiedStaticThreads*>(slot.get()) == nullptr) {
        slot = std::make_shared<ProxiedStaticThreads>();
    }
}

} // namespace tgvpn
