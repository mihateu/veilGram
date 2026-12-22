#include "VpnSocks5Transport.h"

#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <fcntl.h>
#include <mutex>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

namespace tgvpn {
namespace {

std::mutex g_configMutex;
Socks5Config g_config;

int SendFlags() {
#ifdef MSG_NOSIGNAL
    return MSG_NOSIGNAL;
#else
    return 0;
#endif
}

int RemainingTimeoutMs(std::chrono::steady_clock::time_point deadline) {
    auto now = std::chrono::steady_clock::now();
    if (now >= deadline) {
        return 0;
    }
    auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
    return ms > 0 ? static_cast<int>(ms) : 1;
}

bool WaitFd(int fd, short events, std::chrono::steady_clock::time_point deadline, int& outErr) {
    while (true) {
        int rem = RemainingTimeoutMs(deadline);
        if (rem <= 0) {
            outErr = ETIMEDOUT;
            return false;
        }
        pollfd pfd {fd, events, 0};
        int rc = ::poll(&pfd, 1, rem);
        if (rc < 0) {
            if (errno == EINTR) continue;
            outErr = errno;
            return false;
        }
        if (rc == 0) {
            outErr = ETIMEDOUT;
            return false;
        }
        if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            int soErr = 0;
            socklen_t len = sizeof(soErr);
            if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) == 0 && soErr != 0) {
                outErr = soErr;
            } else {
                outErr = ECONNREFUSED;
            }
            return false;
        }
        if (pfd.revents & events) {
            return true;
        }
    }
}

bool SendAllTimed(int fd,
                  const uint8_t* data,
                  size_t len,
                  std::chrono::steady_clock::time_point deadline,
                  int& outErr) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = ::send(fd, data + sent, len - sent, SendFlags());
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            if (!WaitFd(fd, POLLOUT, deadline, outErr)) {
                return false;
            }
            continue;
        }
        outErr = (n == 0) ? ECONNRESET : errno;
        return false;
    }
    return true;
}

bool RecvExactTimed(int fd,
                    uint8_t* dst,
                    size_t len,
                    std::chrono::steady_clock::time_point deadline,
                    int& outErr) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = ::recv(fd, dst + got, len - got, 0);
        if (n > 0) {
            got += static_cast<size_t>(n);
            continue;
        }
        if (n == 0) {
            outErr = ECONNRESET;
            return false;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            if (!WaitFd(fd, POLLIN, deadline, outErr)) {
                return false;
            }
            continue;
        }
        outErr = errno;
        return false;
    }
    return true;
}

int ConnectLoopbackTimed(const Socks5Config& cfg,
                         std::chrono::steady_clock::time_point deadline,
                         int& outErr) {
    sockaddr_storage ss {};
    socklen_t ssLen = 0;
    struct in_addr v4 {};
    struct in6_addr v6 {};

    if (::inet_pton(AF_INET, cfg.host.c_str(), &v4) == 1) {
        auto* sin = reinterpret_cast<sockaddr_in*>(&ss);
        sin->sin_family = AF_INET;
        sin->sin_addr = v4;
        sin->sin_port = htons(cfg.port);
        ssLen = sizeof(sockaddr_in);
    } else if (::inet_pton(AF_INET6, cfg.host.c_str(), &v6) == 1) {
        auto* sin6 = reinterpret_cast<sockaddr_in6*>(&ss);
        sin6->sin6_family = AF_INET6;
        sin6->sin6_addr = v6;
        sin6->sin6_port = htons(cfg.port);
        ssLen = sizeof(sockaddr_in6);
    } else {
        outErr = EINVAL;
        return -1;
    }

    int fd = ::socket(ss.ss_family, SOCK_STREAM, 0);
    if (fd < 0) {
        outErr = errno;
        return -1;
    }

#ifdef SO_NOSIGPIPE
    int nosig = 1;
    ::setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, sizeof(nosig));
#endif
    int nodelay = 1;
    ::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));

    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }

    int rc = ::connect(fd, reinterpret_cast<sockaddr*>(&ss), ssLen);
    if (rc != 0) {
        if (errno != EINPROGRESS) {
            outErr = errno;
            ::close(fd);
            return -1;
        }
        if (!WaitFd(fd, POLLOUT, deadline, outErr)) {
            ::close(fd);
            return -1;
        }
        int soErr = 0;
        socklen_t len = sizeof(soErr);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &soErr, &len) != 0 || soErr != 0) {
            outErr = soErr != 0 ? soErr : ECONNREFUSED;
            ::close(fd);
            return -1;
        }
    }

    return fd;
}

bool PerformMethodAndAuthTimed(int fd,
                               const Socks5Config& cfg,
                               std::chrono::steady_clock::time_point deadline,
                               int& outErr) {
    std::vector<uint8_t> greeting;
    VpnSocks5Transport::BuildGreeting(greeting);
    if (!SendAllTimed(fd, greeting.data(), greeting.size(), deadline, outErr)) {
        return false;
    }

    uint8_t methodSel[2] = {};
    if (!RecvExactTimed(fd, methodSel, sizeof(methodSel), deadline, outErr)) {
        return false;
    }
    if (methodSel[0] != 0x05 || methodSel[1] != 0x02) {
        outErr = EACCES;
        return false;
    }

    std::vector<uint8_t> authReq;
    if (!VpnSocks5Transport::BuildUserPassAuth(cfg.username, cfg.password, authReq)) {
        outErr = EINVAL;
        return false;
    }
    if (!SendAllTimed(fd, authReq.data(), authReq.size(), deadline, outErr)) {
        return false;
    }

    uint8_t authRep[2] = {};
    if (!RecvExactTimed(fd, authRep, sizeof(authRep), deadline, outErr)) {
        return false;
    }
    if (authRep[0] != 0x01 || authRep[1] != 0x00) {
        outErr = EACCES;
        return false;
    }
    return true;
}

bool ReadReplyTimed(int fd,
                    std::chrono::steady_clock::time_point deadline,
                    uint8_t& outRep,
                    std::string& outBndHost,
                    uint16_t& outBndPort,
                    int& outErr) {
    uint8_t hdr[4] = {};
    if (!RecvExactTimed(fd, hdr, sizeof(hdr), deadline, outErr)) {
        return false;
    }
    if (hdr[0] != 0x05) {
        outErr = EPROTO;
        return false;
    }

    std::vector<uint8_t> full(hdr, hdr + 4);
    uint8_t atyp = hdr[3];
    if (atyp == 0x01) {
        uint8_t tail[6] = {};
        if (!RecvExactTimed(fd, tail, sizeof(tail), deadline, outErr)) {
            return false;
        }
        full.insert(full.end(), tail, tail + sizeof(tail));
    } else if (atyp == 0x04) {
        uint8_t tail[18] = {};
        if (!RecvExactTimed(fd, tail, sizeof(tail), deadline, outErr)) {
            return false;
        }
        full.insert(full.end(), tail, tail + sizeof(tail));
    } else if (atyp == 0x03) {
        uint8_t dlen = 0;
        if (!RecvExactTimed(fd, &dlen, 1, deadline, outErr)) {
            return false;
        }
        full.push_back(dlen);
        std::vector<uint8_t> tail(static_cast<size_t>(dlen) + 2);
        if (!RecvExactTimed(fd, tail.data(), tail.size(), deadline, outErr)) {
            return false;
        }
        full.insert(full.end(), tail.begin(), tail.end());
    } else {
        outErr = EPROTO;
        return false;
    }

    size_t consumed = 0;
    if (VpnSocks5Transport::ParseReply(
            full.data(), full.size(), consumed, outRep, outBndHost, outBndPort) !=
        Socks5ParseStatus::Ok) {
        outErr = EPROTO;
        return false;
    }
    if (outRep != 0x00) {
        outErr = VpnSocks5Transport::Socks5ReplyToErrno(outRep);
        return false;
    }
    return true;
}

bool AppendAddress(const std::string& host, uint16_t port, std::vector<uint8_t>& out) {
    struct in_addr v4 {};
    struct in6_addr v6 {};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        out.push_back(0x01);
        const auto* bytes = reinterpret_cast<const uint8_t*>(&v4.s_addr);
        out.insert(out.end(), bytes, bytes + 4);
    } else if (::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
        out.push_back(0x04);
        out.insert(out.end(), v6.s6_addr, v6.s6_addr + 16);
    } else if (!host.empty() && host.size() <= 255) {
        out.push_back(0x03);
        out.push_back(static_cast<uint8_t>(host.size()));
        out.insert(out.end(), host.begin(), host.end());
    } else {
        return false;
    }
    out.push_back(static_cast<uint8_t>(port >> 8));
    out.push_back(static_cast<uint8_t>(port & 0xFF));
    return true;
}

bool DecodeAddress(const uint8_t* data,
                   size_t len,
                   size_t offset,
                   size_t& nextOffset,
                   std::string& outHost,
                   uint16_t& outPort,
                   bool& needMore) {
    needMore = false;
    if (offset >= len) {
        needMore = true;
        return false;
    }
    uint8_t atyp = data[offset++];
    if (atyp == 0x01) {
        if (len - offset < 6) {
            needMore = true;
            return false;
        }
        char buf[INET_ADDRSTRLEN] = {};
        if (!::inet_ntop(AF_INET, data + offset, buf, sizeof(buf))) {
            return false;
        }
        outHost = buf;
        offset += 4;
    } else if (atyp == 0x04) {
        if (len - offset < 18) {
            needMore = true;
            return false;
        }
        char buf[INET6_ADDRSTRLEN] = {};
        if (!::inet_ntop(AF_INET6, data + offset, buf, sizeof(buf))) {
            return false;
        }
        outHost = buf;
        offset += 16;
    } else if (atyp == 0x03) {
        if (offset >= len) {
            needMore = true;
            return false;
        }
        uint8_t dlen = data[offset++];
        if (len - offset < static_cast<size_t>(dlen) + 2) {
            needMore = true;
            return false;
        }
        outHost.assign(reinterpret_cast<const char*>(data + offset), dlen);
        offset += dlen;
    } else {
        return false;
    }

    outPort = static_cast<uint16_t>((data[offset] << 8) | data[offset + 1]);
    offset += 2;
    nextOffset = offset;
    return true;
}

} // namespace

UdpAssociateSession::UdpAssociateSession(int controlFd, std::string relayHost, uint16_t relayPort)
    : controlFd_(controlFd), relayHost_(std::move(relayHost)), relayPort_(relayPort) {}

UdpAssociateSession::~UdpAssociateSession() {
    Close();
}

UdpAssociateSession::UdpAssociateSession(UdpAssociateSession&& other) noexcept
    : controlFd_(other.controlFd_),
      relayHost_(std::move(other.relayHost_)),
      relayPort_(other.relayPort_) {
    other.controlFd_ = -1;
    other.relayPort_ = 0;
}

UdpAssociateSession& UdpAssociateSession::operator=(UdpAssociateSession&& other) noexcept {
    if (this != &other) {
        Close();
        controlFd_ = other.controlFd_;
        relayHost_ = std::move(other.relayHost_);
        relayPort_ = other.relayPort_;
        other.controlFd_ = -1;
        other.relayPort_ = 0;
    }
    return *this;
}

void UdpAssociateSession::Close() {
    if (controlFd_ >= 0) {
        ::close(controlFd_);
        controlFd_ = -1;
    }
    relayHost_.clear();
    relayPort_ = 0;
}

void VpnSocks5Transport::SetGlobalConfig(const Socks5Config& cfg) {
    std::lock_guard<std::mutex> lock(g_configMutex);
    g_config = cfg;
}

Socks5Config VpnSocks5Transport::GetGlobalConfig() {
    std::lock_guard<std::mutex> lock(g_configMutex);
    return g_config;
}

bool VpnSocks5Transport::IsLoopbackHost(const std::string& host) {
    if (host.empty()) {
        return false;
    }
    struct in_addr v4 {};
    if (::inet_pton(AF_INET, host.c_str(), &v4) == 1) {
        return (ntohl(v4.s_addr) & 0xFF000000u) == 0x7F000000u;
    }
    struct in6_addr v6 {};
    if (::inet_pton(AF_INET6, host.c_str(), &v6) == 1) {
        return IN6_IS_ADDR_LOOPBACK(&v6) != 0;
    }
    return false;
}

bool VpnSocks5Transport::ValidateConfig(const Socks5Config& cfg, int& outErrNo) {
    if (!cfg.bypassEnabled || cfg.failClosed || cfg.port == 0) {
        outErrNo = ENETUNREACH;
        return false;
    }
    if (!IsLoopbackHost(cfg.host)) {
        outErrNo = EACCES;
        return false;
    }
    if (cfg.username.size() > 255 || cfg.password.size() > 255) {
        outErrNo = EINVAL;
        return false;
    }
    outErrNo = 0;
    return true;
}

std::string VpnSocks5Transport::NormalizeRelayAddress(const std::string& bndAddr,
                                                      const std::string& cfgHost) {
    if (bndAddr.empty() || bndAddr == "0.0.0.0" || bndAddr == "::" || bndAddr == "::0") {
        return cfgHost;
    }
    struct in_addr v4 {};
    if (::inet_pton(AF_INET, bndAddr.c_str(), &v4) == 1 && v4.s_addr == 0) {
        return cfgHost;
    }
    struct in6_addr v6 {};
    if (::inet_pton(AF_INET6, bndAddr.c_str(), &v6) == 1 && IN6_IS_ADDR_UNSPECIFIED(&v6)) {
        return cfgHost;
    }
    return bndAddr;
}

int VpnSocks5Transport::Socks5ReplyToErrno(uint8_t rep) {
    switch (rep) {
        case 0x00:
            return 0;
        case 0x02:
            return EACCES;
        case 0x03:
            return ENETUNREACH;
        case 0x04:
            return EHOSTUNREACH;
        case 0x05:
            return ECONNREFUSED;
        case 0x06:
            return ETIMEDOUT;
        default:
            return ECONNREFUSED;
    }
}

void VpnSocks5Transport::BuildGreeting(std::vector<uint8_t>& out) {
    out = {0x05, 0x01, 0x02};
}

bool VpnSocks5Transport::BuildUserPassAuth(const std::string& username,
                                           const std::string& password,
                                           std::vector<uint8_t>& out) {
    if (username.size() > 255 || password.size() > 255) {
        return false;
    }
    out.clear();
    out.reserve(3 + username.size() + password.size());
    out.push_back(0x01);
    out.push_back(static_cast<uint8_t>(username.size()));
    out.insert(out.end(), username.begin(), username.end());
    out.push_back(static_cast<uint8_t>(password.size()));
    out.insert(out.end(), password.begin(), password.end());
    return true;
}

bool VpnSocks5Transport::BuildRequest(uint8_t cmd,
                                      const std::string& host,
                                      uint16_t port,
                                      std::vector<uint8_t>& out) {
    out.clear();
    out.push_back(0x05);
    out.push_back(cmd);
    out.push_back(0x00);
    if (!AppendAddress(host, port, out)) {
        out.clear();
        return false;
    }
    return true;
}

Socks5ParseStatus VpnSocks5Transport::ParseReply(const uint8_t* data,
                                                 size_t len,
                                                 size_t& consumed,
                                                 uint8_t& outRep,
                                                 std::string& outBndHost,
                                                 uint16_t& outBndPort) {
    consumed = 0;
    if (!data || len < 4) {
        return Socks5ParseStatus::NeedMoreData;
    }
    if (data[0] != 0x05 || data[2] != 0x00) {
        return Socks5ParseStatus::ProtocolError;
    }
    outRep = data[1];

    size_t nextOffset = 0;
    bool needMore = false;
    if (!DecodeAddress(data, len, 3, nextOffset, outBndHost, outBndPort, needMore)) {
        return needMore ? Socks5ParseStatus::NeedMoreData : Socks5ParseStatus::ProtocolError;
    }
    consumed = nextOffset;
    return Socks5ParseStatus::Ok;
}

bool VpnSocks5Transport::WrapUdpDatagram(const std::string& dstHost,
                                         uint16_t dstPort,
                                         const void* payload,
                                         size_t payloadLen,
                                         std::vector<uint8_t>& out) {
    if (payloadLen > 0 && payload == nullptr) {
        return false;
    }
    out.clear();
    out.reserve(10 + dstHost.size() + payloadLen);
    out.push_back(0x00);
    out.push_back(0x00);
    out.push_back(0x00); // FRAG = 0
    if (!AppendAddress(dstHost, dstPort, out)) {
        out.clear();
        return false;
    }
    if (payloadLen > 0) {
        const auto* bytes = static_cast<const uint8_t*>(payload);
        out.insert(out.end(), bytes, bytes + payloadLen);
    }
    return true;
}

bool VpnSocks5Transport::UnwrapUdpDatagram(const uint8_t* data,
                                           size_t len,
                                           std::string& outSrcHost,
                                           uint16_t& outSrcPort,
                                           const uint8_t*& outPayload,
                                           size_t& outPayloadLen) {
    if (!data || len < 4) {
        return false;
    }
    // RFC 1928 Section 7: RSV(2) + FRAG(1). Standalone datagrams require FRAG == 0.
    if (data[0] != 0x00 || data[1] != 0x00 || data[2] != 0x00) {
        return false;
    }
    size_t payloadOffset = 0;
    bool needMore = false;
    if (!DecodeAddress(data, len, 3, payloadOffset, outSrcHost, outSrcPort, needMore)) {
        return false;
    }
    outPayload = data + payloadOffset;
    outPayloadLen = len - payloadOffset;
    return true;
}

TcpConnectResult VpnSocks5Transport::OpenTcpConnect(const Socks5Config& cfg,
                                                    const std::string& targetHost,
                                                    uint16_t targetPort,
                                                    int timeoutMs) {
    TcpConnectResult result;
    if (!ValidateConfig(cfg, result.errNo)) {
        return result;
    }
    if (targetHost.empty() || targetPort == 0) {
        result.errNo = EINVAL;
        return result;
    }

    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(timeoutMs > 0 ? timeoutMs : 5000);
    int fd = ConnectLoopbackTimed(cfg, deadline, result.errNo);
    if (fd < 0) {
        return result;
    }

    if (!PerformMethodAndAuthTimed(fd, cfg, deadline, result.errNo)) {
        ::close(fd);
        return result;
    }

    std::vector<uint8_t> req;
    if (!BuildRequest(0x01, targetHost, targetPort, req)) {
        result.errNo = EINVAL;
        ::close(fd);
        return result;
    }
    if (!SendAllTimed(fd, req.data(), req.size(), deadline, result.errNo)) {
        ::close(fd);
        return result;
    }

    uint8_t rep = 0;
    std::string bndHost;
    uint16_t bndPort = 0;
    if (!ReadReplyTimed(fd, deadline, rep, bndHost, bndPort, result.errNo)) {
        ::close(fd);
        return result;
    }

    int flags = ::fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        ::fcntl(fd, F_SETFL, flags & ~O_NONBLOCK);
    }

    result.fd = fd;
    result.errNo = 0;
    return result;
}

UdpAssociateResult VpnSocks5Transport::OpenUdpAssociateSession(const Socks5Config& cfg,
                                                               int timeoutMs) {
    UdpAssociateResult result;
    if (!ValidateConfig(cfg, result.errNo)) {
        return result;
    }

    auto deadline = std::chrono::steady_clock::now() +
                    std::chrono::milliseconds(timeoutMs > 0 ? timeoutMs : 5000);
    int fd = ConnectLoopbackTimed(cfg, deadline, result.errNo);
    if (fd < 0) {
        return result;
    }

    if (!PerformMethodAndAuthTimed(fd, cfg, deadline, result.errNo)) {
        ::close(fd);
        return result;
    }

    // Standard RFC 1928 UDP ASSOCIATE: DST.ADDR = 0.0.0.0, DST.PORT = 0
    std::vector<uint8_t> req;
    if (!BuildRequest(0x03, "0.0.0.0", 0, req)) {
        result.errNo = EINVAL;
        ::close(fd);
        return result;
    }
    if (!SendAllTimed(fd, req.data(), req.size(), deadline, result.errNo)) {
        ::close(fd);
        return result;
    }

    uint8_t rep = 0;
    std::string bndHost;
    uint16_t bndPort = 0;
    if (!ReadReplyTimed(fd, deadline, rep, bndHost, bndPort, result.errNo)) {
        ::close(fd);
        return result;
    }

    if (bndPort == 0) {
        result.errNo = EADDRNOTAVAIL;
        ::close(fd);
        return result;
    }

    std::string relayHost = NormalizeRelayAddress(bndHost, cfg.host);
    if (!IsLoopbackHost(relayHost)) {
        result.errNo = EACCES;
        ::close(fd);
        return result;
    }
    result.session = UdpAssociateSession(fd, std::move(relayHost), bndPort);
    result.errNo = 0;
    return result;
}

} // namespace tgvpn
