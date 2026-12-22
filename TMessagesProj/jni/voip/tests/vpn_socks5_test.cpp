#include "TestRunner.h"
#include "VpnSocks5SocketServer.h"
#include "VpnSocks5Transport.h"

#include "rtc_base/buffer.h"
#include "rtc_base/socket.h"
#include "rtc_base/socket_address.h"
#include "rtc_base/socket_server.h"
#include "tgcalls/StaticThreads.h"

#include <arpa/inet.h>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <netinet/in.h>
#include <poll.h>
#include <string>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>
#include <vector>

namespace {

enum class BindReplyMode {
    ZeroIpv4,
    ZeroIpv6,
    LoopbackIpv4,
    NonLoopbackIpv4,
};

bool RecvExact(int fd, uint8_t* dst, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = ::recv(fd, dst + got, len - got, 0);
        if (n <= 0) {
            return false;
        }
        got += static_cast<size_t>(n);
    }
    return true;
}

bool SendAll(int fd, const uint8_t* src, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = ::send(fd, src + sent, len - sent, MSG_NOSIGNAL);
        if (n <= 0) {
            return false;
        }
        sent += static_cast<size_t>(n);
    }
    return true;
}

class MockSocks5Server {
public:
    MockSocks5Server(std::string expectedUser, std::string expectedPass, BindReplyMode mode)
        : expectedUser_(std::move(expectedUser)),
          expectedPass_(std::move(expectedPass)),
          mode_(mode) {}

    ~MockSocks5Server() {
        Stop();
    }

    bool Start() {
        listenFd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listenFd_ < 0) return false;
        int opt = 1;
        ::setsockopt(listenFd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

        sockaddr_in addr {};
        addr.sin_family = AF_INET;
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addr.sin_port = 0;
        if (::bind(listenFd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
            ::close(listenFd_);
            listenFd_ = -1;
            return false;
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(listenFd_, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            ::close(listenFd_);
            listenFd_ = -1;
            return false;
        }
        port_ = ntohs(addr.sin_port);
        if (::listen(listenFd_, 16) != 0) {
            ::close(listenFd_);
            listenFd_ = -1;
            return false;
        }

        running_ = true;
        acceptThread_ = std::thread([this]() { AcceptLoop(); });
        return true;
    }

    void Stop() {
        running_ = false;
        if (listenFd_ >= 0) {
            ::shutdown(listenFd_, SHUT_RDWR);
            ::close(listenFd_);
            listenFd_ = -1;
        }
        if (acceptThread_.joinable()) {
            acceptThread_.join();
        }
        for (auto& t : clientThreads_) {
            if (t.joinable()) {
                t.join();
            }
        }
        clientThreads_.clear();
    }

    uint16_t port() const { return port_; }
    uint16_t lastRelayPort() const {
        std::lock_guard<std::mutex> lock(mu_);
        return lastRelayPort_;
    }
    uint8_t lastAtyp() const {
        std::lock_guard<std::mutex> lock(mu_);
        return lastAtyp_;
    }
    std::string lastTargetHost() const {
        std::lock_guard<std::mutex> lock(mu_);
        return lastTargetHost_;
    }
    uint16_t lastTargetPort() const {
        std::lock_guard<std::mutex> lock(mu_);
        return lastTargetPort_;
    }
    std::string lastUdpDstHost() const {
        std::lock_guard<std::mutex> lock(mu_);
        return lastUdpDstHost_;
    }
    uint16_t lastUdpDstPort() const {
        std::lock_guard<std::mutex> lock(mu_);
        return lastUdpDstPort_;
    }

private:
    void AcceptLoop() {
        while (running_) {
            pollfd pfd {listenFd_, POLLIN, 0};
            int rc = ::poll(&pfd, 1, 50);
            if (rc <= 0) continue;
            int clientFd = ::accept(listenFd_, nullptr, nullptr);
            if (clientFd < 0) continue;
            clientThreads_.emplace_back([this, clientFd]() { HandleClient(clientFd); });
        }
    }

    void HandleClient(int fd) {
        uint8_t hdr[2];
        if (!RecvExact(fd, hdr, 2) || hdr[0] != 0x05) {
            ::close(fd);
            return;
        }
        uint8_t nMethods = hdr[1];
        std::vector<uint8_t> methods(nMethods);
        if (nMethods > 0 && !RecvExact(fd, methods.data(), nMethods)) {
            ::close(fd);
            return;
        }
        bool hasUserPass = false;
        for (uint8_t m : methods) {
            if (m == 0x02) hasUserPass = true;
        }
        if (!hasUserPass) {
            uint8_t rej[2] = {0x05, 0xFF};
            SendAll(fd, rej, 2);
            ::close(fd);
            return;
        }
        uint8_t sel[2] = {0x05, 0x02};
        if (!SendAll(fd, sel, 2)) {
            ::close(fd);
            return;
        }

        // RFC 1929 auth
        uint8_t authHdr[2];
        if (!RecvExact(fd, authHdr, 2) || authHdr[0] != 0x01) {
            ::close(fd);
            return;
        }
        std::string user(authHdr[1], '\0');
        if (authHdr[1] > 0 && !RecvExact(fd, reinterpret_cast<uint8_t*>(&user[0]), authHdr[1])) {
            ::close(fd);
            return;
        }
        uint8_t pLen = 0;
        if (!RecvExact(fd, &pLen, 1)) {
            ::close(fd);
            return;
        }
        std::string pass(pLen, '\0');
        if (pLen > 0 && !RecvExact(fd, reinterpret_cast<uint8_t*>(&pass[0]), pLen)) {
            ::close(fd);
            return;
        }
        if (user != expectedUser_ || pass != expectedPass_) {
            uint8_t fail[2] = {0x01, 0x01};
            SendAll(fd, fail, 2);
            ::close(fd);
            return;
        }
        uint8_t ok[2] = {0x01, 0x00};
        if (!SendAll(fd, ok, 2)) {
            ::close(fd);
            return;
        }

        // RFC 1928 request
        uint8_t req[4];
        if (!RecvExact(fd, req, 4) || req[0] != 0x05) {
            ::close(fd);
            return;
        }
        uint8_t cmd = req[1];
        uint8_t atyp = req[3];
        std::string targetHost;
        if (atyp == 0x01) {
            uint8_t ip4[4];
            if (!RecvExact(fd, ip4, 4)) { ::close(fd); return; }
            char buf[INET_ADDRSTRLEN] = {};
            ::inet_ntop(AF_INET, ip4, buf, sizeof(buf));
            targetHost = buf;
        } else if (atyp == 0x04) {
            uint8_t ip6[16];
            if (!RecvExact(fd, ip6, 16)) { ::close(fd); return; }
            char buf[INET6_ADDRSTRLEN] = {};
            ::inet_ntop(AF_INET6, ip6, buf, sizeof(buf));
            targetHost = buf;
        } else if (atyp == 0x03) {
            uint8_t dlen = 0;
            if (!RecvExact(fd, &dlen, 1)) { ::close(fd); return; }
            targetHost.assign(dlen, '\0');
            if (dlen > 0 && !RecvExact(fd, reinterpret_cast<uint8_t*>(&targetHost[0]), dlen)) {
                ::close(fd);
                return;
            }
        } else {
            ::close(fd);
            return;
        }
        uint8_t portBytes[2];
        if (!RecvExact(fd, portBytes, 2)) {
            ::close(fd);
            return;
        }
        uint16_t targetPort = static_cast<uint16_t>((portBytes[0] << 8) | portBytes[1]);

        {
            std::lock_guard<std::mutex> lock(mu_);
            lastAtyp_ = atyp;
            lastTargetHost_ = targetHost;
            lastTargetPort_ = targetPort;
        }

        if (cmd == 0x01) {
            // CONNECT: reply 127.0.0.1:port and echo TCP bytes
            uint8_t reply[10] = {0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1,
                                 static_cast<uint8_t>(port_ >> 8),
                                 static_cast<uint8_t>(port_ & 0xFF)};
            if (!SendAll(fd, reply, sizeof(reply))) {
                ::close(fd);
                return;
            }
            uint8_t buf[4096];
            while (running_) {
                pollfd pfd {fd, POLLIN, 0};
                int rc = ::poll(&pfd, 1, 50);
                if (rc <= 0) continue;
                ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
                if (n <= 0) break;
                if (!SendAll(fd, buf, static_cast<size_t>(n))) break;
            }
            ::close(fd);
            return;
        }

        if (cmd == 0x03) {
            // UDP ASSOCIATE
            int udpFd = ::socket(AF_INET, SOCK_DGRAM, 0);
            if (udpFd < 0) {
                ::close(fd);
                return;
            }
            sockaddr_in uaddr {};
            uaddr.sin_family = AF_INET;
            uaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            uaddr.sin_port = 0;
            if (::bind(udpFd, reinterpret_cast<sockaddr*>(&uaddr), sizeof(uaddr)) != 0) {
                ::close(udpFd);
                ::close(fd);
                return;
            }
            socklen_t ulen = sizeof(uaddr);
            ::getsockname(udpFd, reinterpret_cast<sockaddr*>(&uaddr), &ulen);
            uint16_t relayPort = ntohs(uaddr.sin_port);
            {
                std::lock_guard<std::mutex> lock(mu_);
                lastRelayPort_ = relayPort;
            }

            std::vector<uint8_t> reply;
            if (mode_ == BindReplyMode::ZeroIpv6) {
                reply = {0x05, 0x00, 0x00, 0x04};
                reply.insert(reply.end(), 16, 0x00);
            } else {
                reply = {0x05, 0x00, 0x00, 0x01};
                if (mode_ == BindReplyMode::ZeroIpv4) {
                    reply.insert(reply.end(), {0, 0, 0, 0});
                } else if (mode_ == BindReplyMode::NonLoopbackIpv4) {
                    reply.insert(reply.end(), {192, 168, 1, 50});
                } else {
                    reply.insert(reply.end(), {127, 0, 0, 1});
                }
            }
            reply.push_back(static_cast<uint8_t>(relayPort >> 8));
            reply.push_back(static_cast<uint8_t>(relayPort & 0xFF));

            if (!SendAll(fd, reply.data(), reply.size())) {
                ::close(udpFd);
                ::close(fd);
                return;
            }

            // Relay loop until TCP control socket closes or server stops
            while (running_) {
                pollfd pfds[2] = {
                    {fd, POLLIN, 0},
                    {udpFd, POLLIN, 0},
                };
                int rc = ::poll(pfds, 2, 50);
                if (rc <= 0) continue;
                if (pfds[0].revents & (POLLIN | POLLHUP | POLLERR)) {
                    uint8_t tmp;
                    if (::recv(fd, &tmp, 1, 0) <= 0) {
                        break;
                    }
                }
                if (pfds[1].revents & POLLIN) {
                    uint8_t pkt[65536];
                    sockaddr_in peer {};
                    socklen_t plen = sizeof(peer);
                    ssize_t n = ::recvfrom(udpFd, pkt, sizeof(pkt), 0,
                                           reinterpret_cast<sockaddr*>(&peer), &plen);
                    if (n > 0) {
                        std::string dstHost;
                        uint16_t dstPort = 0;
                        const uint8_t* payload = nullptr;
                        size_t payloadLen = 0;
                        if (tgvpn::VpnSocks5Transport::UnwrapUdpDatagram(
                                pkt, static_cast<size_t>(n), dstHost, dstPort, payload, payloadLen)) {
                            {
                                std::lock_guard<std::mutex> lock(mu_);
                                lastUdpDstHost_ = dstHost;
                                lastUdpDstPort_ = dstPort;
                            }
                            std::vector<uint8_t> echoPkt;
                            if (tgvpn::VpnSocks5Transport::WrapUdpDatagram(
                                    dstHost, dstPort, payload, payloadLen, echoPkt)) {
                                ::sendto(udpFd, echoPkt.data(), echoPkt.size(), 0,
                                         reinterpret_cast<sockaddr*>(&peer), plen);
                            }
                        }
                    }
                }
            }
            ::close(udpFd);
            ::close(fd);
            return;
        }

        ::close(fd);
    }

    std::string expectedUser_;
    std::string expectedPass_;
    BindReplyMode mode_;
    int listenFd_ = -1;
    uint16_t port_ = 0;
    volatile bool running_ = false;
    std::thread acceptThread_;
    std::vector<std::thread> clientThreads_;

    mutable std::mutex mu_;
    uint16_t lastRelayPort_ = 0;
    uint8_t lastAtyp_ = 0;
    std::string lastTargetHost_;
    uint16_t lastTargetPort_ = 0;
    std::string lastUdpDstHost_;
    uint16_t lastUdpDstPort_ = 0;
};

} // namespace

TEST(AuthSuccessAndConnectIPv4) {
    MockSocks5Server server("tguser", "tgpass", BindReplyMode::ZeroIpv4);
    EXPECT_TRUE(server.Start());

    tgvpn::Socks5Config cfg;
    cfg.bypassEnabled = true;
    cfg.failClosed = false;
    cfg.host = "127.0.0.1";
    cfg.port = server.port();
    cfg.username = "tguser";
    cfg.password = "tgpass";

    auto res = tgvpn::VpnSocks5Transport::OpenTcpConnect(cfg, "198.51.100.42", 443, 3000);
    EXPECT_TRUE(res.fd >= 0);
    EXPECT_EQ(0, res.errNo);
    EXPECT_EQ(uint8_t{0x01}, server.lastAtyp());
    EXPECT_EQ(std::string("198.51.100.42"), server.lastTargetHost());
    EXPECT_EQ(uint16_t{443}, server.lastTargetPort());

    const std::string ping = "HELLO_MTPROTO_TCP";
    EXPECT_TRUE(SendAll(res.fd, reinterpret_cast<const uint8_t*>(ping.data()), ping.size()));
    std::string pong(ping.size(), '\0');
    EXPECT_TRUE(RecvExact(res.fd, reinterpret_cast<uint8_t*>(&pong[0]), pong.size()));
    EXPECT_EQ(ping, pong);

    ::close(res.fd);
    server.Stop();
}

TEST(AuthWrongPasswordRejected) {
    MockSocks5Server server("tguser", "correct-pass", BindReplyMode::ZeroIpv4);
    EXPECT_TRUE(server.Start());

    tgvpn::Socks5Config cfg;
    cfg.bypassEnabled = true;
    cfg.failClosed = false;
    cfg.host = "127.0.0.1";
    cfg.port = server.port();
    cfg.username = "tguser";
    cfg.password = "wrong-pass";

    auto tcpRes = tgvpn::VpnSocks5Transport::OpenTcpConnect(cfg, "198.51.100.42", 443, 3000);
    EXPECT_TRUE(tcpRes.fd < 0);
    EXPECT_TRUE(tcpRes.errNo != 0);

    auto udpRes = tgvpn::VpnSocks5Transport::OpenUdpAssociateSession(cfg, 3000);
    EXPECT_FALSE(udpRes.session.IsValid());
    EXPECT_TRUE(udpRes.errNo != 0);

    server.Stop();
}

TEST(ConnectIPv6Target) {
    MockSocks5Server server("u1", "p1", BindReplyMode::ZeroIpv4);
    EXPECT_TRUE(server.Start());

    tgvpn::Socks5Config cfg;
    cfg.bypassEnabled = true;
    cfg.failClosed = false;
    cfg.host = "127.0.0.1";
    cfg.port = server.port();
    cfg.username = "u1";
    cfg.password = "p1";

    auto res = tgvpn::VpnSocks5Transport::OpenTcpConnect(cfg, "2001:db8::1", 8443, 3000);
    EXPECT_TRUE(res.fd >= 0);
    EXPECT_EQ(uint8_t{0x04}, server.lastAtyp());
    EXPECT_EQ(std::string("2001:db8::1"), server.lastTargetHost());
    EXPECT_EQ(uint16_t{8443}, server.lastTargetPort());

    const std::string msg = "IPV6_PAYLOAD";
    EXPECT_TRUE(SendAll(res.fd, reinterpret_cast<const uint8_t*>(msg.data()), msg.size()));
    std::string reply(msg.size(), '\0');
    EXPECT_TRUE(RecvExact(res.fd, reinterpret_cast<uint8_t*>(&reply[0]), reply.size()));
    EXPECT_EQ(msg, reply);

    ::close(res.fd);
    server.Stop();
}

TEST(UdpAssociateZeroBindAddrRewriteIPv4AndIPv6) {
    for (BindReplyMode mode : {BindReplyMode::ZeroIpv4, BindReplyMode::ZeroIpv6}) {
        MockSocks5Server server("u_udp", "p_udp", mode);
        EXPECT_TRUE(server.Start());

        tgvpn::Socks5Config cfg;
        cfg.bypassEnabled = true;
        cfg.failClosed = false;
        cfg.host = "127.0.0.1";
        cfg.port = server.port();
        cfg.username = "u_udp";
        cfg.password = "p_udp";

        auto assoc = tgvpn::VpnSocks5Transport::OpenUdpAssociateSession(cfg, 3000);
        EXPECT_TRUE(assoc.session.IsValid());
        EXPECT_EQ(0, assoc.errNo);
        EXPECT_EQ(std::string("127.0.0.1"), assoc.session.relayHost());
        EXPECT_TRUE(assoc.session.relayPort() > 0);
        EXPECT_EQ(server.lastRelayPort(), assoc.session.relayPort());

        int clientUdp = ::socket(AF_INET, SOCK_DGRAM, 0);
        EXPECT_TRUE(clientUdp >= 0);

        const std::vector<uint8_t> rtp = {0x80, 0x6F, 0x00, 0x01, 0xDE, 0xAD, 0xBE, 0xEF};
        std::vector<uint8_t> wrapped;
        EXPECT_TRUE(tgvpn::VpnSocks5Transport::WrapUdpDatagram(
            "203.0.113.10", 1400, rtp.data(), rtp.size(), wrapped));

        sockaddr_in relayAddr {};
        relayAddr.sin_family = AF_INET;
        ::inet_pton(AF_INET, assoc.session.relayHost().c_str(), &relayAddr.sin_addr);
        relayAddr.sin_port = htons(assoc.session.relayPort());

        ssize_t sent = ::sendto(clientUdp, wrapped.data(), wrapped.size(), 0,
                                reinterpret_cast<sockaddr*>(&relayAddr), sizeof(relayAddr));
        EXPECT_EQ(static_cast<ssize_t>(wrapped.size()), sent);

        pollfd pfd {clientUdp, POLLIN, 0};
        EXPECT_EQ(1, ::poll(&pfd, 1, 2000));

        uint8_t recvBuf[1024];
        ssize_t recvd = ::recvfrom(clientUdp, recvBuf, sizeof(recvBuf), 0, nullptr, nullptr);
        EXPECT_TRUE(recvd > static_cast<ssize_t>(rtp.size()));

        std::string srcHost;
        uint16_t srcPort = 0;
        const uint8_t* payload = nullptr;
        size_t payloadLen = 0;
        EXPECT_TRUE(tgvpn::VpnSocks5Transport::UnwrapUdpDatagram(
            recvBuf, static_cast<size_t>(recvd), srcHost, srcPort, payload, payloadLen));
        EXPECT_EQ(std::string("203.0.113.10"), srcHost);
        EXPECT_EQ(uint16_t{1400}, srcPort);
        EXPECT_EQ(rtp.size(), payloadLen);
        EXPECT_TRUE(std::memcmp(rtp.data(), payload, payloadLen) == 0);

        ::close(clientUdp);
        assoc.session.Close();
        server.Stop();
    }
}

TEST(UdpDatagramCodecRejectsMalformedAndFragmented) {
    // Truncated packet
    uint8_t shortPkt[4] = {0, 0, 0, 1};
    std::string h;
    uint16_t p = 0;
    const uint8_t* ptr = nullptr;
    size_t plen = 0;
    EXPECT_FALSE(tgvpn::VpnSocks5Transport::UnwrapUdpDatagram(shortPkt, sizeof(shortPkt), h, p, ptr, plen));

    // Non-zero FRAG (RFC 1928 requires FRAG == 0 for standalone UDP datagrams)
    std::vector<uint8_t> fragPkt = {0x00, 0x00, 0x01, 0x01, 127, 0, 0, 1, 0x04, 0xD2, 'A'};
    EXPECT_FALSE(tgvpn::VpnSocks5Transport::UnwrapUdpDatagram(fragPkt.data(), fragPkt.size(), h, p, ptr, plen));

    // Domain ATYP=0x03 roundtrip
    std::vector<uint8_t> wrappedDomain;
    const char* msg = "RTP";
    EXPECT_TRUE(tgvpn::VpnSocks5Transport::WrapUdpDatagram("stun.example.org", 3478, msg, 3, wrappedDomain));
    EXPECT_TRUE(tgvpn::VpnSocks5Transport::UnwrapUdpDatagram(
        wrappedDomain.data(), wrappedDomain.size(), h, p, ptr, plen));
    EXPECT_EQ(std::string("stun.example.org"), h);
    EXPECT_EQ(uint16_t{3478}, p);
    EXPECT_EQ(size_t{3}, plen);
    EXPECT_TRUE(std::memcmp(msg, ptr, 3) == 0);
}

TEST(FailClosedRefusesDirectSockets) {
    // Task 7 fail-closed sentinel: bypassEnabled=true, failClosed=true, port=9 (or 0)
    tgvpn::Socks5Config cfg;
    cfg.bypassEnabled = true;
    cfg.failClosed = true;
    cfg.host = "127.0.0.1";
    cfg.port = 9;

    auto tcpDiscard = tgvpn::VpnSocks5Transport::OpenTcpConnect(cfg, "127.0.0.1", 80, 500);
    EXPECT_TRUE(tcpDiscard.fd < 0);
    EXPECT_EQ(ENETUNREACH, tcpDiscard.errNo);

    auto udpDiscard = tgvpn::VpnSocks5Transport::OpenUdpAssociateSession(cfg, 500);
    EXPECT_FALSE(udpDiscard.session.IsValid());
    EXPECT_EQ(ENETUNREACH, udpDiscard.errNo);

    cfg.failClosed = false;
    cfg.port = 0; // Unconfigured proxy port also fails closed

    auto tcpRes = tgvpn::VpnSocks5Transport::OpenTcpConnect(cfg, "127.0.0.1", 80, 500);
    EXPECT_TRUE(tcpRes.fd < 0);
    EXPECT_TRUE(tcpRes.errNo == ENETUNREACH || tcpRes.errNo == ECONNREFUSED);

    auto udpRes = tgvpn::VpnSocks5Transport::OpenUdpAssociateSession(cfg, 500);
    EXPECT_FALSE(udpRes.session.IsValid());
    EXPECT_TRUE(udpRes.errNo == ENETUNREACH || udpRes.errNo == ECONNREFUSED);

    // Non-loopback proxy host MUST be rejected (loopback isolation)
    cfg.port = 10808;
    cfg.host = "8.8.8.8";
    auto nonLoopback = tgvpn::VpnSocks5Transport::OpenTcpConnect(cfg, "198.51.100.1", 443, 500);
    EXPECT_TRUE(nonLoopback.fd < 0);
    EXPECT_TRUE(nonLoopback.errNo != 0);

    // SocketServer fail-closed check (failClosed=true, port=9)
    cfg.host = "127.0.0.1";
    cfg.failClosed = true;
    cfg.port = 9;
    tgvpn::VpnSocks5SocketServer ss(webrtc::SocketServer::CreateDefault(), cfg);
    std::unique_ptr<webrtc::Socket> sock(ss.CreateSocket(AF_INET, SOCK_DGRAM));
    EXPECT_TRUE(sock != nullptr);
    const uint8_t rtp[4] = {1, 2, 3, 4};
    int sent = sock->SendTo(rtp, sizeof(rtp), webrtc::SocketAddress("198.51.100.1", 1234));
    EXPECT_EQ(-1, sent);
    EXPECT_EQ(ENETUNREACH, sock->GetError());

    std::unique_ptr<webrtc::Socket> tcpSock(ss.CreateSocket(AF_INET, SOCK_STREAM));
    EXPECT_TRUE(tcpSock != nullptr);
    EXPECT_EQ(-1, tcpSock->Connect(webrtc::SocketAddress("198.51.100.1", 443)));
    EXPECT_EQ(ENETUNREACH, tcpSock->GetError());
}

TEST(SocketServerBypassDisabledDelegatesDirectly) {
    tgvpn::Socks5Config cfg;
    cfg.bypassEnabled = false;
    cfg.failClosed = true;
    cfg.port = 0;

    tgvpn::VpnSocks5SocketServer ss(webrtc::SocketServer::CreateDefault(), cfg);
    std::unique_ptr<webrtc::Socket> rx(ss.CreateSocket(AF_INET, SOCK_DGRAM));
    std::unique_ptr<webrtc::Socket> tx(ss.CreateSocket(AF_INET, SOCK_DGRAM));
    EXPECT_EQ(0, rx->Bind(webrtc::SocketAddress("127.0.0.1", 0)));
    webrtc::SocketAddress rxAddr = rx->GetLocalAddress();
    EXPECT_TRUE(rxAddr.port() > 0);

    const char* payload = "DIRECT_OK";
    EXPECT_EQ(9, tx->SendTo(payload, 9, rxAddr));

    webrtc::Buffer buf;
    webrtc::Socket::ReceiveBuffer recvBuf(buf);
    int n = -1;
    for (int i = 0; i < 20 && n < 0; ++i) {
        ss.Wait(webrtc::TimeDelta::Millis(20), true);
        n = rx->RecvFrom(recvBuf);
    }
    EXPECT_EQ(9, n);
    EXPECT_EQ(size_t{9}, buf.size());
    EXPECT_TRUE(std::memcmp(payload, buf.data(), 9) == 0);
}

TEST(SocketServerProxiedTcpConnectAndStream) {
    MockSocks5Server server("voip", "secret", BindReplyMode::ZeroIpv4);
    EXPECT_TRUE(server.Start());

    tgvpn::Socks5Config cfg;
    cfg.bypassEnabled = true;
    cfg.failClosed = false;
    cfg.host = "127.0.0.1";
    cfg.port = server.port();
    cfg.username = "voip";
    cfg.password = "secret";

    tgvpn::VpnSocks5SocketServer ss(webrtc::SocketServer::CreateDefault(), cfg);
    std::unique_ptr<webrtc::Socket> sock(ss.CreateSocket(AF_INET, SOCK_STREAM));
    EXPECT_TRUE(sock != nullptr);

    bool connected = false;
    bool readable = false;
    sock->SubscribeConnectEvent(sock.get(), [&](webrtc::Socket*) { connected = true; });
    sock->SubscribeReadEvent(sock.get(), [&](webrtc::Socket*) { readable = true; });

    EXPECT_EQ(0, sock->Connect(webrtc::SocketAddress("198.51.100.77", 5222)));
    for (int i = 0; i < 100 && !connected; ++i) {
        ss.Wait(webrtc::TimeDelta::Millis(20), true);
    }
    EXPECT_TRUE(connected);
    EXPECT_EQ(webrtc::Socket::CS_CONNECTED, sock->GetState());
    EXPECT_EQ(std::string("198.51.100.77"), server.lastTargetHost());
    EXPECT_EQ(uint16_t{5222}, server.lastTargetPort());

    const char* msg = "TURN_TCP_DATA";
    EXPECT_EQ(13, sock->Send(msg, 13));

    std::string got;
    char tmp[64];
    for (int i = 0; i < 100 && got.size() < 13; ++i) {
        ss.Wait(webrtc::TimeDelta::Millis(20), true);
        int n = sock->Recv(tmp, sizeof(tmp), nullptr);
        if (n > 0) {
            got.append(tmp, static_cast<size_t>(n));
        }
    }
    EXPECT_EQ(std::string("TURN_TCP_DATA"), got);

    sock->Close();
    server.Stop();
}

TEST(SocketServerProxiedUdpSendToAndRecvFrom) {
    MockSocks5Server server("voip_u", "voip_p", BindReplyMode::ZeroIpv4);
    EXPECT_TRUE(server.Start());

    tgvpn::Socks5Config cfg;
    cfg.bypassEnabled = true;
    cfg.failClosed = false;
    cfg.host = "127.0.0.1";
    cfg.port = server.port();
    cfg.username = "voip_u";
    cfg.password = "voip_p";

    tgvpn::VpnSocks5SocketServer ss(webrtc::SocketServer::CreateDefault(), cfg);
    // Request AF_INET6 socket; proxy is 127.0.0.1 IPv4 so wrapper must handle relay cleanly
    std::unique_ptr<webrtc::Socket> sock(ss.CreateSocket(AF_INET6, SOCK_DGRAM));
    EXPECT_TRUE(sock != nullptr);
    EXPECT_EQ(0, sock->Bind(webrtc::SocketAddress("::", 0)));

    bool readEventFired = false;
    sock->SubscribeReadEvent(sock.get(), [&](webrtc::Socket*) { readEventFired = true; });

    const uint8_t rtp[6] = {0x80, 0x78, 0x12, 0x34, 0x56, 0x78};
    const webrtc::SocketAddress remote("203.0.113.55", 19000);
    int sent = sock->SendTo(rtp, sizeof(rtp), remote);
    EXPECT_EQ(static_cast<int>(sizeof(rtp)), sent);

    webrtc::Buffer payloadBuf;
    webrtc::Socket::ReceiveBuffer recvBuf(payloadBuf);
    int recvd = -1;
    for (int i = 0; i < 100 && recvd < 0; ++i) {
        ss.Wait(webrtc::TimeDelta::Millis(20), true);
        recvd = sock->RecvFrom(recvBuf);
    }
    EXPECT_TRUE(readEventFired);
    EXPECT_EQ(static_cast<int>(sizeof(rtp)), recvd);
    EXPECT_EQ(sizeof(rtp), payloadBuf.size());
    EXPECT_TRUE(std::memcmp(rtp, payloadBuf.data(), sizeof(rtp)) == 0);
    EXPECT_EQ(std::string("203.0.113.55"), recvBuf.source_address.ipaddr().ToString());
    EXPECT_EQ(uint16_t{19000}, recvBuf.source_address.port());
    EXPECT_TRUE(recvBuf.arrival_time.has_value());

    sock->Close();
    server.Stop();
}

TEST(SocketServerConnectedUdpAndDynamicGlobalConfig) {
    MockSocks5Server server("dyn_u", "dyn_p", BindReplyMode::ZeroIpv4);
    EXPECT_TRUE(server.Start());

    tgvpn::Socks5Config cfg;
    cfg.bypassEnabled = true;
    cfg.failClosed = false;
    cfg.host = "127.0.0.1";
    cfg.port = server.port();
    cfg.username = "dyn_u";
    cfg.password = "dyn_p";
    tgvpn::VpnSocks5Transport::SetGlobalConfig(cfg);

    // Default constructor reads global config dynamically
    tgvpn::VpnSocks5SocketServer ss(webrtc::SocketServer::CreateDefault());
    std::unique_ptr<webrtc::Socket> sock(ss.CreateSocket(AF_INET, SOCK_DGRAM));
    EXPECT_TRUE(sock != nullptr);

    bool connected = false;
    sock->SubscribeConnectEvent(sock.get(), [&](webrtc::Socket*) { connected = true; });
    EXPECT_EQ(0, sock->Connect(webrtc::SocketAddress("203.0.113.88", 15000)));
    EXPECT_TRUE(connected);
    EXPECT_EQ(webrtc::Socket::CS_CONNECTED, sock->GetState());

    const uint8_t rtp[5] = {0x80, 0x6F, 0xAA, 0xBB, 0xCC};
    EXPECT_EQ(5, sock->Send(rtp, sizeof(rtp)));

    uint8_t out[64];
    int64_t ts = 0;
    int recvd = -1;
    for (int i = 0; i < 100 && recvd < 0; ++i) {
        ss.Wait(webrtc::TimeDelta::Millis(20), true);
        recvd = sock->Recv(out, sizeof(out), &ts);
    }
    EXPECT_EQ(5, recvd);
    EXPECT_TRUE(std::memcmp(rtp, out, sizeof(rtp)) == 0);
    EXPECT_TRUE(ts > 0);

    // Reset global config
    tgvpn::VpnSocks5Transport::SetGlobalConfig(tgvpn::Socks5Config{});
    sock->Close();
    server.Stop();
}

TEST(SocketServerFailClosedWhenProxyUnreachableOrBadAuth) {
    // Pick an ephemeral port and close it immediately so it is guaranteed unreachable
    int tmpFd = ::socket(AF_INET, SOCK_STREAM, 0);
    EXPECT_TRUE(tmpFd >= 0);
    sockaddr_in sin {};
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    EXPECT_EQ(0, ::bind(tmpFd, reinterpret_cast<sockaddr*>(&sin), sizeof(sin)));
    socklen_t slen = sizeof(sin);
    EXPECT_EQ(0, ::getsockname(tmpFd, reinterpret_cast<sockaddr*>(&sin), &slen));
    uint16_t closedPort = ntohs(sin.sin_port);
    ::close(tmpFd);

    tgvpn::Socks5Config cfg;
    cfg.bypassEnabled = true;
    cfg.failClosed = false;
    cfg.host = "127.0.0.1";
    cfg.port = closedPort;
    cfg.username = "u";
    cfg.password = "p";

    tgvpn::VpnSocks5SocketServer ss(webrtc::SocketServer::CreateDefault(), cfg);
    std::unique_ptr<webrtc::Socket> udp(ss.CreateSocket(AF_INET, SOCK_DGRAM));
    const uint8_t data[3] = {1, 2, 3};
    EXPECT_EQ(-1, udp->SendTo(data, sizeof(data), webrtc::SocketAddress("198.51.100.1", 5000)));
    EXPECT_TRUE(udp->GetError() == ECONNREFUSED || udp->GetError() == ENETUNREACH);

    // Also test wrong password over TCP in VpnSocks5SocketServer
    MockSocks5Server server("u", "right-pass", BindReplyMode::ZeroIpv4);
    EXPECT_TRUE(server.Start());
    cfg.port = server.port();
    cfg.password = "wrong-pass";
    ss.SetConfig(cfg);

    std::unique_ptr<webrtc::Socket> tcp(ss.CreateSocket(AF_INET, SOCK_STREAM));
    bool closed = false;
    int closeErr = 0;
    bool connected = false;
    tcp->SubscribeConnectEvent(tcp.get(), [&](webrtc::Socket*) { connected = true; });
    tcp->SubscribeCloseEvent(tcp.get(), [&](webrtc::Socket*, int err) {
        closed = true;
        closeErr = err;
    });

    int rc = tcp->Connect(webrtc::SocketAddress("198.51.100.1", 443));
    if (rc == 0) {
        for (int i = 0; i < 100 && !closed && !connected; ++i) {
            ss.Wait(webrtc::TimeDelta::Millis(20), true);
        }
    }
    EXPECT_FALSE(connected);
    EXPECT_TRUE(closed || rc < 0);
    if (closed) {
        EXPECT_TRUE(closeErr != 0);
    }

    server.Stop();
}

TEST(SocketServerBindLanInterfaceIpProxiesOverLoopback) {
    MockSocks5Server server("lan_u", "lan_p", BindReplyMode::ZeroIpv4);
    EXPECT_TRUE(server.Start());

    tgvpn::Socks5Config cfg;
    cfg.bypassEnabled = true;
    cfg.failClosed = false;
    cfg.host = "127.0.0.1";
    cfg.port = server.port();
    cfg.username = "lan_u";
    cfg.password = "lan_p";

    tgvpn::VpnSocks5SocketServer ss(webrtc::SocketServer::CreateDefault(), cfg);

    // UDP socket bound to Android wlan0 IPv4 address (192.168.1.45:0)
    std::unique_ptr<webrtc::Socket> udp(ss.CreateSocket(AF_INET, SOCK_DGRAM));
    EXPECT_TRUE(udp != nullptr);
    EXPECT_EQ(0, udp->Bind(webrtc::SocketAddress("192.168.1.45", 0)));
    webrtc::SocketAddress udpLocal = udp->GetLocalAddress();
    EXPECT_EQ(std::string("192.168.1.45"), udpLocal.ipaddr().ToString());
    EXPECT_TRUE(udpLocal.port() > 0);

    const uint8_t rtp[4] = {0x80, 0x70, 0x01, 0x02};
    EXPECT_EQ(4, udp->SendTo(rtp, sizeof(rtp), webrtc::SocketAddress("203.0.113.99", 18000)));
    webrtc::Buffer buf;
    webrtc::Socket::ReceiveBuffer recvBuf(buf);
    int recvd = -1;
    for (int i = 0; i < 100 && recvd < 0; ++i) {
        ss.Wait(webrtc::TimeDelta::Millis(20), true);
        recvd = udp->RecvFrom(recvBuf);
    }
    EXPECT_EQ(4, recvd);
    EXPECT_TRUE(std::memcmp(rtp, buf.data(), 4) == 0);
    udp->Close();

    // TCP socket bound to Android wlan0 IPv4 address (192.168.1.45:0)
    std::unique_ptr<webrtc::Socket> tcp(ss.CreateSocket(AF_INET, SOCK_STREAM));
    EXPECT_TRUE(tcp != nullptr);
    EXPECT_EQ(0, tcp->Bind(webrtc::SocketAddress("192.168.1.45", 0)));
    EXPECT_EQ(std::string("192.168.1.45"), tcp->GetLocalAddress().ipaddr().ToString());
    EXPECT_TRUE(tcp->GetLocalAddress().port() > 0);

    bool connected = false;
    tcp->SubscribeConnectEvent(tcp.get(), [&](webrtc::Socket*) { connected = true; });
    EXPECT_EQ(0, tcp->Connect(webrtc::SocketAddress("198.51.100.88", 443)));
    for (int i = 0; i < 100 && !connected; ++i) {
        ss.Wait(webrtc::TimeDelta::Millis(20), true);
    }
    EXPECT_TRUE(connected);
    EXPECT_EQ(3, tcp->Send("SYN", 3));
    char echo[16];
    int got = -1;
    for (int i = 0; i < 100 && got < 0; ++i) {
        ss.Wait(webrtc::TimeDelta::Millis(20), true);
        got = tcp->Recv(echo, sizeof(echo), nullptr);
    }
    EXPECT_EQ(3, got);
    EXPECT_TRUE(std::memcmp("SYN", echo, 3) == 0);

    tcp->Close();
    server.Stop();
}

TEST(InstallProxiedStaticThreadsIdempotent) {
    // Mirror real tgcalls::StaticThreads::getThreads(), which starts non-null.
    auto initial = tgcalls::StaticThreads::getThreads();
    EXPECT_TRUE(initial != nullptr);
    EXPECT_TRUE(dynamic_cast<tgvpn::VpnSocks5SocketServer*>(
                    initial->getNetworkThread()->socketserver()) == nullptr);

    tgvpn::InstallProxiedStaticThreads();
    auto first = tgcalls::StaticThreads::getThreads();
    EXPECT_TRUE(first != nullptr);
    EXPECT_TRUE(first.get() != initial.get());
    EXPECT_TRUE(first->getNetworkThread() != nullptr);
    EXPECT_TRUE(first->getMediaThread() != nullptr);
    EXPECT_EQ(first->getNetworkThread(), first->getWorkerThread());
    EXPECT_EQ(std::string("tgc-net"), first->getNetworkThread()->name());
    EXPECT_TRUE(dynamic_cast<tgvpn::VpnSocks5SocketServer*>(
                    first->getNetworkThread()->socketserver()) != nullptr);

    tgvpn::InstallProxiedStaticThreads();
    auto second = tgcalls::StaticThreads::getThreads();
    EXPECT_EQ(first.get(), second.get());
}

TEST(UdpAssociateRejectsNonLoopbackRelayBindAddress) {
    MockSocks5Server server("u_bad", "p_bad", BindReplyMode::NonLoopbackIpv4);
    EXPECT_TRUE(server.Start());

    tgvpn::Socks5Config cfg;
    cfg.bypassEnabled = true;
    cfg.failClosed = false;
    cfg.host = "127.0.0.1";
    cfg.port = server.port();
    cfg.username = "u_bad";
    cfg.password = "p_bad";

    auto assoc = tgvpn::VpnSocks5Transport::OpenUdpAssociateSession(cfg, 3000);
    EXPECT_FALSE(assoc.session.IsValid());
    EXPECT_EQ(EACCES, assoc.errNo);

    server.Stop();
}

int main() {
    return voip_test::runAll();
}
