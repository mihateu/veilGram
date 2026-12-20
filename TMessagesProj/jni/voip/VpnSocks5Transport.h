#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace tgvpn {

struct Socks5Config {
    bool bypassEnabled = false;
    bool failClosed = false;
    std::string host = "127.0.0.1";
    uint16_t port = 0;
    std::string username;
    std::string password;
};

class UdpAssociateSession {
public:
    UdpAssociateSession() = default;
    UdpAssociateSession(int controlFd, std::string relayHost, uint16_t relayPort);
    ~UdpAssociateSession();

    UdpAssociateSession(const UdpAssociateSession&) = delete;
    UdpAssociateSession& operator=(const UdpAssociateSession&) = delete;

    UdpAssociateSession(UdpAssociateSession&& other) noexcept;
    UdpAssociateSession& operator=(UdpAssociateSession&& other) noexcept;

    bool IsValid() const { return controlFd_ >= 0 && relayPort_ > 0 && !relayHost_.empty(); }
    int controlFd() const { return controlFd_; }
    const std::string& relayHost() const { return relayHost_; }
    uint16_t relayPort() const { return relayPort_; }

    void Close();

private:
    int controlFd_ = -1;
    std::string relayHost_;
    uint16_t relayPort_ = 0;
};

struct TcpConnectResult {
    int fd = -1;
    int errNo = 0;
};

struct UdpAssociateResult {
    UdpAssociateSession session;
    int errNo = 0;
};

enum class Socks5ParseStatus {
    Ok,
    NeedMoreData,
    ProtocolError,
};

class VpnSocks5Transport {
public:
    static void SetGlobalConfig(const Socks5Config& cfg);
    static Socks5Config GetGlobalConfig();

    static bool IsLoopbackHost(const std::string& host);
    static bool ValidateConfig(const Socks5Config& cfg, int& outErrNo);
    static std::string NormalizeRelayAddress(const std::string& bndAddr, const std::string& cfgHost);
    static int Socks5ReplyToErrno(uint8_t rep);

    // Pure RFC 1928 / RFC 1929 wire codecs (shared by POSIX and WebRTC wrappers)
    static void BuildGreeting(std::vector<uint8_t>& out);
    static bool BuildUserPassAuth(const std::string& username,
                                  const std::string& password,
                                  std::vector<uint8_t>& out);
    static bool BuildRequest(uint8_t cmd,
                             const std::string& host,
                             uint16_t port,
                             std::vector<uint8_t>& out);
    static Socks5ParseStatus ParseReply(const uint8_t* data,
                                        size_t len,
                                        size_t& consumed,
                                        uint8_t& outRep,
                                        std::string& outBndHost,
                                        uint16_t& outBndPort);

    static bool WrapUdpDatagram(const std::string& dstHost,
                                uint16_t dstPort,
                                const void* payload,
                                size_t payloadLen,
                                std::vector<uint8_t>& out);
    static bool UnwrapUdpDatagram(const uint8_t* data,
                                  size_t len,
                                  std::string& outSrcHost,
                                  uint16_t& outSrcPort,
                                  const uint8_t*& outPayload,
                                  size_t& outPayloadLen);

    // Synchronous POSIX loopback SOCKS5 operations
    static TcpConnectResult OpenTcpConnect(const Socks5Config& cfg,
                                           const std::string& targetHost,
                                           uint16_t targetPort,
                                           int timeoutMs = 5000);
    static UdpAssociateResult OpenUdpAssociateSession(const Socks5Config& cfg,
                                                      int timeoutMs = 5000);
};

} // namespace tgvpn
