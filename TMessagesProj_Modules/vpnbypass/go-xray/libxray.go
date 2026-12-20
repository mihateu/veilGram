package libxray

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"

	core "github.com/xtls/xray-core/core"
	serial "github.com/xtls/xray-core/infra/conf/serial"

	// Register all Xray-core protocols and transports (VLESS, XHTTP/SplitHTTP,
	// REALITY, Hysteria2, Trojan, Shadowsocks, VMess, WireGuard, SOCKS, HTTP,
	// blackhole, freedom).
	_ "github.com/xtls/xray-core/main/distro/all"
)

var (
	instancesMu sync.Mutex
	instances   = make(map[string]*core.Instance)
)

// InitRuntime configures the Go soft memory limit for Android process stability.
func InitRuntime(memoryLimitMiB int64) {
	if memoryLimitMiB > 0 {
		debug.SetMemoryLimit(memoryLimitMiB * 1024 * 1024)
	}
}

// ValidateConfig validates configJson with Xray-core without starting listeners or
// registering an active instance.
func ValidateConfig(configJson string) error {
	if strings.TrimSpace(configJson) == "" {
		return errors.New("configJson must not be empty")
	}

	coreConfig, err := serial.LoadJSONConfig(strings.NewReader(configJson))
	if err != nil {
		return fmt.Errorf("load xray config: %w", err)
	}

	inst, err := core.New(coreConfig)
	if err != nil {
		return fmt.Errorf("create xray instance: %w", err)
	}
	_ = inst.Close()
	return nil
}

// StartInstance parses an Xray-core JSON configuration, replaces any existing
// instance sharing instanceId, and starts the core.Instance.
func StartInstance(instanceId string, configJson string) error {
	if instanceId == "" {
		return errors.New("instanceId must not be empty")
	}
	if strings.TrimSpace(configJson) == "" {
		return errors.New("configJson must not be empty")
	}

	coreConfig, err := serial.LoadJSONConfig(strings.NewReader(configJson))
	if err != nil {
		return fmt.Errorf("load xray config: %w", err)
	}

	inst, err := core.New(coreConfig)
	if err != nil {
		return fmt.Errorf("create xray instance: %w", err)
	}

	instancesMu.Lock()
	defer instancesMu.Unlock()

	if prev, exists := instances[instanceId]; exists {
		delete(instances, instanceId)
		if prev != nil {
			_ = prev.Close()
		}
	}

	if err := inst.Start(); err != nil {
		_ = inst.Close()
		return fmt.Errorf("start xray instance: %w", err)
	}

	instances[instanceId] = inst
	return nil
}

// StopInstance stops and removes the instance identified by instanceId.
func StopInstance(instanceId string) error {
	if instanceId == "" {
		return nil
	}

	instancesMu.Lock()
	inst, exists := instances[instanceId]
	if exists {
		delete(instances, instanceId)
	}
	instancesMu.Unlock()

	if exists && inst != nil {
		return inst.Close()
	}
	return nil
}

// StopAll stops all running Xray-core instances and releases unused heap memory.
func StopAll() {
	instancesMu.Lock()
	toStop := instances
	instances = make(map[string]*core.Instance)
	instancesMu.Unlock()

	for _, inst := range toStop {
		if inst != nil {
			_ = inst.Close()
		}
	}
	FreeMemory()
}

// FreeMemory triggers Go GC and returns unused memory pages to the OS.
func FreeMemory() {
	runtime.GC()
	debug.FreeOSMemory()
}

// MeasureTcpRtt dials host:port over TCP and returns the connect latency in ms, or -1 on error.
func MeasureTcpRtt(host string, port int32, timeoutMs int32) int64 {
	if host == "" || port < 1 || port > 65535 {
		return -1
	}
	if timeoutMs <= 0 {
		timeoutMs = 3000
	}

	addr := net.JoinHostPort(host, strconv.Itoa(int(port)))
	timeout := time.Duration(timeoutMs) * time.Millisecond
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return -1
	}
	_ = conn.Close()

	elapsed := time.Since(start).Milliseconds()
	if elapsed < 0 {
		return 0
	}
	return elapsed
}

// VerifySocks5UdpAssociate performs an RFC 1928 + RFC 1929 SOCKS5 UDP ASSOCIATE
// handshake against 127.0.0.1:port to verify local UDP relay readiness.
func VerifySocks5UdpAssociate(port int32, user string, pass string, timeoutMs int32) bool {
	if port < 1 || port > 65535 || len(user) > 255 || len(pass) > 255 {
		return false
	}
	if timeoutMs <= 0 {
		timeoutMs = 3000
	}

	timeout := time.Duration(timeoutMs) * time.Millisecond
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 1. RFC 1928 method negotiation: USERNAME/PASSWORD (0x02) only
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		return false
	}
	var methodSel [2]byte
	if _, err := io.ReadFull(conn, methodSel[:]); err != nil {
		return false
	}
	if methodSel[0] != 0x05 || methodSel[1] != 0x02 {
		return false
	}

	// 2. RFC 1929 USERNAME/PASSWORD subnegotiation
	authReq := make([]byte, 0, 3+len(user)+len(pass))
	authReq = append(authReq, 0x01, byte(len(user)))
	authReq = append(authReq, user...)
	authReq = append(authReq, byte(len(pass)))
	authReq = append(authReq, pass...)
	if _, err := conn.Write(authReq); err != nil {
		return false
	}
	var authRep [2]byte
	if _, err := io.ReadFull(conn, authRep[:]); err != nil {
		return false
	}
	if authRep[0] != 0x01 || authRep[1] != 0x00 {
		return false
	}

	// 3. RFC 1928 UDP ASSOCIATE (CMD = 0x03) with 0.0.0.0:0
	udpReq := []byte{0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	if _, err := conn.Write(udpReq); err != nil {
		return false
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return false
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		return false
	}

	var addrLen int
	switch hdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return false
		}
		addrLen = int(dlen[0])
	default:
		return false
	}

	tail := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, tail); err != nil {
		return false
	}
	bndPort := binary.BigEndian.Uint16(tail[addrLen:])
	return bndPort > 0
}

var telegramMtprotoTargets = []struct {
	host string
	port int
}{
	{host: "149.154.167.50", port: 443}, // Telegram DC2
	{host: "149.154.167.91", port: 443}, // Telegram DC4
}

// VerifyTelegramMtprotoViaSocks5 connects through the authenticated local SOCKS5 proxy at
// 127.0.0.1:port to official Telegram production DC endpoints (DC2 149.154.167.50:443,
// fallback DC4 149.154.167.91:443) and performs an unauthenticated MTProto Abridged
// req_pq_multi -> resPQ handshake verifying the echoed 16-byte nonce.
// Returns round-trip latency in milliseconds (>= 1), or -1 on failure/block/mismatch.
func VerifyTelegramMtprotoViaSocks5(port int32, user string, pass string, timeoutMs int32) int64 {
	if port < 1 || port > 65535 || len(user) > 255 || len(pass) > 255 {
		return -1
	}
	if timeoutMs <= 0 {
		timeoutMs = 5000
	}

	socksAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port)))
	timeout := time.Duration(timeoutMs) * time.Millisecond

	for _, target := range telegramMtprotoTargets {
		if rtt := verifyTelegramMtprotoTarget(socksAddr, user, pass, target.host, target.port, timeout); rtt > 0 {
			return rtt
		}
	}
	return -1
}

func verifyTelegramMtprotoTarget(
	socksAddr string,
	user string,
	pass string,
	targetHost string,
	targetPort int,
	timeout time.Duration,
) int64 {
	if socksAddr == "" || targetHost == "" || targetPort < 1 || targetPort > 65535 || len(user) > 255 || len(pass) > 255 {
		return -1
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}

	conn, err := net.DialTimeout("tcp", socksAddr, timeout)
	if err != nil {
		return -1
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	// 1. RFC 1928 method negotiation: USERNAME/PASSWORD (0x02) only
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		return -1
	}
	var methodSel [2]byte
	if _, err := io.ReadFull(conn, methodSel[:]); err != nil {
		return -1
	}
	if methodSel[0] != 0x05 || methodSel[1] != 0x02 {
		return -1
	}

	// 2. RFC 1929 USERNAME/PASSWORD subnegotiation
	authReq := make([]byte, 0, 3+len(user)+len(pass))
	authReq = append(authReq, 0x01, byte(len(user)))
	authReq = append(authReq, user...)
	authReq = append(authReq, byte(len(pass)))
	authReq = append(authReq, pass...)
	if _, err := conn.Write(authReq); err != nil {
		return -1
	}
	var authRep [2]byte
	if _, err := io.ReadFull(conn, authRep[:]); err != nil {
		return -1
	}
	if authRep[0] != 0x01 || authRep[1] != 0x00 {
		return -1
	}

	// 3. RFC 1928 CONNECT (CMD = 0x01)
	connectReq := make([]byte, 0, 4+16+2)
	connectReq = append(connectReq, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(targetHost); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			connectReq = append(connectReq, 0x01)
			connectReq = append(connectReq, ip4...)
		} else if ip16 := ip.To16(); ip16 != nil {
			connectReq = append(connectReq, 0x04)
			connectReq = append(connectReq, ip16...)
		} else {
			return -1
		}
	} else {
		if len(targetHost) > 255 {
			return -1
		}
		connectReq = append(connectReq, 0x03, byte(len(targetHost)))
		connectReq = append(connectReq, targetHost...)
	}
	connectReq = append(connectReq, byte(targetPort>>8), byte(targetPort))
	if _, err := conn.Write(connectReq); err != nil {
		return -1
	}

	var replyHdr [4]byte
	if _, err := io.ReadFull(conn, replyHdr[:]); err != nil {
		return -1
	}
	if replyHdr[0] != 0x05 || replyHdr[1] != 0x00 {
		return -1
	}

	var addrLen int
	switch replyHdr[3] {
	case 0x01:
		addrLen = 4
	case 0x04:
		addrLen = 16
	case 0x03:
		var dlen [1]byte
		if _, err := io.ReadFull(conn, dlen[:]); err != nil {
			return -1
		}
		addrLen = int(dlen[0])
	default:
		return -1
	}
	tail := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, tail); err != nil {
		return -1
	}

	// 4. MTProto Abridged req_pq_multi -> resPQ handshake
	t0 := time.Now()
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return -1
	}

	msgId := uint64(time.Now().Unix()) << 32
	if msgId == 0 {
		msgId = 4
	}

	pkt := make([]byte, 42)
	pkt[0] = 0xef // MTProto Abridged framing byte
	pkt[1] = 0x0a // 40 bytes / 4 = 10 words
	// pkt[2:10] = 8-byte zero auth_key_id
	binary.LittleEndian.PutUint64(pkt[10:18], msgId)
	binary.LittleEndian.PutUint32(pkt[18:22], 20)
	binary.LittleEndian.PutUint32(pkt[22:26], 0xbe7e8ef1) // req_pq_multi
	copy(pkt[26:42], nonce[:])

	if _, err := conn.Write(pkt); err != nil {
		return -1
	}

	var lenByte [1]byte
	if _, err := io.ReadFull(conn, lenByte[:]); err != nil {
		return -1
	}

	var words int
	if lenByte[0] == 0x7f {
		var ext [3]byte
		if _, err := io.ReadFull(conn, ext[:]); err != nil {
			return -1
		}
		words = int(ext[0]) | (int(ext[1]) << 8) | (int(ext[2]) << 16)
	} else {
		words = int(lenByte[0] & 0x7f)
	}

	respLen := words * 4
	if respLen < 40 || respLen > 4096 {
		return -1
	}
	resp := make([]byte, respLen)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return -1
	}

	for i := 0; i < 8; i++ {
		if resp[i] != 0 {
			return -1
		}
	}
	if binary.LittleEndian.Uint32(resp[20:24]) != 0x05162463 { // resPQ
		return -1
	}
	if !bytes.Equal(resp[24:40], nonce[:]) {
		return -1
	}

	elapsed := time.Since(t0).Milliseconds()
	if elapsed < 1 {
		return 1
	}
	return elapsed
}
