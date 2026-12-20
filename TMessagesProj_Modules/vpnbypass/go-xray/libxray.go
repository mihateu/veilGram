package libxray

import (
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
