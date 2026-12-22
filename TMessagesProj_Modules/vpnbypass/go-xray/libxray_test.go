package libxray

import (
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"testing"
	"time"

	xnet "github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
	routing_session "github.com/xtls/xray-core/features/routing/session"
	"github.com/xtls/xray-core/infra/conf/serial"
)

func reserveFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserveFreePort: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func wrapOperationalConfig(port int, outboundJSON string) string {
	return fmt.Sprintf(`{
  "log": {"loglevel": "none", "access": "none", "error": ""},
  "inbounds": [{
    "tag": "socks-in",
    "listen": "127.0.0.1",
    "port": %d,
    "protocol": "socks",
    "settings": {
      "auth": "password",
      "accounts": [{"user": "u1", "pass": "p1"}],
      "udp": true,
      "ip": "127.0.0.1"
    }
  }],
  "outbounds": [
    %s,
    {"tag": "block-private", "protocol": "blackhole", "settings": {}}
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {
        "type": "field",
        "ip": [
          "127.0.0.0/8",
          "10.0.0.0/8",
          "172.16.0.0/12",
          "192.168.0.0/16",
          "169.254.0.0/16",
          "100.64.0.0/10",
          "0.0.0.0/8",
          "224.0.0.0/4",
          "240.0.0.0/4",
          "::1/128",
          "fc00::/7",
          "fe80::/10",
          "ff00::/8",
          "64:ff9b::/96"
        ],
        "outboundTag": "block-private"
      },
      {
        "type": "field",
        "domain": [
          "localhost",
          "domain:local",
          "home.arpa",
          "domain:home.arpa",
          "domain:lan",
          "domain:internal",
          "domain:localdomain"
        ],
        "outboundTag": "block-private"
      }
    ]
  }
}`, port, outboundJSON)
}

func TestStartAndValidateRealXrayConfigs(t *testing.T) {
	defer StopAll()

	const validPubKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"

	cases := []struct {
		name     string
		outbound string
	}{
		{
			name: "VLESS_Reality_Vision",
			outbound: fmt.Sprintf(`{
				"tag": "proxy-out",
				"protocol": "vless",
				"settings": {"vnext": [{"address": "198.51.100.10", "port": 443, "users": [{"id": "550e8400-e29b-41d4-a716-446655440000", "encryption": "none", "flow": "xtls-rprx-vision"}]}]},
				"streamSettings": {
					"network": "tcp",
					"security": "reality",
					"realitySettings": {"serverName": "www.example.com", "fingerprint": "chrome", "publicKey": "%s", "shortId": "0abc", "spiderX": "/"}
				}
			}`, validPubKey),
		},
		{
			name: "VLESS_XHTTP",
			outbound: `{
				"tag": "proxy-out",
				"protocol": "vless",
				"settings": {"vnext": [{"address": "198.51.100.11", "port": 443, "users": [{"id": "550e8400-e29b-41d4-a716-446655440001", "encryption": "none"}]}]},
				"streamSettings": {
					"network": "xhttp",
					"xhttpSettings": {"path": "/api/v1", "host": "cdn.example.com", "mode": "packet-up", "extra": {"xPaddingBytes": "100-300"}},
					"security": "tls",
					"tlsSettings": {"serverName": "cdn.example.com", "allowInsecure": false}
				}
			}`,
		},
		{
			name: "VLESS_WS",
			outbound: `{
				"tag": "proxy-out",
				"protocol": "vless",
				"settings": {"vnext": [{"address": "198.51.100.12", "port": 443, "users": [{"id": "550e8400-e29b-41d4-a716-446655440002", "encryption": "none"}]}]},
				"streamSettings": {
					"network": "ws",
					"wsSettings": {"path": "/ws", "host": "ws.example.com"},
					"security": "tls",
					"tlsSettings": {"serverName": "ws.example.com", "allowInsecure": false}
				}
			}`,
		},
		{
			name: "VLESS_gRPC",
			outbound: `{
				"tag": "proxy-out",
				"protocol": "vless",
				"settings": {"vnext": [{"address": "198.51.100.13", "port": 443, "users": [{"id": "550e8400-e29b-41d4-a716-446655440003", "encryption": "none"}]}]},
				"streamSettings": {
					"network": "grpc",
					"grpcSettings": {"serviceName": "tunSvc", "multiMode": true},
					"security": "tls",
					"tlsSettings": {"serverName": "grpc.example.com", "allowInsecure": false, "alpn": ["h2"]}
				}
			}`,
		},
		{
			name: "Hysteria2_Salamander_UdpHop_Brutal",
			outbound: `{
				"tag": "proxy-out",
				"protocol": "hysteria",
				"settings": {"version": 2, "address": "198.51.100.20", "port": 8443},
				"streamSettings": {
					"network": "hysteria",
					"security": "tls",
					"tlsSettings": {"serverName": "hy.example.com", "alpn": ["h3"], "allowInsecure": false},
					"hysteriaSettings": {"version": 2, "auth": "hy2Secret"},
					"finalmask": {
						"udp": [{"type": "salamander", "settings": {"password": "salPw"}}],
						"quicParams": {
							"congestion": "brutal",
							"brutalUp": "50 mbps",
							"brutalDown": "100 mbps",
							"udpHop": {"ports": "20000-25000", "interval": 30}
						}
					}
				}
			}`,
		},
		{
			name: "Trojan",
			outbound: `{
				"tag": "proxy-out",
				"protocol": "trojan",
				"settings": {"servers": [{"address": "198.51.100.30", "port": 443, "password": "trojanPass"}]},
				"streamSettings": {
					"network": "tcp",
					"security": "tls",
					"tlsSettings": {"serverName": "trojan.example.com", "allowInsecure": false}
				}
			}`,
		},
		{
			name: "Shadowsocks_2022",
			outbound: `{
				"tag": "proxy-out",
				"protocol": "shadowsocks",
				"settings": {"servers": [{"address": "198.51.100.31", "port": 8389, "method": "2022-blake3-aes-128-gcm", "password": "c2VydmVyS2V5MTIzNDU2Nw=="}]},
				"streamSettings": {"network": "tcp", "security": "none"}
			}`,
		},
		{
			name: "VMess",
			outbound: `{
				"tag": "proxy-out",
				"protocol": "vmess",
				"settings": {"vnext": [{"address": "198.51.100.40", "port": 443, "users": [{"id": "550e8400-e29b-41d4-a716-446655440099", "security": "auto"}]}]},
				"streamSettings": {
					"network": "tcp",
					"security": "tls",
					"tlsSettings": {"serverName": "vm.example.com", "allowInsecure": false}
				}
			}`,
		},
		{
			name: "WireGuard",
			outbound: `{
				"tag": "proxy-out",
				"protocol": "wireguard",
				"settings": {
					"secretKey": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
					"address": ["10.8.0.2/32"],
					"peers": [{"endpoint": "198.51.100.50:51820", "publicKey": "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB="}],
					"mtu": 1420,
					"reserved": [1, 2, 3]
				}
			}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			port := reserveFreePort(t)
			cfg := wrapOperationalConfig(port, tc.outbound)

			if err := ValidateConfig(cfg); err != nil {
				t.Fatalf("ValidateConfig(%s) failed: %v", tc.name, err)
			}
			if err := StartInstance("test-"+tc.name, cfg); err != nil {
				t.Fatalf("StartInstance(%s) failed: %v", tc.name, err)
			}
			if !VerifySocks5UdpAssociate(int32(port), "u1", "p1", 2000) {
				t.Fatalf("VerifySocks5UdpAssociate(%s) returned false", tc.name)
			}
			if err := StopInstance("test-" + tc.name); err != nil {
				t.Fatalf("StopInstance(%s) failed: %v", tc.name, err)
			}
		})
	}
}

func TestStartInstance_MultiProbeAndRejectInvalidConfigs(t *testing.T) {
	defer StopAll()

	p1 := reserveFreePort(t)
	p2 := reserveFreePort(t)
	multiCfg := fmt.Sprintf(`{
  "log": {"loglevel": "none", "access": "none", "error": ""},
  "inbounds": [
    {"tag": "probe-in-0", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"auth": "password", "accounts": [{"user": "pu", "pass": "pp"}], "udp": true, "ip": "127.0.0.1"}},
    {"tag": "probe-in-1", "listen": "127.0.0.1", "port": %d, "protocol": "socks", "settings": {"auth": "password", "accounts": [{"user": "pu", "pass": "pp"}], "udp": true, "ip": "127.0.0.1"}}
  ],
  "outbounds": [
    {"tag": "candidate-out-0", "protocol": "trojan", "settings": {"servers": [{"address": "198.51.100.10", "port": 443, "password": "pw1"}]}, "streamSettings": {"network": "tcp", "security": "tls", "tlsSettings": {"serverName": "a.example.com", "allowInsecure": false}}},
    {"tag": "candidate-out-1", "protocol": "hysteria", "settings": {"version": 2, "address": "198.51.100.20", "port": 8443}, "streamSettings": {"network": "hysteria", "security": "tls", "tlsSettings": {"serverName": "b.example.com", "alpn": ["h3"], "allowInsecure": false}, "hysteriaSettings": {"version": 2, "auth": "hyPw"}, "finalmask": {"quicParams": {"udpHop": {"ports": "30000-31000", "interval": 30}}}}},
    {"tag": "block-private", "protocol": "blackhole", "settings": {}}
  ],
  "routing": {
    "domainStrategy": "IPIfNonMatch",
    "rules": [
      {
        "type": "field",
        "ip": [
          "127.0.0.0/8",
          "10.0.0.0/8",
          "172.16.0.0/12",
          "192.168.0.0/16",
          "169.254.0.0/16",
          "100.64.0.0/10",
          "0.0.0.0/8",
          "224.0.0.0/4",
          "240.0.0.0/4",
          "::1/128",
          "fc00::/7",
          "fe80::/10",
          "ff00::/8",
          "64:ff9b::/96"
        ],
        "outboundTag": "block-private"
      },
      {
        "type": "field",
        "domain": [
          "localhost",
          "domain:local",
          "home.arpa",
          "domain:home.arpa",
          "domain:lan",
          "domain:internal",
          "domain:localdomain"
        ],
        "outboundTag": "block-private"
      },
      {"type": "field", "inboundTag": ["probe-in-0"], "outboundTag": "candidate-out-0"},
      {"type": "field", "inboundTag": ["probe-in-1"], "outboundTag": "candidate-out-1"}
    ]
  }
}`, p1, p2)

	if err := StartInstance("probe", multiCfg); err != nil {
		t.Fatalf("StartInstance(multi-probe) failed: %v", err)
	}
	if !VerifySocks5UdpAssociate(int32(p1), "pu", "pp", 2000) || !VerifySocks5UdpAssociate(int32(p2), "pu", "pp", 2000) {
		t.Fatalf("Multi-probe SOCKS5 inbounds did not respond to UDP ASSOCIATE")
	}

	// Legacy invalid udphop inside finalmask.udp MUST fail ValidateConfig
	badUdpHopCfg := wrapOperationalConfig(reserveFreePort(t), `{
		"tag": "proxy-out",
		"protocol": "hysteria",
		"settings": {"version": 2, "address": "198.51.100.20", "port": 8443},
		"streamSettings": {
			"network": "hysteria",
			"security": "tls",
			"tlsSettings": {"serverName": "hy.example.com", "alpn": ["h3"]},
			"hysteriaSettings": {"version": 2, "auth": "hy2Secret"},
			"finalmask": {"udp": [{"type": "udphop", "settings": {"remotePorts": "20000-25000"}}]}
		}
	}`)
	if err := ValidateConfig(badUdpHopCfg); err == nil {
		t.Fatalf("Expected ValidateConfig to reject legacy udphop inside finalmask.udp")
	}
	if err := ValidateConfig(""); err == nil {
		t.Fatalf("Expected ValidateConfig to reject empty config")
	}
}

type mockMtprotoMode int

const (
	modeValidResPQ mockMtprotoMode = iota
	modeCorruptNonce
	modeResetClose
)

func startMockMtprotoServer(t *testing.T, mode mockMtprotoMode) (string, int, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock mtproto listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))
				if mode == modeResetClose {
					return
				}
				var req [42]byte
				if _, err := io.ReadFull(c, req[:]); err != nil {
					return
				}
				if req[0] != 0xef || req[1] != 0x0a {
					return
				}
				if binary.LittleEndian.Uint32(req[22:26]) != 0xbe7e8ef1 {
					return
				}
				var nonce [16]byte
				copy(nonce[:], req[26:42])
				if mode == modeCorruptNonce {
					nonce[0] ^= 0xff
				}

				// Build minimal 40-byte Abridged resPQ response (length byte 0x0a = 10 words)
				resp := make([]byte, 41)
				resp[0] = 0x0a
				// resp[1:9] = auth_key_id = 0
				binary.LittleEndian.PutUint64(resp[9:17], uint64(time.Now().Unix())<<32)
				binary.LittleEndian.PutUint32(resp[17:21], 20)
				binary.LittleEndian.PutUint32(resp[21:25], 0x05162463) // resPQ
				copy(resp[25:41], nonce[:])
				_, _ = c.Write(resp)
			}(conn)
		}
	}()
	addr := ln.Addr().(*net.TCPAddr)
	return addr.IP.String(), addr.Port, func() { _ = ln.Close() }
}

func startMockAuthSocks5(t *testing.T, expectedUser string, expectedPass string) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("mock socks5 listen: %v", err)
	}
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_ = c.SetDeadline(time.Now().Add(3 * time.Second))

				var greet [3]byte
				if _, err := io.ReadFull(c, greet[:]); err != nil {
					return
				}
				if greet[0] != 0x05 || greet[2] != 0x02 {
					return
				}
				_, _ = c.Write([]byte{0x05, 0x02})

				var authHdr [2]byte
				if _, err := io.ReadFull(c, authHdr[:]); err != nil {
					return
				}
				uBuf := make([]byte, authHdr[1])
				if _, err := io.ReadFull(c, uBuf); err != nil {
					return
				}
				var pLen [1]byte
				if _, err := io.ReadFull(c, pLen[:]); err != nil {
					return
				}
				pBuf := make([]byte, pLen[0])
				if _, err := io.ReadFull(c, pBuf); err != nil {
					return
				}
				if string(uBuf) != expectedUser || string(pBuf) != expectedPass {
					_, _ = c.Write([]byte{0x01, 0x01})
					return
				}
				_, _ = c.Write([]byte{0x01, 0x00})

				var reqHdr [4]byte
				if _, err := io.ReadFull(c, reqHdr[:]); err != nil {
					return
				}
				if reqHdr[0] != 0x05 || reqHdr[1] != 0x01 || reqHdr[3] != 0x01 {
					return
				}
				var ipPort [6]byte
				if _, err := io.ReadFull(c, ipPort[:]); err != nil {
					return
				}
				targetAddr := net.JoinHostPort(net.IP(ipPort[:4]).String(), fmt.Sprintf("%d", binary.BigEndian.Uint16(ipPort[4:6])))
				up, err := net.DialTimeout("tcp", targetAddr, 2*time.Second)
				if err != nil {
					_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})

				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(up, c)
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(c, up)
					done <- struct{}{}
				}()
				<-done
			}(conn)
		}
	}()
	return ln.Addr().String(), func() { _ = ln.Close() }
}

func TestVerifyTelegramMtprotoTarget(t *testing.T) {
	socksAddr, closeSocks := startMockAuthSocks5(t, "tguser", "tgpass")
	defer closeSocks()

	validHost, validPort, closeValid := startMockMtprotoServer(t, modeValidResPQ)
	defer closeValid()
	rtt := verifyTelegramMtprotoTarget(socksAddr, "tguser", "tgpass", validHost, validPort, 2*time.Second)
	if rtt < 1 {
		t.Fatalf("Expected positive RTT for valid resPQ, got %d", rtt)
	}

	// Wrong SOCKS5 credentials -> -1
	badAuth := verifyTelegramMtprotoTarget(socksAddr, "tguser", "wrong", validHost, validPort, 2*time.Second)
	if badAuth != -1 {
		t.Fatalf("Expected -1 for bad SOCKS5 auth, got %d", badAuth)
	}

	// Corrupted echoed nonce -> -1
	corruptHost, corruptPort, closeCorrupt := startMockMtprotoServer(t, modeCorruptNonce)
	defer closeCorrupt()
	badNonce := verifyTelegramMtprotoTarget(socksAddr, "tguser", "tgpass", corruptHost, corruptPort, 2*time.Second)
	if badNonce != -1 {
		t.Fatalf("Expected -1 for corrupted nonce, got %d", badNonce)
	}

	// Immediate TCP close / RST -> -1
	rstHost, rstPort, closeRst := startMockMtprotoServer(t, modeResetClose)
	defer closeRst()
	rstRtt := verifyTelegramMtprotoTarget(socksAddr, "tguser", "tgpass", rstHost, rstPort, 2*time.Second)
	if rstRtt != -1 {
		t.Fatalf("Expected -1 for TCP close/RST, got %d", rstRtt)
	}
}

func TestRoutingRules_BlockPrivateAndAllowTelegramDCs(t *testing.T) {
	port := reserveFreePort(t)
	cfg := wrapOperationalConfig(port, `{
		"tag": "proxy-out",
		"protocol": "trojan",
		"settings": {"servers": [{"address": "198.51.100.10", "port": 443, "password": "trojanPass"}]},
		"streamSettings": {
			"network": "tcp",
			"security": "tls",
			"tlsSettings": {"serverName": "trojan.example.com", "allowInsecure": false}
		}
	}`)

	if err := ValidateConfig(cfg); err != nil {
		t.Fatalf("ValidateConfig failed on full 14 CIDRs + 7 domains: %v", err)
	}

	coreConfig, err := serial.LoadJSONConfig(strings.NewReader(cfg))
	if err != nil {
		t.Fatalf("LoadJSONConfig failed: %v", err)
	}
	inst, err := core.New(coreConfig)
	if err != nil {
		t.Fatalf("core.New failed: %v", err)
	}
	defer inst.Close()

	router := inst.GetFeature(routing.RouterType()).(routing.Router)
	if router == nil {
		t.Fatalf("routing.Router feature is nil")
	}

	blockedTargets := []string{
		"127.0.0.1",
		"192.168.1.1",
		"224.0.0.1",
		"240.0.0.1",
		"fc00::1",
		"fe80::1",
		"ff02::1",
		"64:ff9b::192.0.2.1",
		"::ffff:127.0.0.1",
		"::ffff:192.168.1.1",
		"localhost",
		"printer.local",
		"router.home.arpa",
		"nas.lan",
		"api.internal",
		"host.localdomain",
	}
	for _, target := range blockedTargets {
		ctx := &routing_session.Context{
			Inbound: &session.Inbound{Tag: "socks-in"},
			Outbound: &session.Outbound{
				Target: xnet.TCPDestination(xnet.ParseAddress(target), 443),
			},
		}
		route, err := router.PickRoute(ctx)
		if err != nil {
			t.Fatalf("PickRoute(%s) returned error %v, expected block-private", target, err)
		}
		if route.GetOutboundTag() != "block-private" {
			t.Fatalf("PickRoute(%s) = %q, expected %q", target, route.GetOutboundTag(), "block-private")
		}
	}

	allowedTargets := []string{
		"149.154.167.50",
		"91.108.56.130",
		"::ffff:149.154.167.50",
		"2001:67c:4e8:f002::a",
		"telegram.org",
	}
	for _, target := range allowedTargets {
		ctx := &routing_session.Context{
			Inbound: &session.Inbound{Tag: "socks-in"},
			Outbound: &session.Outbound{
				Target: xnet.TCPDestination(xnet.ParseAddress(target), 443),
			},
		}
		route, err := router.PickRoute(ctx)
		if err == nil && route.GetOutboundTag() == "block-private" {
			t.Fatalf("PickRoute(%s) unexpectedly routed to block-private", target)
		}
	}

	invalidMappedCfg := strings.Replace(cfg, `"64:ff9b::/96"`, `"64:ff9b::/96", "::ffff:0:0/96"`, 1)
	if err := ValidateConfig(invalidMappedCfg); err == nil {
		t.Fatalf("Expected ValidateConfig to reject ::ffff:0:0/96")
	}
}
