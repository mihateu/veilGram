package org.telegram.vpnbypass.core.model;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Immutable validated-ready AST representation of a single proxy outbound node.
 */
public final class OutboundNode {

    public enum Protocol {
        VLESS,
        HYSTERIA2,
        TROJAN,
        SHADOWSOCKS,
        VMESS,
        WIREGUARD
    }

    public enum Transport {
        TCP,
        GRPC,
        WS,
        XHTTP,
        HTTPUPGRADE,
        QUIC_HYSTERIA2,
        WIREGUARD_UDP
    }

    public enum Security {
        NONE,
        TLS,
        REALITY
    }

    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();
    private static final Pattern UUID_PATTERN = Pattern.compile(
            "\\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\\b"
    );
    private static final Pattern IPV4_PATTERN = Pattern.compile(
            "\\b(?:(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\b"
    );
    private static final Pattern IPV6_PATTERN = Pattern.compile(
            "\\[?[0-9a-fA-F:]*:[0-9a-fA-F:]*:[0-9a-fA-F:.]*\\]?"
    );
    private static final Pattern CONTROL_CHARS = Pattern.compile("[\\p{Cntrl}]");
    private static final Pattern MULTI_SPACE = Pattern.compile("\\s{2,}");
    private static final int MAX_DISPLAY_NAME_LEN = 64;

    private final String id;
    private final String displayName;
    private final Protocol protocol;
    private final Transport transport;
    private final Security security;
    private final String host;
    private final int port;
    private final boolean udpCapable;
    private final boolean allowInsecure;

    private final String credential;
    private final String cipher;
    private final String flow;
    private final int alterId;

    private final String path;
    private final String hostHeader;
    private final String serviceName;
    private final boolean grpcMultiMode;
    private final String xhttpMode;
    private final String xhttpExtraJson;
    private final String tcpHeaderType;

    private final String sni;
    private final List<String> alpn;
    private final String fingerprint;
    private final String realityPublicKey;
    private final String realityShortId;
    private final String realitySpiderX;
    private final String pinnedPeerCertSha256;

    private final String obfsType;
    private final String obfsPassword;
    private final int upMbps;
    private final int downMbps;
    private final String hopPorts;
    private final int hopInterval;

    private final List<String> addresses;
    private final String peerPublicKey;
    private final String preSharedKey;
    private final int mtu;
    private final List<Integer> reserved;

    private OutboundNode(Builder b) {
        this.protocol = Objects.requireNonNull(b.protocol, "protocol must not be null");
        this.transport = Objects.requireNonNull(b.transport, "transport must not be null");
        this.security = Objects.requireNonNull(b.security, "security must not be null");
        this.host = stripIpv6Brackets(nonNullTrimmed(b.host));
        this.port = b.port;
        this.udpCapable = b.udpCapable;
        this.allowInsecure = b.allowInsecure;

        this.credential = nonNull(b.credential);
        this.cipher = nonNullTrimmed(b.cipher);
        this.flow = nonNullTrimmed(b.flow);
        this.alterId = b.alterId;

        this.path = nonNull(b.path);
        this.hostHeader = nonNullTrimmed(b.hostHeader);
        this.serviceName = nonNullTrimmed(b.serviceName);
        this.grpcMultiMode = b.grpcMultiMode;
        this.xhttpMode = nonNullTrimmed(b.xhttpMode);
        this.xhttpExtraJson = b.xhttpExtraJson;
        this.tcpHeaderType = nonNullTrimmed(b.tcpHeaderType);

        this.sni = nonNullTrimmed(b.sni);
        this.alpn = b.alpn == null
                ? Collections.<String>emptyList()
                : Collections.unmodifiableList(new ArrayList<>(b.alpn));
        this.fingerprint = nonNullTrimmed(b.fingerprint);
        this.realityPublicKey = nonNullTrimmed(b.realityPublicKey);
        this.realityShortId = nonNullTrimmed(b.realityShortId);
        this.realitySpiderX = nonNullTrimmed(b.realitySpiderX);
        this.pinnedPeerCertSha256 = nonNullTrimmed(b.pinnedPeerCertSha256);

        this.obfsType = nonNullTrimmed(b.obfsType);
        this.obfsPassword = nonNull(b.obfsPassword);
        this.upMbps = b.upMbps;
        this.downMbps = b.downMbps;
        this.hopPorts = nonNullTrimmed(b.hopPorts);
        this.hopInterval = b.hopInterval;

        this.addresses = b.addresses == null
                ? Collections.<String>emptyList()
                : Collections.unmodifiableList(new ArrayList<>(b.addresses));
        this.peerPublicKey = nonNullTrimmed(b.peerPublicKey);
        this.preSharedKey = nonNullTrimmed(b.preSharedKey);
        this.mtu = b.mtu;
        this.reserved = b.reserved == null
                ? Collections.<Integer>emptyList()
                : Collections.unmodifiableList(new ArrayList<>(b.reserved));

        this.id = computeId(this.protocol, this.host, this.port, this.credential);
        this.displayName = sanitizeDisplayName(b.displayName, this.protocol, this.id);
    }

    public static Builder builder() {
        return new Builder();
    }

    public String getId() {
        return id;
    }

    public String getDisplayName() {
        return displayName;
    }

    public Protocol getProtocol() {
        return protocol;
    }

    public Transport getTransport() {
        return transport;
    }

    public Security getSecurity() {
        return security;
    }

    public String getHost() {
        return host;
    }

    public int getPort() {
        return port;
    }

    public boolean isUdpCapable() {
        return udpCapable;
    }

    public boolean isAllowInsecure() {
        return allowInsecure;
    }

    public String getCredential() {
        return credential;
    }

    public String getCipher() {
        return cipher;
    }

    public String getFlow() {
        return flow;
    }

    public int getAlterId() {
        return alterId;
    }

    public String getPath() {
        return path;
    }

    public String getHostHeader() {
        return hostHeader;
    }

    public String getServiceName() {
        return serviceName;
    }

    public boolean isGrpcMultiMode() {
        return grpcMultiMode;
    }

    public String getXhttpMode() {
        return xhttpMode;
    }

    public String getXhttpExtraJson() {
        return xhttpExtraJson;
    }

    public String getTcpHeaderType() {
        return tcpHeaderType;
    }

    public String getSni() {
        return sni;
    }

    public List<String> getAlpn() {
        return alpn;
    }

    public String getFingerprint() {
        return fingerprint;
    }

    public String getRealityPublicKey() {
        return realityPublicKey;
    }

    public String getRealityShortId() {
        return realityShortId;
    }

    public String getRealitySpiderX() {
        return realitySpiderX;
    }

    public String getPinnedPeerCertSha256() {
        return pinnedPeerCertSha256;
    }

    public String getObfsType() {
        return obfsType;
    }

    public String getObfsPassword() {
        return obfsPassword;
    }

    public int getUpMbps() {
        return upMbps;
    }

    public int getDownMbps() {
        return downMbps;
    }

    public String getHopPorts() {
        return hopPorts;
    }

    public int getHopInterval() {
        return hopInterval;
    }

    public List<String> getAddresses() {
        return addresses;
    }

    public String getPeerPublicKey() {
        return peerPublicKey;
    }

    public String getPreSharedKey() {
        return preSharedKey;
    }

    public int getMtu() {
        return mtu;
    }

    public List<Integer> getReserved() {
        return reserved;
    }

    @Override
    public String toString() {
        return "OutboundNode{"
                + "id='" + id + '\''
                + ", displayName='" + displayName + '\''
                + ", protocol=" + protocol
                + ", transport=" + transport
                + ", security=" + security
                + ", port=" + port
                + ", udpCapable=" + udpCapable
                + ", credential='***'"
                + '}';
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof OutboundNode that)) {
            return false;
        }
        return port == that.port
                && udpCapable == that.udpCapable
                && allowInsecure == that.allowInsecure
                && alterId == that.alterId
                && grpcMultiMode == that.grpcMultiMode
                && upMbps == that.upMbps
                && downMbps == that.downMbps
                && hopInterval == that.hopInterval
                && mtu == that.mtu
                && Objects.equals(id, that.id)
                && Objects.equals(displayName, that.displayName)
                && protocol == that.protocol
                && transport == that.transport
                && security == that.security
                && Objects.equals(host, that.host)
                && Objects.equals(credential, that.credential)
                && Objects.equals(cipher, that.cipher)
                && Objects.equals(flow, that.flow)
                && Objects.equals(path, that.path)
                && Objects.equals(hostHeader, that.hostHeader)
                && Objects.equals(serviceName, that.serviceName)
                && Objects.equals(xhttpMode, that.xhttpMode)
                && Objects.equals(xhttpExtraJson, that.xhttpExtraJson)
                && Objects.equals(tcpHeaderType, that.tcpHeaderType)
                && Objects.equals(sni, that.sni)
                && Objects.equals(alpn, that.alpn)
                && Objects.equals(fingerprint, that.fingerprint)
                && Objects.equals(realityPublicKey, that.realityPublicKey)
                && Objects.equals(realityShortId, that.realityShortId)
                && Objects.equals(realitySpiderX, that.realitySpiderX)
                && Objects.equals(pinnedPeerCertSha256, that.pinnedPeerCertSha256)
                && Objects.equals(obfsType, that.obfsType)
                && Objects.equals(obfsPassword, that.obfsPassword)
                && Objects.equals(hopPorts, that.hopPorts)
                && Objects.equals(addresses, that.addresses)
                && Objects.equals(peerPublicKey, that.peerPublicKey)
                && Objects.equals(preSharedKey, that.preSharedKey)
                && Objects.equals(reserved, that.reserved);
    }

    @Override
    public int hashCode() {
        return Objects.hash(id, displayName, protocol, transport, security, host, port, credential);
    }

    public static String stripIpv6Brackets(String host) {
        if (host == null) {
            return "";
        }
        String trimmed = host.trim();
        if (trimmed.length() >= 2 && trimmed.startsWith("[") && trimmed.endsWith("]")) {
            return trimmed.substring(1, trimmed.length() - 1).trim();
        }
        return trimmed;
    }

    private static String computeId(Protocol protocol, String host, int port, String credential) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            String normalizedHost = host != null ? host.toLowerCase(Locale.ROOT) : "";
            String canonical = protocol.name() + "|" + normalizedHost + "|" + port + "|" + credential;
            byte[] digest = md.digest(canonical.getBytes(StandardCharsets.UTF_8));
            char[] hex = new char[16];
            for (int i = 0; i < 8; i++) {
                int v = digest[i] & 0xFF;
                hex[i * 2] = HEX_CHARS[v >>> 4];
                hex[i * 2 + 1] = HEX_CHARS[v & 0x0F];
            }
            return new String(hex);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private static String sanitizeDisplayName(String rawName, Protocol protocol, String id) {
        String fallback = protocol.name() + "-" + id.substring(0, 6);
        if (rawName == null) {
            return fallback;
        }
        String cleaned = CONTROL_CHARS.matcher(rawName).replaceAll(" ");
        cleaned = UUID_PATTERN.matcher(cleaned).replaceAll(" ");
        cleaned = IPV4_PATTERN.matcher(cleaned).replaceAll(" ");
        cleaned = IPV6_PATTERN.matcher(cleaned).replaceAll(" ");
        cleaned = MULTI_SPACE.matcher(cleaned).replaceAll(" ").trim();
        if (cleaned.isEmpty()) {
            return fallback;
        }
        if (cleaned.length() > MAX_DISPLAY_NAME_LEN) {
            cleaned = cleaned.substring(0, MAX_DISPLAY_NAME_LEN).trim();
        }
        return cleaned.isEmpty() ? fallback : cleaned;
    }

    private static String nonNull(String s) {
        return s == null ? "" : s;
    }

    private static String nonNullTrimmed(String s) {
        return s == null ? "" : s.trim();
    }

    public static final class Builder {
        private String displayName;
        private Protocol protocol;
        private Transport transport = Transport.TCP;
        private Security security = Security.NONE;
        private String host;
        private int port;
        private boolean udpCapable = true;
        private boolean allowInsecure;

        private String credential;
        private String cipher;
        private String flow;
        private int alterId;

        private String path;
        private String hostHeader;
        private String serviceName;
        private boolean grpcMultiMode;
        private String xhttpMode;
        private String xhttpExtraJson;
        private String tcpHeaderType;

        private String sni;
        private List<String> alpn;
        private String fingerprint;
        private String realityPublicKey;
        private String realityShortId;
        private String realitySpiderX;
        private String pinnedPeerCertSha256;

        private String obfsType;
        private String obfsPassword;
        private int upMbps;
        private int downMbps;
        private String hopPorts;
        private int hopInterval;

        private List<String> addresses;
        private String peerPublicKey;
        private String preSharedKey;
        private int mtu;
        private List<Integer> reserved;

        private Builder() {
        }

        public Builder displayName(String displayName) {
            this.displayName = displayName;
            return this;
        }

        public Builder protocol(Protocol protocol) {
            this.protocol = protocol;
            return this;
        }

        public Builder transport(Transport transport) {
            this.transport = transport;
            return this;
        }

        public Builder security(Security security) {
            this.security = security;
            return this;
        }

        public Builder host(String host) {
            this.host = host;
            return this;
        }

        public Builder port(int port) {
            this.port = port;
            return this;
        }

        public Builder udpCapable(boolean udpCapable) {
            this.udpCapable = udpCapable;
            return this;
        }

        public Builder allowInsecure(boolean allowInsecure) {
            this.allowInsecure = allowInsecure;
            return this;
        }

        public Builder credential(String credential) {
            this.credential = credential;
            return this;
        }

        public Builder cipher(String cipher) {
            this.cipher = cipher;
            return this;
        }

        public Builder flow(String flow) {
            this.flow = flow;
            return this;
        }

        public Builder alterId(int alterId) {
            this.alterId = alterId;
            return this;
        }

        public Builder path(String path) {
            this.path = path;
            return this;
        }

        public Builder hostHeader(String hostHeader) {
            this.hostHeader = hostHeader;
            return this;
        }

        public Builder serviceName(String serviceName) {
            this.serviceName = serviceName;
            return this;
        }

        public Builder grpcMultiMode(boolean grpcMultiMode) {
            this.grpcMultiMode = grpcMultiMode;
            return this;
        }

        public Builder xhttpMode(String xhttpMode) {
            this.xhttpMode = xhttpMode;
            return this;
        }

        public Builder xhttpExtraJson(String xhttpExtraJson) {
            this.xhttpExtraJson = xhttpExtraJson;
            return this;
        }

        public Builder tcpHeaderType(String tcpHeaderType) {
            this.tcpHeaderType = tcpHeaderType;
            return this;
        }

        public Builder sni(String sni) {
            this.sni = sni;
            return this;
        }

        public Builder alpn(List<String> alpn) {
            this.alpn = alpn;
            return this;
        }

        public Builder fingerprint(String fingerprint) {
            this.fingerprint = fingerprint;
            return this;
        }

        public Builder realityPublicKey(String realityPublicKey) {
            this.realityPublicKey = realityPublicKey;
            return this;
        }

        public Builder realityShortId(String realityShortId) {
            this.realityShortId = realityShortId;
            return this;
        }

        public Builder realitySpiderX(String realitySpiderX) {
            this.realitySpiderX = realitySpiderX;
            return this;
        }

        public Builder pinnedPeerCertSha256(String pinnedPeerCertSha256) {
            this.pinnedPeerCertSha256 = pinnedPeerCertSha256;
            return this;
        }

        public Builder obfsType(String obfsType) {
            this.obfsType = obfsType;
            return this;
        }

        public Builder obfsPassword(String obfsPassword) {
            this.obfsPassword = obfsPassword;
            return this;
        }

        public Builder upMbps(int upMbps) {
            this.upMbps = upMbps;
            return this;
        }

        public Builder downMbps(int downMbps) {
            this.downMbps = downMbps;
            return this;
        }

        public Builder hopPorts(String hopPorts) {
            this.hopPorts = hopPorts;
            return this;
        }

        public Builder hopInterval(int hopInterval) {
            this.hopInterval = hopInterval;
            return this;
        }

        public Builder addresses(List<String> addresses) {
            this.addresses = addresses;
            return this;
        }

        public Builder peerPublicKey(String peerPublicKey) {
            this.peerPublicKey = peerPublicKey;
            return this;
        }

        public Builder preSharedKey(String preSharedKey) {
            this.preSharedKey = preSharedKey;
            return this;
        }

        public Builder mtu(int mtu) {
            this.mtu = mtu;
            return this;
        }

        public Builder reserved(List<Integer> reserved) {
            this.reserved = reserved;
            return this;
        }

        public OutboundNode build() {
            return new OutboundNode(this);
        }
    }
}
