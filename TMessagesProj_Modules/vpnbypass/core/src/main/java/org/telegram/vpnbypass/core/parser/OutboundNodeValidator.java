package org.telegram.vpnbypass.core.parser;

import org.telegram.vpnbypass.core.model.OutboundNode;
import org.telegram.vpnbypass.core.util.Base64Compat;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Strict security and schema validator for {@link OutboundNode} instances.
 * Rejects invalid ports, malformed credentials/parameters, and SSRF/private/LAN target hosts.
 */
public final class OutboundNodeValidator {

    private static final Set<String> ALLOWED_SHADOWSOCKS_CIPHERS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "aes-128-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm",
            "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305"
    )));

    private static final Pattern HOST_LABEL_PATTERN = Pattern.compile("^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$");
    private static final Pattern TLD_PATTERN = Pattern.compile("^(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})$");
    private static final Pattern HEX_OR_OCTAL_IP_PATTERN = Pattern.compile(
            "^(?:0[xX][0-9A-Fa-f]+|0[0-7]+|\\d+)(?:\\.(?:0[xX][0-9A-Fa-f]+|0[0-7]+|\\d+)){0,3}$"
    );
    private static final Pattern HOP_PORT_TOKEN = Pattern.compile("^(\\d{1,5})(?:-(\\d{1,5}))?$");
    private static final Pattern REALITY_SID_PATTERN = Pattern.compile("^[0-9a-fA-F]{0,16}$");

    private OutboundNodeValidator() {
    }

    public static boolean isSafeAndValid(OutboundNode node) {
        if (node == null) {
            return false;
        }
        if (isForbiddenTargetHost(node.getHost())) {
            return false;
        }
        int port = node.getPort();
        if (port < 1 || port > 65535) {
            return false;
        }
        if (hasControlChars(node.getSni())
                || hasControlChars(node.getFingerprint())
                || hasControlChars(node.getPath())
                || hasControlChars(node.getHostHeader())
                || hasControlChars(node.getServiceName())
                || hasControlChars(node.getFlow())
                || hasControlChars(node.getXhttpMode())
                || hasControlChars(node.getRealitySpiderX())
                || hasControlChars(node.getPinnedPeerCertSha256())
                || hasControlChars(node.getObfsPassword())
                || hasControlChars(node.getHopPorts())
                || hasControlChars(node.getPreSharedKey())) {
            return false;
        }
        for (String alpnItem : node.getAlpn()) {
            if (isEmptyOrControl(alpnItem)) {
                return false;
            }
        }
        for (String addr : node.getAddresses()) {
            if (isEmptyOrControl(addr)) {
                return false;
            }
        }

        if (node.getSecurity() == OutboundNode.Security.REALITY) {
            if (!isValidRealityParams(node)) {
                return false;
            }
        }

        switch (node.getProtocol()) {
            case VLESS:
                if (isEmptyOrControl(node.getCredential())
                        || node.getSecurity() == OutboundNode.Security.NONE) {
                    return false;
                }
                return isValidVlessFlow(node);

            case VMESS:
                if (isEmptyOrControl(node.getCredential()) || node.getAlterId() != 0) {
                    return false;
                }
                String vmessCipher = node.getCipher() != null ? node.getCipher().trim().toLowerCase(Locale.ROOT) : "";
                return !"none".equals(vmessCipher) && !"zero".equals(vmessCipher);

            case TROJAN:
                return !isEmptyOrControl(node.getCredential())
                        && node.getSecurity() != OutboundNode.Security.NONE;

            case SHADOWSOCKS:
                return !isEmptyOrControl(node.getCredential())
                        && !isEmptyOrControl(node.getCipher())
                        && ALLOWED_SHADOWSOCKS_CIPHERS.contains(node.getCipher().trim().toLowerCase(Locale.ROOT));

            case HYSTERIA2:
                if (isEmptyOrControl(node.getCredential())
                        || node.getSecurity() != OutboundNode.Security.TLS) {
                    return false;
                }
                if (!node.getObfsType().isEmpty()) {
                    if (!"salamander".equalsIgnoreCase(node.getObfsType())
                            || isEmptyOrControl(node.getObfsPassword())) {
                        return false;
                    }
                }
                return node.getHopPorts().isEmpty() || isValidHopPorts(node.getHopPorts());

            case WIREGUARD:
                return !isEmptyOrControl(node.getCredential())
                        && !isEmptyOrControl(node.getPeerPublicKey())
                        && !node.getAddresses().isEmpty();

            default:
                return false;
        }
    }

    public static boolean isForbiddenTargetHost(String host) {
        if (host == null) {
            return true;
        }
        String clean = OutboundNode.stripIpv6Brackets(host);
        while (clean.endsWith(".")) {
            clean = clean.substring(0, clean.length() - 1);
        }
        if (clean.isEmpty() || clean.length() > 253) {
            return true;
        }
        for (int i = 0; i < clean.length(); i++) {
            char c = clean.charAt(i);
            if (Character.isWhitespace(c) || c < 0x20 || c == 0x7F
                    || c == '/' || c == '\\' || c == '@' || c == '?' || c == '#'
                    || c == '%' || c == '[' || c == ']') {
                return true;
            }
        }

        String lower = clean.toLowerCase(Locale.ROOT);
        if ("localhost".equals(lower)
                || "ip6-localhost".equals(lower)
                || "broadcasthost".equals(lower)
                || "local".equals(lower)
                || "home.arpa".equals(lower)
                || lower.endsWith(".localhost")
                || lower.endsWith(".local")
                || lower.endsWith(".localdomain")
                || lower.endsWith(".home.arpa")
                || lower.endsWith(".lan")
                || lower.endsWith(".internal")
                || lower.endsWith(".corp")
                || lower.endsWith(".home")) {
            return true;
        }

        if (clean.indexOf(':') >= 0) {
            byte[] ipv6 = parseIpv6Literal(clean);
            return ipv6 == null || isForbiddenIpv6Bytes(ipv6);
        }

        byte[] ipv4 = parseStrictIpv4Literal(clean);
        if (ipv4 != null) {
            return isForbiddenIpv4Bytes(ipv4);
        }

        if (HEX_OR_OCTAL_IP_PATTERN.matcher(clean).matches()) {
            return true;
        }

        return !isValidDomainName(clean);
    }

    private static boolean isValidRealityParams(OutboundNode node) {
        String sid = node.getRealityShortId();
        if (!REALITY_SID_PATTERN.matcher(sid).matches()) {
            return false;
        }
        return isValid32ByteBase64Key(node.getRealityPublicKey());
    }

    private static boolean isValid32ByteBase64Key(String key) {
        if (key == null || key.isEmpty()) {
            return false;
        }
        StringBuilder normalized = new StringBuilder(key.length());
        for (int i = 0; i < key.length(); i++) {
            char c = key.charAt(i);
            if (Character.isWhitespace(c) || c < 0x20 || c == 0x7F) {
                return false;
            }
            if (c == '-') {
                normalized.append('+');
            } else if (c == '_') {
                normalized.append('/');
            } else {
                normalized.append(c);
            }
        }
        while (normalized.length() > 0 && normalized.charAt(normalized.length() - 1) == '=') {
            normalized.setLength(normalized.length() - 1);
        }
        int rem = normalized.length() % 4;
        if (rem == 1) {
            return false;
        }
        if (rem == 2) {
            normalized.append("==");
        } else if (rem == 3) {
            normalized.append('=');
        }
        try {
            byte[] decoded = Base64Compat.decode(normalized.toString());
            return decoded.length == 32;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    private static boolean isValidVlessFlow(OutboundNode node) {
        String flow = node.getFlow();
        if (flow.isEmpty()) {
            return true;
        }
        if (!"xtls-rprx-vision".equals(flow) && !"xtls-rprx-vision-udp443".equals(flow)) {
            return false;
        }
        boolean validSecurity = node.getSecurity() == OutboundNode.Security.TLS
                || node.getSecurity() == OutboundNode.Security.REALITY;
        boolean validTransport = node.getTransport() == OutboundNode.Transport.TCP
                || node.getTransport() == OutboundNode.Transport.XHTTP;
        return validSecurity && validTransport;
    }

    private static boolean isValidDomainName(String domain) {
        String[] labels = domain.split("\\.", -1);
        if (labels.length < 2) {
            return false;
        }
        for (String label : labels) {
            if (!HOST_LABEL_PATTERN.matcher(label).matches()) {
                return false;
            }
        }
        String tld = labels[labels.length - 1];
        return TLD_PATTERN.matcher(tld).matches();
    }

    private static boolean isForbiddenIpv4Bytes(byte[] addr) {
        int b0 = addr[0] & 0xFF;
        int b1 = addr[1] & 0xFF;
        if (b0 == 0 || b0 == 10 || b0 == 127) {
            return true;
        }
        if (b0 == 100 && b1 >= 64 && b1 <= 127) {
            return true;
        }
        if (b0 == 169 && b1 == 254) {
            return true;
        }
        if (b0 == 172 && b1 >= 16 && b1 <= 31) {
            return true;
        }
        if (b0 == 192 && b1 == 168) {
            return true;
        }
        return b0 >= 224;
    }

    private static boolean isForbiddenIpv6Bytes(byte[] addr) {
        boolean allZero = true;
        for (byte b : addr) {
            if (b != 0) {
                allZero = false;
                break;
            }
        }
        if (allZero) {
            return true;
        }

        boolean isLoopback = true;
        for (int i = 0; i < 15; i++) {
            if (addr[i] != 0) {
                isLoopback = false;
                break;
            }
        }
        if (isLoopback && addr[15] == 1) {
            return true;
        }

        int b0 = addr[0] & 0xFF;
        int b1 = addr[1] & 0xFF;
        // fc00::/7 Unique Local IPv6
        if ((b0 & 0xFE) == 0xFC) {
            return true;
        }
        // fe80::/10 Link-Local IPv6
        if (b0 == 0xFE && (b1 & 0xC0) == 0x80) {
            return true;
        }
        // ff00::/8 Multicast
        if (b0 == 0xFF) {
            return true;
        }

        // IPv4-mapped (::ffff:a.b.c.d) or IPv4-compatible (::a.b.c.d)
        boolean prefixZero = true;
        for (int i = 0; i < 10; i++) {
            if (addr[i] != 0) {
                prefixZero = false;
                break;
            }
        }
        if (prefixZero) {
            int p10 = addr[10] & 0xFF;
            int p11 = addr[11] & 0xFF;
            if ((p10 == 0xFF && p11 == 0xFF) || (p10 == 0x00 && p11 == 0x00)) {
                byte[] v4 = new byte[]{addr[12], addr[13], addr[14], addr[15]};
                return isForbiddenIpv4Bytes(v4);
            }
        }

        // NAT64 64:ff9b::/96 (00 64 ff 9b 00 00 00 00 00 00 00 00 + IPv4)
        if (b0 == 0x00 && b1 == 0x64
                && (addr[2] & 0xFF) == 0xFF && (addr[3] & 0xFF) == 0x9B) {
            boolean nat64Zeros = true;
            for (int i = 4; i < 12; i++) {
                if (addr[i] != 0) {
                    nat64Zeros = false;
                    break;
                }
            }
            if (nat64Zeros) {
                byte[] v4 = new byte[]{addr[12], addr[13], addr[14], addr[15]};
                return isForbiddenIpv4Bytes(v4);
            }
        }

        // 6to4 2002::/16 (20 02 + embedded IPv4 in bytes 2..5)
        if (b0 == 0x20 && b1 == 0x02) {
            byte[] v4 = new byte[]{addr[2], addr[3], addr[4], addr[5]};
            return isForbiddenIpv4Bytes(v4);
        }

        return false;
    }

    private static byte[] parseStrictIpv4Literal(String text) {
        String[] parts = text.split("\\.", -1);
        if (parts.length != 4) {
            return null;
        }
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            String part = parts[i];
            if (part.isEmpty() || part.length() > 3) {
                return null;
            }
            if (part.length() > 1 && part.charAt(0) == '0') {
                return null;
            }
            int val = 0;
            for (int j = 0; j < part.length(); j++) {
                char c = part.charAt(j);
                if (c < '0' || c > '9') {
                    return null;
                }
                val = val * 10 + (c - '0');
            }
            if (val > 255) {
                return null;
            }
            out[i] = (byte) val;
        }
        return out;
    }

    private static byte[] parseIpv6Literal(String text) {
        int doubleColon = text.indexOf("::");
        if (doubleColon != text.lastIndexOf("::")) {
            return null;
        }

        String leftPart;
        String rightPart;
        boolean hasCompression = doubleColon >= 0;
        if (hasCompression) {
            leftPart = text.substring(0, doubleColon);
            rightPart = text.substring(doubleColon + 2);
        } else {
            leftPart = text;
            rightPart = "";
        }

        String[] leftTokens = leftPart.isEmpty() ? new String[0] : leftPart.split(":", -1);
        String[] rightTokens = rightPart.isEmpty() ? new String[0] : rightPart.split(":", -1);

        byte[] leftBytes = new byte[16];
        int leftCount = 0;
        for (int i = 0; i < leftTokens.length; i++) {
            String tok = leftTokens[i];
            if (tok.isEmpty()) {
                return null;
            }
            if (tok.indexOf('.') >= 0) {
                if (hasCompression || i != leftTokens.length - 1) {
                    return null;
                }
                byte[] v4 = parseStrictIpv4Literal(tok);
                if (v4 == null || leftCount + 4 > 16) {
                    return null;
                }
                System.arraycopy(v4, 0, leftBytes, leftCount, 4);
                leftCount += 4;
            } else {
                int hextet = parseHextet(tok);
                if (hextet < 0 || leftCount + 2 > 16) {
                    return null;
                }
                leftBytes[leftCount++] = (byte) (hextet >>> 8);
                leftBytes[leftCount++] = (byte) (hextet & 0xFF);
            }
        }

        byte[] rightBytes = new byte[16];
        int rightCount = 0;
        for (int i = 0; i < rightTokens.length; i++) {
            String tok = rightTokens[i];
            if (tok.isEmpty()) {
                return null;
            }
            if (tok.indexOf('.') >= 0) {
                if (i != rightTokens.length - 1) {
                    return null;
                }
                byte[] v4 = parseStrictIpv4Literal(tok);
                if (v4 == null || rightCount + 4 > 16) {
                    return null;
                }
                System.arraycopy(v4, 0, rightBytes, rightCount, 4);
                rightCount += 4;
            } else {
                int hextet = parseHextet(tok);
                if (hextet < 0 || rightCount + 2 > 16) {
                    return null;
                }
                rightBytes[rightCount++] = (byte) (hextet >>> 8);
                rightBytes[rightCount++] = (byte) (hextet & 0xFF);
            }
        }

        if (hasCompression) {
            if (leftCount + rightCount >= 16) {
                return null;
            }
        } else {
            if (leftCount != 16 || rightCount != 0) {
                return null;
            }
        }

        byte[] result = new byte[16];
        System.arraycopy(leftBytes, 0, result, 0, leftCount);
        if (rightCount > 0) {
            System.arraycopy(rightBytes, 0, result, 16 - rightCount, rightCount);
        }
        return result;
    }

    private static int parseHextet(String token) {
        if (token.isEmpty() || token.length() > 4) {
            return -1;
        }
        int val = 0;
        for (int i = 0; i < token.length(); i++) {
            char c = token.charAt(i);
            int digit = Character.digit(c, 16);
            if (digit < 0) {
                return -1;
            }
            val = (val << 4) | digit;
        }
        return val;
    }

    private static boolean isValidHopPorts(String hopPorts) {
        String[] parts = hopPorts.split(",", -1);
        for (String part : parts) {
            String trimmed = part.trim();
            java.util.regex.Matcher m = HOP_PORT_TOKEN.matcher(trimmed);
            if (!m.matches()) {
                return false;
            }
            int p1 = Integer.parseInt(m.group(1));
            if (p1 < 1 || p1 > 65535) {
                return false;
            }
            if (m.group(2) != null) {
                int p2 = Integer.parseInt(m.group(2));
                if (p2 < p1 || p2 > 65535) {
                    return false;
                }
            }
        }
        return true;
    }

    private static boolean isEmptyOrControl(String s) {
        return s == null || s.trim().isEmpty() || hasControlChars(s);
    }

    private static boolean hasControlChars(String s) {
        if (s == null) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                return true;
            }
        }
        return false;
    }
}
