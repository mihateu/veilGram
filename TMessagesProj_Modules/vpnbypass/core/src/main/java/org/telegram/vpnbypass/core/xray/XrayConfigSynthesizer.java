package org.telegram.vpnbypass.core.xray;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.telegram.vpnbypass.core.model.OutboundNode;
import org.telegram.vpnbypass.core.parser.OutboundNodeValidator;
import org.telegram.vpnbypass.core.security.SessionCredentials;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Synthesizes hardened, minimal Xray-core v25/v26 JSON configurations from validated
 * {@link OutboundNode} instances and ephemeral {@link SessionCredentials}.
 */
public final class XrayConfigSynthesizer {

    private static final Gson GSON = new GsonBuilder().disableHtmlEscaping().setPrettyPrinting().create();

    // Do NOT add "::ffff:0:0/96" here: Xray-core's infra/conf converts IPv4-mapped IPv6 CIDRs
    // to 4-byte IPv4 and rejects /96 ("invalid network mask for router: 96"), while Xray
    // automatically unwraps ::ffff:x.x.x.x destinations to IPv4 before CIDR matching.
    private static final List<String> PRIVATE_IP_CIDRS = Collections.unmodifiableList(Arrays.asList(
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
    ));

    private static final List<String> PRIVATE_DOMAINS = Collections.unmodifiableList(Arrays.asList(
            "localhost",
            "domain:local",
            "home.arpa",
            "domain:home.arpa",
            "domain:lan",
            "domain:internal",
            "domain:localdomain"
    ));

    private static final Set<String> XHTTP_EXTRA_WHITELIST = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "xmux",
            "headers",
            "scMaxEachPostBytes",
            "scMinPostsIntervalMs",
            "noGRPCHeaders",
            "xPaddingBytes"
    )));

    private XrayConfigSynthesizer() {
    }

    public static String synthesizeOperationalConfig(
            OutboundNode node,
            SessionCredentials creds,
            boolean enableHttpInbound
    ) {
        if (creds == null) {
            throw new IllegalArgumentException("SessionCredentials must not be null");
        }
        if (!OutboundNodeValidator.isSafeAndValid(node)) {
            throw new IllegalArgumentException("OutboundNode failed safety and schema validation");
        }

        JsonObject root = new JsonObject();
        root.add("log", buildSilentLog());

        JsonArray inbounds = new JsonArray();
        inbounds.add(buildSocksInbound("socks-in", creds.getSocksPort(), creds));
        if (enableHttpInbound && creds.getHttpPort() > 0) {
            inbounds.add(buildHttpInbound("http-in", creds.getHttpPort(), creds));
        }
        root.add("inbounds", inbounds);

        JsonArray outbounds = new JsonArray();
        outbounds.add(buildOutbound("proxy-out", node));
        outbounds.add(buildBlackholeOutbound());
        root.add("outbounds", outbounds);

        JsonObject routing = new JsonObject();
        routing.addProperty("domainStrategy", "IPIfNonMatch");
        JsonArray rules = new JsonArray();
        rules.add(buildBlockPrivateIpRule());
        rules.add(buildBlockPrivateDomainRule());
        routing.add("rules", rules);
        root.add("routing", routing);

        return GSON.toJson(root);
    }

    public static String synthesizeMultiProbeConfig(
            List<OutboundNode> candidates,
            List<Integer> localPorts,
            SessionCredentials creds
    ) {
        if (creds == null) {
            throw new IllegalArgumentException("SessionCredentials must not be null");
        }
        if (candidates == null || localPorts == null
                || candidates.isEmpty()
                || candidates.size() != localPorts.size()) {
            throw new IllegalArgumentException("candidates and localPorts must be non-empty and equal size");
        }

        Set<Integer> seenPorts = new HashSet<>();
        for (int i = 0; i < candidates.size(); i++) {
            if (!OutboundNodeValidator.isSafeAndValid(candidates.get(i))) {
                throw new IllegalArgumentException("Candidate node at index " + i + " failed validation");
            }
            Integer portObj = localPorts.get(i);
            if (portObj == null || portObj < 1 || portObj > 65535 || !seenPorts.add(portObj)) {
                throw new IllegalArgumentException("Invalid or duplicate local port at index " + i);
            }
        }

        JsonObject root = new JsonObject();
        root.add("log", buildSilentLog());

        JsonArray inbounds = new JsonArray();
        JsonArray outbounds = new JsonArray();
        JsonArray rules = new JsonArray();
        rules.add(buildBlockPrivateIpRule());
        rules.add(buildBlockPrivateDomainRule());

        for (int i = 0; i < candidates.size(); i++) {
            String inTag = "probe-in-" + i;
            String outTag = "candidate-out-" + i;
            inbounds.add(buildSocksInbound(inTag, localPorts.get(i), creds));
            outbounds.add(buildOutbound(outTag, candidates.get(i)));

            JsonObject routeRule = new JsonObject();
            routeRule.addProperty("type", "field");
            JsonArray inboundTags = new JsonArray();
            inboundTags.add(inTag);
            routeRule.add("inboundTag", inboundTags);
            routeRule.addProperty("outboundTag", outTag);
            rules.add(routeRule);
        }

        outbounds.add(buildBlackholeOutbound());

        root.add("inbounds", inbounds);
        root.add("outbounds", outbounds);

        JsonObject routing = new JsonObject();
        routing.addProperty("domainStrategy", "IPIfNonMatch");
        routing.add("rules", rules);
        root.add("routing", routing);

        return GSON.toJson(root);
    }

    private static JsonObject buildSilentLog() {
        JsonObject log = new JsonObject();
        log.addProperty("loglevel", "none");
        log.addProperty("access", "none");
        log.addProperty("error", "");
        return log;
    }

    private static JsonObject buildSocksInbound(String tag, int port, SessionCredentials creds) {
        JsonObject inbound = new JsonObject();
        inbound.addProperty("tag", tag);
        inbound.addProperty("listen", creds.getHost());
        inbound.addProperty("port", port);
        inbound.addProperty("protocol", "socks");

        JsonObject settings = new JsonObject();
        settings.addProperty("auth", "password");
        settings.add("accounts", buildAccountsArray(creds));
        settings.addProperty("udp", true);
        settings.addProperty("ip", creds.getHost());
        inbound.add("settings", settings);
        return inbound;
    }

    private static JsonObject buildHttpInbound(String tag, int port, SessionCredentials creds) {
        JsonObject inbound = new JsonObject();
        inbound.addProperty("tag", tag);
        inbound.addProperty("listen", creds.getHost());
        inbound.addProperty("port", port);
        inbound.addProperty("protocol", "http");

        JsonObject settings = new JsonObject();
        settings.add("accounts", buildAccountsArray(creds));
        settings.addProperty("allowTransparent", false);
        inbound.add("settings", settings);
        return inbound;
    }

    private static JsonArray buildAccountsArray(SessionCredentials creds) {
        JsonArray accounts = new JsonArray();
        JsonObject acct = new JsonObject();
        acct.addProperty("user", creds.getUsername());
        acct.addProperty("pass", creds.getPassword());
        accounts.add(acct);
        return accounts;
    }

    private static JsonObject buildBlackholeOutbound() {
        JsonObject blackhole = new JsonObject();
        blackhole.addProperty("tag", "block-private");
        blackhole.addProperty("protocol", "blackhole");
        blackhole.add("settings", new JsonObject());
        return blackhole;
    }

    private static JsonObject buildBlockPrivateIpRule() {
        JsonObject rule = new JsonObject();
        rule.addProperty("type", "field");
        JsonArray ipArr = new JsonArray();
        for (String cidr : PRIVATE_IP_CIDRS) {
            ipArr.add(cidr);
        }
        rule.add("ip", ipArr);
        rule.addProperty("outboundTag", "block-private");
        return rule;
    }

    private static JsonObject buildBlockPrivateDomainRule() {
        JsonObject rule = new JsonObject();
        rule.addProperty("type", "field");
        JsonArray domArr = new JsonArray();
        for (String dom : PRIVATE_DOMAINS) {
            domArr.add(dom);
        }
        rule.add("domain", domArr);
        rule.addProperty("outboundTag", "block-private");
        return rule;
    }

    private static JsonObject buildOutbound(String tag, OutboundNode node) {
        JsonObject out = new JsonObject();
        out.addProperty("tag", tag);

        switch (node.getProtocol()) {
            case VLESS:
                out.addProperty("protocol", "vless");
                out.add("settings", buildVlessSettings(node));
                out.add("streamSettings", buildStandardStreamSettings(node));
                break;

            case HYSTERIA2:
                out.addProperty("protocol", "hysteria");
                out.add("settings", buildHysteria2Settings(node));
                out.add("streamSettings", buildHysteria2StreamSettings(node));
                break;

            case TROJAN:
                out.addProperty("protocol", "trojan");
                out.add("settings", buildTrojanSettings(node));
                out.add("streamSettings", buildStandardStreamSettings(node));
                break;

            case SHADOWSOCKS:
                out.addProperty("protocol", "shadowsocks");
                out.add("settings", buildShadowsocksSettings(node));
                out.add("streamSettings", buildStandardStreamSettings(node));
                break;

            case VMESS:
                out.addProperty("protocol", "vmess");
                out.add("settings", buildVmessSettings(node));
                out.add("streamSettings", buildStandardStreamSettings(node));
                break;

            case WIREGUARD:
                out.addProperty("protocol", "wireguard");
                out.add("settings", buildWireGuardSettings(node));
                break;

            default:
                throw new IllegalArgumentException("Unsupported protocol: " + node.getProtocol());
        }
        return out;
    }

    private static JsonObject buildVlessSettings(OutboundNode node) {
        JsonObject user = new JsonObject();
        user.addProperty("id", node.getCredential());
        user.addProperty("encryption", "none");
        if (!node.getFlow().isEmpty()) {
            user.addProperty("flow", node.getFlow());
        }

        JsonArray users = new JsonArray();
        users.add(user);

        JsonObject server = new JsonObject();
        server.addProperty("address", node.getHost());
        server.addProperty("port", node.getPort());
        server.add("users", users);

        JsonArray vnext = new JsonArray();
        vnext.add(server);

        JsonObject settings = new JsonObject();
        settings.add("vnext", vnext);
        return settings;
    }

    private static JsonObject buildVmessSettings(OutboundNode node) {
        JsonObject user = new JsonObject();
        user.addProperty("id", node.getCredential());
        String sec = node.getCipher().isEmpty() ? "auto" : node.getCipher();
        user.addProperty("security", sec);

        JsonArray users = new JsonArray();
        users.add(user);

        JsonObject server = new JsonObject();
        server.addProperty("address", node.getHost());
        server.addProperty("port", node.getPort());
        server.add("users", users);

        JsonArray vnext = new JsonArray();
        vnext.add(server);

        JsonObject settings = new JsonObject();
        settings.add("vnext", vnext);
        return settings;
    }

    private static JsonObject buildTrojanSettings(OutboundNode node) {
        JsonObject server = new JsonObject();
        server.addProperty("address", node.getHost());
        server.addProperty("port", node.getPort());
        server.addProperty("password", node.getCredential());

        JsonArray servers = new JsonArray();
        servers.add(server);

        JsonObject settings = new JsonObject();
        settings.add("servers", servers);
        return settings;
    }

    private static JsonObject buildShadowsocksSettings(OutboundNode node) {
        JsonObject server = new JsonObject();
        server.addProperty("address", node.getHost());
        server.addProperty("port", node.getPort());
        server.addProperty("method", node.getCipher());
        server.addProperty("password", node.getCredential());

        JsonArray servers = new JsonArray();
        servers.add(server);

        JsonObject settings = new JsonObject();
        settings.add("servers", servers);
        return settings;
    }

    private static JsonObject buildHysteria2Settings(OutboundNode node) {
        JsonObject settings = new JsonObject();
        settings.addProperty("version", 2);
        settings.addProperty("address", node.getHost());
        settings.addProperty("port", node.getPort());
        return settings;
    }

    private static JsonObject buildHysteria2StreamSettings(OutboundNode node) {
        JsonObject stream = new JsonObject();
        stream.addProperty("network", "hysteria");
        stream.addProperty("security", "tls");

        JsonObject tlsSettings = new JsonObject();
        String serverName = !node.getSni().isEmpty() ? node.getSni() : node.getHost();
        tlsSettings.addProperty("serverName", serverName);
        JsonArray alpnArr = new JsonArray();
        if (node.getAlpn().isEmpty()) {
            alpnArr.add("h3");
        } else {
            for (String a : node.getAlpn()) {
                alpnArr.add(a);
            }
        }
        tlsSettings.add("alpn", alpnArr);
        tlsSettings.addProperty("allowInsecure", node.isAllowInsecure());
        if (!node.getFingerprint().isEmpty()) {
            tlsSettings.addProperty("fingerprint", node.getFingerprint());
        }
        if (!node.getPinnedPeerCertSha256().isEmpty()) {
            tlsSettings.addProperty("pinnedPeerCertSha256", node.getPinnedPeerCertSha256());
        }
        stream.add("tlsSettings", tlsSettings);

        JsonObject hySettings = new JsonObject();
        hySettings.addProperty("version", 2);
        hySettings.addProperty("auth", node.getCredential());
        stream.add("hysteriaSettings", hySettings);

        boolean hasSalamander = "salamander".equalsIgnoreCase(node.getObfsType())
                && !node.getObfsPassword().isEmpty();
        boolean hasHop = !node.getHopPorts().isEmpty();
        boolean hasBrutal = node.getUpMbps() > 0 || node.getDownMbps() > 0;
        if (hasSalamander || hasHop || hasBrutal) {
            JsonObject finalmask = new JsonObject();
            if (hasSalamander) {
                JsonArray udpMasks = new JsonArray();
                JsonObject salSettings = new JsonObject();
                salSettings.addProperty("password", node.getObfsPassword());
                JsonObject salMask = new JsonObject();
                salMask.addProperty("type", "salamander");
                salMask.add("settings", salSettings);
                udpMasks.add(salMask);
                finalmask.add("udp", udpMasks);
            }
            if (hasBrutal || hasHop) {
                JsonObject quicParams = new JsonObject();
                if (hasBrutal) {
                    quicParams.addProperty("congestion", "brutal");
                    if (node.getUpMbps() > 0) {
                        quicParams.addProperty("brutalUp", node.getUpMbps() + " mbps");
                    }
                    if (node.getDownMbps() > 0) {
                        quicParams.addProperty("brutalDown", node.getDownMbps() + " mbps");
                    }
                }
                if (hasHop) {
                    JsonObject udpHop = new JsonObject();
                    udpHop.addProperty("ports", node.getHopPorts());
                    int interval = node.getHopInterval() > 0 ? Math.max(5, node.getHopInterval()) : 30;
                    udpHop.addProperty("interval", interval);
                    quicParams.add("udpHop", udpHop);
                }
                finalmask.add("quicParams", quicParams);
            }
            stream.add("finalmask", finalmask);
        }
        return stream;
    }

    private static JsonObject buildWireGuardSettings(OutboundNode node) {
        JsonObject settings = new JsonObject();
        settings.addProperty("secretKey", node.getCredential());

        JsonArray addresses = new JsonArray();
        for (String addr : node.getAddresses()) {
            addresses.add(addr);
        }
        settings.add("address", addresses);

        JsonObject peer = new JsonObject();
        peer.addProperty("endpoint", formatHostPort(node.getHost(), node.getPort()));
        peer.addProperty("publicKey", node.getPeerPublicKey());
        if (!node.getPreSharedKey().isEmpty()) {
            peer.addProperty("preSharedKey", node.getPreSharedKey());
        }
        JsonArray peers = new JsonArray();
        peers.add(peer);
        settings.add("peers", peers);

        settings.addProperty("mtu", node.getMtu() > 0 ? node.getMtu() : 1420);
        if (!node.getReserved().isEmpty()) {
            JsonArray reserved = new JsonArray();
            for (Integer b : node.getReserved()) {
                reserved.add(b);
            }
            settings.add("reserved", reserved);
        }
        return settings;
    }

    private static JsonObject buildStandardStreamSettings(OutboundNode node) {
        JsonObject stream = new JsonObject();
        String network = mapNetworkName(node.getTransport());
        stream.addProperty("network", network);

        switch (node.getTransport()) {
            case GRPC: {
                JsonObject grpc = new JsonObject();
                grpc.addProperty("serviceName", node.getServiceName());
                grpc.addProperty("multiMode", node.isGrpcMultiMode());
                stream.add("grpcSettings", grpc);
                break;
            }
            case WS: {
                JsonObject ws = new JsonObject();
                ws.addProperty("path", node.getPath().isEmpty() ? "/" : node.getPath());
                if (!node.getHostHeader().isEmpty()) {
                    ws.addProperty("host", node.getHostHeader());
                }
                stream.add("wsSettings", ws);
                break;
            }
            case XHTTP: {
                JsonObject xhttp = new JsonObject();
                xhttp.addProperty("path", node.getPath().isEmpty() ? "/" : node.getPath());
                if (!node.getHostHeader().isEmpty()) {
                    xhttp.addProperty("host", node.getHostHeader());
                }
                xhttp.addProperty("mode", node.getXhttpMode().isEmpty() ? "auto" : node.getXhttpMode());
                if (node.getXhttpExtraJson() != null && !node.getXhttpExtraJson().isEmpty()) {
                    JsonObject extra = filterXhttpExtra(node.getXhttpExtraJson());
                    if (extra != null) {
                        xhttp.add("extra", extra);
                    }
                }
                stream.add("xhttpSettings", xhttp);
                break;
            }
            case HTTPUPGRADE: {
                JsonObject hu = new JsonObject();
                hu.addProperty("path", node.getPath().isEmpty() ? "/" : node.getPath());
                if (!node.getHostHeader().isEmpty()) {
                    hu.addProperty("host", node.getHostHeader());
                }
                stream.add("httpupgradeSettings", hu);
                break;
            }
            case TCP:
            default:
                break;
        }

        if (node.getSecurity() == OutboundNode.Security.TLS) {
            stream.addProperty("security", "tls");
            JsonObject tls = new JsonObject();
            String sni = !node.getSni().isEmpty() ? node.getSni() : node.getHost();
            tls.addProperty("serverName", sni);
            tls.addProperty("allowInsecure", node.isAllowInsecure());
            if (!node.getAlpn().isEmpty()) {
                JsonArray alpnArr = new JsonArray();
                for (String a : node.getAlpn()) {
                    alpnArr.add(a);
                }
                tls.add("alpn", alpnArr);
            }
            if (!node.getFingerprint().isEmpty()) {
                tls.addProperty("fingerprint", node.getFingerprint());
            }
            stream.add("tlsSettings", tls);
        } else if (node.getSecurity() == OutboundNode.Security.REALITY) {
            stream.addProperty("security", "reality");
            JsonObject reality = new JsonObject();
            String sni = !node.getSni().isEmpty() ? node.getSni() : node.getHost();
            reality.addProperty("serverName", sni);
            reality.addProperty("fingerprint", node.getFingerprint().isEmpty() ? "chrome" : node.getFingerprint());
            reality.addProperty("publicKey", normalizeRealityPublicKey(node.getRealityPublicKey()));
            reality.addProperty("shortId", normalizeRealityShortId(node.getRealityShortId()));
            reality.addProperty("spiderX", node.getRealitySpiderX().isEmpty() ? "/" : node.getRealitySpiderX());
            stream.add("realitySettings", reality);
        } else {
            stream.addProperty("security", "none");
        }

        return stream;
    }

    private static JsonObject filterXhttpExtra(String json) {
        try {
            JsonElement parsed = JsonParser.parseString(json);
            if (!parsed.isJsonObject()) {
                return null;
            }
            JsonObject src = parsed.getAsJsonObject();
            JsonObject out = new JsonObject();
            for (String key : XHTTP_EXTRA_WHITELIST) {
                if (src.has(key)) {
                    out.add(key, src.get(key));
                }
            }
            return out;
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static String mapNetworkName(OutboundNode.Transport transport) {
        switch (transport) {
            case GRPC:
                return "grpc";
            case WS:
                return "ws";
            case XHTTP:
                return "xhttp";
            case HTTPUPGRADE:
                return "httpupgrade";
            case TCP:
            default:
                return "tcp";
        }
    }

    private static String normalizeRealityPublicKey(String rawKey) {
        if (rawKey == null || rawKey.isEmpty()) {
            return "";
        }
        String urlSafe = rawKey.trim().replace('+', '-').replace('/', '_');
        int end = urlSafe.length();
        while (end > 0 && urlSafe.charAt(end - 1) == '=') {
            end--;
        }
        return urlSafe.substring(0, end);
    }

    private static String normalizeRealityShortId(String rawSid) {
        if (rawSid == null || rawSid.isEmpty()) {
            return "";
        }
        String trimmed = rawSid.trim();
        if ((trimmed.length() % 2) != 0 && trimmed.length() < 16) {
            return "0" + trimmed;
        }
        return trimmed;
    }

    private static String formatHostPort(String host, int port) {
        if (host.indexOf(':') >= 0) {
            return "[" + host + "]:" + port;
        }
        return host + ":" + port;
    }
}
