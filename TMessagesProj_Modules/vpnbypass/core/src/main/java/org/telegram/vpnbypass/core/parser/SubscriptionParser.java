package org.telegram.vpnbypass.core.parser;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.snakeyaml.engine.v2.api.Load;
import org.snakeyaml.engine.v2.api.LoadSettings;
import org.snakeyaml.engine.v2.exceptions.YamlEngineException;
import org.telegram.vpnbypass.core.model.OutboundNode;
import org.telegram.vpnbypass.core.util.Base64Compat;

import java.io.UnsupportedEncodingException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Strict, hardened subscription parser supporting VLESS, Hysteria2, Trojan,
 * Shadowsocks (classic &amp; 2022), VMess, WireGuard URIs, dirty Base64 lists,
 * and Clash/Meta YAML (with YAML alias-bomb protection).
 */
public final class SubscriptionParser {

    public static final int MAX_PAYLOAD_BYTES = 2 * 1024 * 1024;

    private static final Gson COMPACT_GSON = new GsonBuilder().disableHtmlEscaping().create();

    private static final Pattern PROXY_SCHEME_PATTERN = Pattern.compile(
            "(?i)(?:vless|vmess|hy2|hysteria2|trojan|ss|wireguard|wg)://"
    );
    private static final Pattern YAML_PROXIES_PATTERN = Pattern.compile("(?m)^\\s*proxies\\s*:");
    private static final Pattern FIRST_INT_PATTERN = Pattern.compile("(\\d+)");

    private static final Set<String> XHTTP_MODES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "auto", "packet-up", "stream-up", "stream-one"
    )));

    private SubscriptionParser() {
    }

    public static List<OutboundNode> parse(byte[] rawPayload) {
        if (rawPayload == null) {
            throw new IllegalArgumentException("Subscription payload must not be null");
        }
        if (rawPayload.length > MAX_PAYLOAD_BYTES) {
            throw new IllegalArgumentException("Subscription payload exceeds 2 MiB limit");
        }

        String text = stripUtf8Bom(new String(rawPayload, StandardCharsets.UTF_8)).trim();
        if (text.isEmpty()) {
            return Collections.emptyList();
        }

        if (looksLikeClashYaml(text)) {
            return parseClashYaml(text);
        }

        if (PROXY_SCHEME_PATTERN.matcher(text).find()) {
            return parseUriLines(text);
        }

        String decoded = tryDecodeDirtyBase64(text);
        if (decoded != null) {
            String cleanDecoded = stripUtf8Bom(decoded).trim();
            if (cleanDecoded.isEmpty()) {
                return Collections.emptyList();
            }
            if (looksLikeClashYaml(cleanDecoded)) {
                return parseClashYaml(cleanDecoded);
            }
            return parseUriLines(cleanDecoded);
        }

        return parseUriLines(text);
    }

    private static boolean looksLikeClashYaml(String text) {
        return YAML_PROXIES_PATTERN.matcher(text).find();
    }

    private static List<OutboundNode> parseUriLines(String text) {
        String[] lines = text.split("\\r?\\n");
        List<OutboundNode> nodes = new ArrayList<>();
        for (String rawLine : lines) {
            String line = rawLine.trim();
            if (line.isEmpty() || line.startsWith("#") || line.startsWith("//")) {
                continue;
            }
            OutboundNode node = parseSingleUri(line);
            if (node != null && OutboundNodeValidator.isSafeAndValid(node)) {
                nodes.add(node);
            }
        }
        return Collections.unmodifiableList(nodes);
    }

    private static OutboundNode parseSingleUri(String line) {
        int schemeIdx = line.indexOf("://");
        if (schemeIdx <= 0) {
            return null;
        }
        String scheme = line.substring(0, schemeIdx).toLowerCase(Locale.ROOT);
        String rest = line.substring(schemeIdx + 3);
        try {
            switch (scheme) {
                case "vless":
                    return parseVlessOrTrojan(OutboundNode.Protocol.VLESS, rest);
                case "trojan":
                    return parseVlessOrTrojan(OutboundNode.Protocol.TROJAN, rest);
                case "hy2":
                case "hysteria2":
                    return parseHysteria2Uri(rest);
                case "ss":
                    return parseShadowsocksUri(rest);
                case "vmess":
                    return parseVmessUri(rest);
                case "wireguard":
                case "wg":
                    return parseWireGuardUri(rest);
                default:
                    return null;
            }
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static OutboundNode parseVlessOrTrojan(OutboundNode.Protocol protocol, String rest) {
        UriParts parts = parseUriParts(rest);
        if (parts == null || parts.userInfo.isEmpty()) {
            return null;
        }
        String credential = urlDecodePreservePlus(parts.userInfo);
        Map<String, String> q = parts.query;

        String rawType = firstNonEmpty(q.get("type"), q.get("net"), "tcp");
        OutboundNode.Transport transport = parseTransport(rawType);
        if (transport == null) {
            return null;
        }

        String defaultSec = protocol == OutboundNode.Protocol.TROJAN ? "tls" : "none";
        String rawSec = firstNonEmpty(q.get("security"), defaultSec);
        OutboundNode.Security security = parseSecurity(rawSec);
        if (security == null) {
            return null;
        }

        boolean allowInsecure = isTruthy(firstNonEmpty(q.get("allowInsecure"), q.get("insecure"), ""));
        String xhttpExtraJson = null;
        if (transport == OutboundNode.Transport.XHTTP && q.containsKey("extra")) {
            xhttpExtraJson = sanitizeXhttpExtra(q.get("extra"));
            if (xhttpExtraJson == null) {
                return null;
            }
        }

        String xhttpMode = "";
        if (transport == OutboundNode.Transport.XHTTP) {
            String rawMode = firstNonEmpty(q.get("mode"), "auto").toLowerCase(Locale.ROOT);
            if (!XHTTP_MODES.contains(rawMode)) {
                return null;
            }
            xhttpMode = rawMode;
        }

        boolean grpcMulti = transport == OutboundNode.Transport.GRPC
                && "multi".equalsIgnoreCase(q.get("mode"));
        String serviceName = transport == OutboundNode.Transport.GRPC
                ? firstNonEmpty(q.get("serviceName"), q.get("path"), "")
                : "";

        return OutboundNode.builder()
                .protocol(protocol)
                .transport(transport)
                .security(security)
                .host(parts.host)
                .port(parts.port)
                .credential(credential)
                .displayName(parts.fragment)
                .allowInsecure(allowInsecure)
                .sni(firstNonEmpty(q.get("sni"), q.get("peer"), ""))
                .alpn(splitCsv(q.get("alpn")))
                .fingerprint(q.get("fp"))
                .flow(protocol == OutboundNode.Protocol.VLESS ? q.get("flow") : "")
                .realityPublicKey(q.get("pbk"))
                .realityShortId(q.get("sid"))
                .realitySpiderX(q.get("spx"))
                .path(q.get("path"))
                .hostHeader(q.get("host"))
                .serviceName(serviceName)
                .grpcMultiMode(grpcMulti)
                .xhttpMode(xhttpMode)
                .xhttpExtraJson(xhttpExtraJson)
                .tcpHeaderType(q.get("headerType"))
                .build();
    }

    private static OutboundNode parseHysteria2Uri(String rest) {
        UriParts parts = parseUriParts(rest);
        if (parts == null || parts.userInfo.isEmpty()) {
            return null;
        }
        String auth = urlDecodePreservePlus(parts.userInfo);
        Map<String, String> q = parts.query;
        boolean allowInsecure = isTruthy(firstNonEmpty(q.get("insecure"), q.get("allowInsecure"), ""));
        List<String> alpn = splitCsv(q.get("alpn"));
        if (alpn.isEmpty()) {
            alpn = Collections.singletonList("h3");
        }
        int upMbps = parseBandwidthMbps(firstNonEmpty(q.get("up"), q.get("upmbps"), ""));
        int downMbps = parseBandwidthMbps(firstNonEmpty(q.get("down"), q.get("downmbps"), ""));

        return OutboundNode.builder()
                .protocol(OutboundNode.Protocol.HYSTERIA2)
                .transport(OutboundNode.Transport.QUIC_HYSTERIA2)
                .security(OutboundNode.Security.TLS)
                .host(parts.host)
                .port(parts.port)
                .udpCapable(true)
                .credential(auth)
                .displayName(parts.fragment)
                .allowInsecure(allowInsecure)
                .sni(firstNonEmpty(q.get("sni"), q.get("peer"), ""))
                .alpn(alpn)
                .fingerprint(q.get("fp"))
                .pinnedPeerCertSha256(firstNonEmpty(q.get("pinSHA256"), q.get("pinsha256"), ""))
                .obfsType(q.get("obfs"))
                .obfsPassword(q.get("obfs-password"))
                .hopPorts(q.get("mport"))
                .upMbps(upMbps)
                .downMbps(downMbps)
                .build();
    }

    private static OutboundNode parseShadowsocksUri(String rest) {
        String body = rest;
        String fragment = "";
        int hashIdx = body.indexOf('#');
        if (hashIdx >= 0) {
            fragment = urlDecodeOnce(body.substring(hashIdx + 1));
            body = body.substring(0, hashIdx);
        }

        if (body.indexOf('@') < 0) {
            // Legacy ss://BASE64(method:password@host:port)
            int qIdx = body.indexOf('?');
            String b64Part = qIdx >= 0 ? body.substring(0, qIdx) : body;
            String decoded = tryDecodeDirtyBase64(b64Part);
            if (decoded == null || decoded.indexOf('@') < 0) {
                return null;
            }
            body = qIdx >= 0 ? decoded + body.substring(qIdx) : decoded;
        }

        UriParts parts = parseUriParts(body);
        if (parts == null || parts.userInfo.isEmpty()) {
            return null;
        }

        String methodAndPass;
        if (parts.userInfo.indexOf(':') >= 0) {
            methodAndPass = urlDecodePreservePlus(parts.userInfo);
        } else {
            String decodedCred = tryDecodeDirtyBase64(parts.userInfo);
            if (decodedCred == null) {
                return null;
            }
            methodAndPass = decodedCred;
        }

        int colonIdx = methodAndPass.indexOf(':');
        if (colonIdx <= 0 || colonIdx == methodAndPass.length() - 1) {
            return null;
        }
        String method = methodAndPass.substring(0, colonIdx).trim();
        String password = methodAndPass.substring(colonIdx + 1);

        return OutboundNode.builder()
                .protocol(OutboundNode.Protocol.SHADOWSOCKS)
                .transport(OutboundNode.Transport.TCP)
                .security(OutboundNode.Security.NONE)
                .host(parts.host)
                .port(parts.port)
                .credential(password)
                .cipher(method)
                .displayName(fragment.isEmpty() ? parts.fragment : fragment)
                .build();
    }

    private static OutboundNode parseVmessUri(String rest) {
        String b64 = rest;
        int hashIdx = b64.indexOf('#');
        if (hashIdx >= 0) {
            b64 = b64.substring(0, hashIdx);
        }
        String jsonText = tryDecodeDirtyBase64(b64);
        if (jsonText == null) {
            return null;
        }
        JsonElement el = JsonParser.parseString(jsonText);
        if (!el.isJsonObject()) {
            return null;
        }
        JsonObject obj = el.getAsJsonObject();
        String host = jsonString(obj, "add");
        int port = jsonInt(obj, "port", -1);
        String uuid = jsonString(obj, "id");
        if (host.isEmpty() || port < 1 || port > 65535 || uuid.isEmpty()) {
            return null;
        }

        OutboundNode.Transport transport = parseTransport(firstNonEmpty(jsonString(obj, "net"), "tcp"));
        if (transport == null) {
            return null;
        }
        String tlsVal = jsonString(obj, "tls");
        OutboundNode.Security security = "tls".equalsIgnoreCase(tlsVal)
                ? OutboundNode.Security.TLS
                : OutboundNode.Security.NONE;

        boolean allowInsecure = jsonBoolean(obj, "allowInsecure") || jsonBoolean(obj, "insecure");
        int alterId = jsonInt(obj, "aid", 0);
        String cipher = firstNonEmpty(jsonString(obj, "scy"), jsonString(obj, "security"), "auto");
        String path = jsonString(obj, "path");
        String serviceName = transport == OutboundNode.Transport.GRPC ? path : "";
        boolean grpcMulti = transport == OutboundNode.Transport.GRPC
                && "multi".equalsIgnoreCase(jsonString(obj, "type"));

        return OutboundNode.builder()
                .protocol(OutboundNode.Protocol.VMESS)
                .transport(transport)
                .security(security)
                .host(host)
                .port(port)
                .credential(uuid)
                .cipher(cipher)
                .alterId(alterId)
                .displayName(jsonString(obj, "ps"))
                .allowInsecure(allowInsecure)
                .sni(firstNonEmpty(jsonString(obj, "sni"), jsonString(obj, "host"), ""))
                .alpn(splitCsv(jsonString(obj, "alpn")))
                .fingerprint(jsonString(obj, "fp"))
                .path(path)
                .hostHeader(jsonString(obj, "host"))
                .serviceName(serviceName)
                .grpcMultiMode(grpcMulti)
                .tcpHeaderType(jsonString(obj, "type"))
                .build();
    }

    private static OutboundNode parseWireGuardUri(String rest) {
        UriParts parts = parseUriParts(rest);
        if (parts == null || parts.userInfo.isEmpty()) {
            return null;
        }
        String secretKey = urlDecodePreservePlus(parts.userInfo);
        Map<String, String> q = parts.query;
        String peerPubKey = firstNonEmpty(q.get("publickey"), q.get("publicKey"), "");
        String psk = firstNonEmpty(q.get("presharedkey"), q.get("psk"), "");
        List<String> addresses = splitCsv(firstNonEmpty(q.get("address"), q.get("ip"), ""));
        int mtu = parsePositiveInt(q.get("mtu"), 1420);
        List<Integer> reserved = parseReservedBytes(q.get("reserved"));

        return OutboundNode.builder()
                .protocol(OutboundNode.Protocol.WIREGUARD)
                .transport(OutboundNode.Transport.WIREGUARD_UDP)
                .security(OutboundNode.Security.NONE)
                .host(parts.host)
                .port(parts.port)
                .udpCapable(true)
                .credential(secretKey)
                .peerPublicKey(peerPubKey)
                .preSharedKey(psk)
                .addresses(addresses)
                .mtu(mtu)
                .reserved(reserved)
                .displayName(parts.fragment)
                .build();
    }

    private static List<OutboundNode> parseClashYaml(String yamlText) {
        LoadSettings settings = LoadSettings.builder()
                .setMaxAliasesForCollections(0)
                .setAllowRecursiveKeys(false)
                .setCodePointLimit(MAX_PAYLOAD_BYTES)
                .build();
        Load load = new Load(settings);
        final Object rootObj;
        try {
            rootObj = load.loadFromString(yamlText);
        } catch (YamlEngineException e) {
            throw new IllegalArgumentException("Rejected unsafe or malformed Clash YAML", e);
        }

        if (!(rootObj instanceof Map<?, ?> rootMap)) {
            return Collections.emptyList();
        }
        Object proxiesObj = rootMap.get("proxies");
        if (!(proxiesObj instanceof List<?> proxyList)) {
            return Collections.emptyList();
        }

        List<OutboundNode> nodes = new ArrayList<>();
        for (Object item : proxyList) {
            if (!(item instanceof Map<?, ?> rawEntry)) {
                continue;
            }
            OutboundNode node = parseClashProxyEntry(rawEntry);
            if (node != null && OutboundNodeValidator.isSafeAndValid(node)) {
                nodes.add(node);
            }
        }
        return Collections.unmodifiableList(nodes);
    }

    private static OutboundNode parseClashProxyEntry(Map<?, ?> entry) {
        String type = mapString(entry, "type").toLowerCase(Locale.ROOT);
        String name = mapString(entry, "name");
        String server = mapString(entry, "server");
        int port = mapInt(entry, "port", -1);
        if (server.isEmpty() || port < 1 || port > 65535) {
            return null;
        }
        boolean allowInsecure = mapBoolean(entry, "skip-cert-verify", false);
        boolean udp = mapBoolean(entry, "udp", true);
        String sni = firstNonEmpty(mapString(entry, "sni"), mapString(entry, "servername"), "");
        String fp = firstNonEmpty(mapString(entry, "client-fingerprint"), mapString(entry, "fingerprint"), "");
        List<String> alpn = mapStringList(entry.get("alpn"));

        try {
            switch (type) {
                case "vless":
                case "trojan": {
                    OutboundNode.Protocol proto = "vless".equals(type)
                            ? OutboundNode.Protocol.VLESS
                            : OutboundNode.Protocol.TROJAN;
                    String cred = proto == OutboundNode.Protocol.VLESS
                            ? mapString(entry, "uuid")
                            : mapString(entry, "password");
                    OutboundNode.Transport transport = parseTransport(firstNonEmpty(mapString(entry, "network"), "tcp"));
                    if (transport == null) {
                        return null;
                    }
                    Map<?, ?> realityOpts = asMap(entry.get("reality-opts"));
                    boolean hasReality = realityOpts != null && !mapString(realityOpts, "public-key").isEmpty();
                    boolean tlsFlag = mapBoolean(entry, "tls", proto == OutboundNode.Protocol.TROJAN);
                    OutboundNode.Security sec = hasReality
                            ? OutboundNode.Security.REALITY
                            : (tlsFlag ? OutboundNode.Security.TLS : OutboundNode.Security.NONE);

                    TransportOpts tOpts = extractClashTransportOpts(entry, transport);
                    return OutboundNode.builder()
                            .protocol(proto)
                            .transport(transport)
                            .security(sec)
                            .host(server)
                            .port(port)
                            .udpCapable(udp)
                            .allowInsecure(allowInsecure)
                            .credential(cred)
                            .displayName(name)
                            .flow(proto == OutboundNode.Protocol.VLESS ? mapString(entry, "flow") : "")
                            .sni(sni)
                            .alpn(alpn)
                            .fingerprint(fp)
                            .realityPublicKey(realityOpts != null ? mapString(realityOpts, "public-key") : "")
                            .realityShortId(realityOpts != null ? mapString(realityOpts, "short-id") : "")
                            .realitySpiderX(realityOpts != null ? mapString(realityOpts, "spider-x") : "")
                            .path(tOpts.path)
                            .hostHeader(tOpts.hostHeader)
                            .serviceName(tOpts.serviceName)
                            .xhttpMode(tOpts.xhttpMode)
                            .build();
                }

                case "hysteria2":
                    return OutboundNode.builder()
                            .protocol(OutboundNode.Protocol.HYSTERIA2)
                            .transport(OutboundNode.Transport.QUIC_HYSTERIA2)
                            .security(OutboundNode.Security.TLS)
                            .host(server)
                            .port(port)
                            .udpCapable(true)
                            .allowInsecure(allowInsecure)
                            .credential(mapString(entry, "password"))
                            .displayName(name)
                            .sni(sni)
                            .alpn(alpn.isEmpty() ? Collections.singletonList("h3") : alpn)
                            .fingerprint(fp)
                            .pinnedPeerCertSha256(mapString(entry, "pin-sha256"))
                            .obfsType(mapString(entry, "obfs"))
                            .obfsPassword(mapString(entry, "obfs-password"))
                            .upMbps(parseBandwidthMbps(mapString(entry, "up")))
                            .downMbps(parseBandwidthMbps(mapString(entry, "down")))
                            .hopPorts(mapString(entry, "ports"))
                            .hopInterval(mapInt(entry, "hop-interval", 0))
                            .build();

                case "ss":
                case "shadowsocks":
                    return OutboundNode.builder()
                            .protocol(OutboundNode.Protocol.SHADOWSOCKS)
                            .transport(OutboundNode.Transport.TCP)
                            .security(OutboundNode.Security.NONE)
                            .host(server)
                            .port(port)
                            .udpCapable(udp)
                            .allowInsecure(allowInsecure)
                            .credential(mapString(entry, "password"))
                            .cipher(mapString(entry, "cipher"))
                            .displayName(name)
                            .build();

                case "vmess": {
                    OutboundNode.Transport transport = parseTransport(firstNonEmpty(mapString(entry, "network"), "tcp"));
                    if (transport == null) {
                        return null;
                    }
                    boolean tlsFlag = mapBoolean(entry, "tls", false);
                    TransportOpts tOpts = extractClashTransportOpts(entry, transport);
                    return OutboundNode.builder()
                            .protocol(OutboundNode.Protocol.VMESS)
                            .transport(transport)
                            .security(tlsFlag ? OutboundNode.Security.TLS : OutboundNode.Security.NONE)
                            .host(server)
                            .port(port)
                            .udpCapable(udp)
                            .allowInsecure(allowInsecure)
                            .credential(mapString(entry, "uuid"))
                            .cipher(firstNonEmpty(mapString(entry, "cipher"), "auto"))
                            .alterId(mapInt(entry, "alterId", 0))
                            .displayName(name)
                            .sni(sni)
                            .alpn(alpn)
                            .fingerprint(fp)
                            .path(tOpts.path)
                            .hostHeader(tOpts.hostHeader)
                            .serviceName(tOpts.serviceName)
                            .build();
                }

                case "wireguard": {
                    List<String> addresses = new ArrayList<>();
                    String ip = mapString(entry, "ip");
                    if (!ip.isEmpty()) {
                        addresses.add(ip.indexOf('/') >= 0 ? ip : ip + "/32");
                    }
                    String ipv6 = mapString(entry, "ipv6");
                    if (!ipv6.isEmpty()) {
                        addresses.add(ipv6.indexOf('/') >= 0 ? ipv6 : ipv6 + "/128");
                    }
                    List<Integer> reserved = parseReservedObject(entry.get("reserved"));
                    return OutboundNode.builder()
                            .protocol(OutboundNode.Protocol.WIREGUARD)
                            .transport(OutboundNode.Transport.WIREGUARD_UDP)
                            .security(OutboundNode.Security.NONE)
                            .host(server)
                            .port(port)
                            .udpCapable(true)
                            .allowInsecure(allowInsecure)
                            .credential(mapString(entry, "private-key"))
                            .peerPublicKey(mapString(entry, "public-key"))
                            .preSharedKey(mapString(entry, "preshared-key"))
                            .addresses(addresses)
                            .mtu(mapInt(entry, "mtu", 1420))
                            .reserved(reserved)
                            .displayName(name)
                            .build();
                }

                default:
                    return null;
            }
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static TransportOpts extractClashTransportOpts(Map<?, ?> entry, OutboundNode.Transport transport) {
        TransportOpts opts = new TransportOpts();
        if (transport == OutboundNode.Transport.WS) {
            Map<?, ?> ws = asMap(entry.get("ws-opts"));
            if (ws != null) {
                opts.path = mapString(ws, "path");
                Map<?, ?> headers = asMap(ws.get("headers"));
                if (headers != null) {
                    opts.hostHeader = firstNonEmpty(mapString(headers, "Host"), mapString(headers, "host"), "");
                }
            }
        } else if (transport == OutboundNode.Transport.GRPC) {
            Map<?, ?> grpc = asMap(entry.get("grpc-opts"));
            if (grpc != null) {
                opts.serviceName = mapString(grpc, "grpc-service-name");
            }
        } else if (transport == OutboundNode.Transport.XHTTP) {
            Map<?, ?> xhttp = asMap(entry.get("xhttp-opts"));
            if (xhttp != null) {
                opts.path = mapString(xhttp, "path");
                opts.hostHeader = mapString(xhttp, "host");
                opts.xhttpMode = firstNonEmpty(mapString(xhttp, "mode"), "auto");
            }
        }
        return opts;
    }

    static String sanitizeXhttpExtra(String rawExtraJson) {
        if (rawExtraJson == null || rawExtraJson.trim().isEmpty()) {
            return null;
        }
        try {
            JsonElement parsed = JsonParser.parseString(rawExtraJson);
            if (!parsed.isJsonObject()) {
                return null;
            }
            JsonObject src = parsed.getAsJsonObject();
            JsonObject clean = new JsonObject();

            if (src.has("xmux") && src.get("xmux").isJsonObject()) {
                clean.add("xmux", src.getAsJsonObject("xmux"));
            }
            if (src.has("headers") && src.get("headers").isJsonObject()) {
                JsonObject cleanHeaders = new JsonObject();
                for (Map.Entry<String, JsonElement> h : src.getAsJsonObject("headers").entrySet()) {
                    if (h.getValue().isJsonPrimitive() || h.getValue().isJsonArray()) {
                        cleanHeaders.add(h.getKey(), h.getValue());
                    }
                }
                clean.add("headers", cleanHeaders);
            }
            copyPrimitiveIfMatch(src, clean, "scMaxEachPostBytes", false);
            copyPrimitiveIfMatch(src, clean, "scMinPostsIntervalMs", false);
            copyPrimitiveIfMatch(src, clean, "noGRPCHeaders", true);
            copyPrimitiveIfMatch(src, clean, "xPaddingBytes", false);
            // downloadSettings and any unknown keys are intentionally excluded

            return COMPACT_GSON.toJson(clean);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static void copyPrimitiveIfMatch(JsonObject src, JsonObject dst, String key, boolean booleanOnly) {
        if (!src.has(key) || !src.get(key).isJsonPrimitive()) {
            return;
        }
        com.google.gson.JsonPrimitive prim = src.getAsJsonPrimitive(key);
        if (booleanOnly) {
            if (prim.isBoolean()) {
                dst.add(key, prim);
            }
        } else if (prim.isNumber() || prim.isString()) {
            dst.add(key, prim);
        }
    }

    private static String tryDecodeDirtyBase64(String input) {
        if (input == null || input.isEmpty()) {
            return null;
        }
        StringBuilder sb = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c == '\uFEFF' || Character.isWhitespace(c)) {
                continue;
            }
            if (c == '-') {
                sb.append('+');
            } else if (c == '_') {
                sb.append('/');
            } else {
                sb.append(c);
            }
        }
        while (sb.length() > 0 && sb.charAt(sb.length() - 1) == '=') {
            sb.setLength(sb.length() - 1);
        }
        int rem = sb.length() % 4;
        if (sb.length() == 0 || rem == 1) {
            return null;
        }
        if (rem == 2) {
            sb.append("==");
        } else if (rem == 3) {
            sb.append('=');
        }
        try {
            byte[] decoded = Base64Compat.decode(sb.toString());
            return new String(decoded, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static UriParts parseUriParts(String raw) {
        String body = raw;
        String fragment = "";
        int hashIdx = body.indexOf('#');
        if (hashIdx >= 0) {
            fragment = urlDecodeOnce(body.substring(hashIdx + 1));
            body = body.substring(0, hashIdx);
        }

        String queryStr = "";
        int qIdx = body.indexOf('?');
        if (qIdx >= 0) {
            queryStr = body.substring(qIdx + 1);
            body = body.substring(0, qIdx);
        }

        int atIdx = body.lastIndexOf('@');
        if (atIdx <= 0 || atIdx == body.length() - 1) {
            return null;
        }
        String userInfo = body.substring(0, atIdx);
        String authority = body.substring(atIdx + 1);

        // Strip optional trailing path from authority (e.g. host:port/)
        int slashIdx = authority.indexOf('/');
        if (slashIdx >= 0) {
            authority = authority.substring(0, slashIdx);
        }

        String host;
        int port;
        if (authority.startsWith("[")) {
            int closeBracket = authority.indexOf(']');
            if (closeBracket <= 1 || closeBracket + 1 >= authority.length()
                    || authority.charAt(closeBracket + 1) != ':') {
                return null;
            }
            host = authority.substring(1, closeBracket);
            port = parsePositiveInt(authority.substring(closeBracket + 2), -1);
        } else {
            int colonIdx = authority.lastIndexOf(':');
            if (colonIdx <= 0 || colonIdx == authority.length() - 1) {
                return null;
            }
            host = authority.substring(0, colonIdx);
            port = parsePositiveInt(authority.substring(colonIdx + 1), -1);
        }

        if (port < 1 || port > 65535) {
            return null;
        }

        Map<String, String> queryMap = parseQuery(queryStr);
        return new UriParts(userInfo, host, port, queryMap, fragment);
    }

    private static Map<String, String> parseQuery(String queryStr) {
        if (queryStr == null || queryStr.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<String, String> map = new HashMap<>();
        String[] pairs = queryStr.split("&");
        for (String pair : pairs) {
            if (pair.isEmpty()) {
                continue;
            }
            int eq = pair.indexOf('=');
            String k = eq >= 0 ? urlDecodeOnce(pair.substring(0, eq)) : urlDecodeOnce(pair);
            String v = eq >= 0 ? urlDecodeOnce(pair.substring(eq + 1)) : "";
            if (!k.isEmpty()) {
                map.put(k, v);
            }
        }
        return map;
    }

    private static String urlDecodeOnce(String s) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        try {
            return URLDecoder.decode(s, "UTF-8");
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException("UTF-8 unsupported", e);
        }
    }

    private static String urlDecodePreservePlus(String s) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        return urlDecodeOnce(s.replace("+", "%2B"));
    }

    private static OutboundNode.Transport parseTransport(String raw) {
        if (raw == null) {
            return null;
        }
        switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "":
            case "tcp":
            case "raw":
                return OutboundNode.Transport.TCP;
            case "grpc":
                return OutboundNode.Transport.GRPC;
            case "ws":
                return OutboundNode.Transport.WS;
            case "xhttp":
            case "splithttp":
                return OutboundNode.Transport.XHTTP;
            case "httpupgrade":
                return OutboundNode.Transport.HTTPUPGRADE;
            default:
                return null;
        }
    }

    private static OutboundNode.Security parseSecurity(String raw) {
        if (raw == null) {
            return null;
        }
        switch (raw.trim().toLowerCase(Locale.ROOT)) {
            case "":
            case "none":
                return OutboundNode.Security.NONE;
            case "tls":
                return OutboundNode.Security.TLS;
            case "reality":
                return OutboundNode.Security.REALITY;
            default:
                return null;
        }
    }

    private static List<String> splitCsv(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return Collections.emptyList();
        }
        String[] parts = raw.split(",");
        List<String> list = new ArrayList<>();
        for (String p : parts) {
            String trimmed = p.trim();
            if (!trimmed.isEmpty()) {
                list.add(trimmed);
            }
        }
        return list;
    }

    private static List<Integer> parseReservedBytes(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return Collections.emptyList();
        }
        String[] parts = raw.split(",");
        if (parts.length != 3) {
            return Collections.emptyList();
        }
        List<Integer> list = new ArrayList<>(3);
        for (String p : parts) {
            int val = parsePositiveInt(p.trim(), -1);
            if (val < 0 || val > 255) {
                return Collections.emptyList();
            }
            list.add(val);
        }
        return list;
    }

    private static List<Integer> parseReservedObject(Object obj) {
        if (obj instanceof List<?> rawList && rawList.size() == 3) {
            List<Integer> out = new ArrayList<>(3);
            for (Object item : rawList) {
                if (!(item instanceof Number num)) {
                    return Collections.emptyList();
                }
                int v = num.intValue();
                if (v < 0 || v > 255) {
                    return Collections.emptyList();
                }
                out.add(v);
            }
            return out;
        }
        return obj != null ? parseReservedBytes(String.valueOf(obj)) : Collections.emptyList();
    }

    private static int parseBandwidthMbps(String raw) {
        if (raw == null || raw.trim().isEmpty()) {
            return 0;
        }
        Matcher m = FIRST_INT_PATTERN.matcher(raw);
        if (m.find()) {
            return parsePositiveInt(m.group(1), 0);
        }
        return 0;
    }

    private static int parsePositiveInt(String raw, int fallback) {
        if (raw == null || raw.trim().isEmpty()) {
            return fallback;
        }
        try {
            return Integer.parseInt(raw.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private static boolean isTruthy(String val) {
        if (val == null) {
            return false;
        }
        String lower = val.trim().toLowerCase(Locale.ROOT);
        return "1".equals(lower) || "true".equals(lower) || "yes".equals(lower);
    }

    private static String stripUtf8Bom(String s) {
        return s.startsWith("\uFEFF") ? s.substring(1) : s;
    }

    private static String firstNonEmpty(String a, String fallback) {
        return (a != null && !a.trim().isEmpty()) ? a.trim() : fallback;
    }

    private static String firstNonEmpty(String a, String b, String fallback) {
        if (a != null && !a.trim().isEmpty()) {
            return a.trim();
        }
        if (b != null && !b.trim().isEmpty()) {
            return b.trim();
        }
        return fallback;
    }

    private static String jsonString(JsonObject obj, String key) {
        if (!obj.has(key) || obj.get(key).isJsonNull()) {
            return "";
        }
        JsonElement el = obj.get(key);
        return el.isJsonPrimitive() ? el.getAsString().trim() : "";
    }

    private static int jsonInt(JsonObject obj, String key, int fallback) {
        if (!obj.has(key) || obj.get(key).isJsonNull()) {
            return fallback;
        }
        JsonElement el = obj.get(key);
        if (el.isJsonPrimitive()) {
            try {
                return el.getAsInt();
            } catch (NumberFormatException ignored) {
                return parsePositiveInt(el.getAsString(), fallback);
            }
        }
        return fallback;
    }

    private static boolean jsonBoolean(JsonObject obj, String key) {
        if (!obj.has(key) || obj.get(key).isJsonNull()) {
            return false;
        }
        JsonElement el = obj.get(key);
        if (!el.isJsonPrimitive()) {
            return false;
        }
        if (el.getAsJsonPrimitive().isBoolean()) {
            return el.getAsBoolean();
        }
        return isTruthy(el.getAsString());
    }

    private static Map<?, ?> asMap(Object obj) {
        return obj instanceof Map<?, ?> m ? m : null;
    }

    private static String mapString(Map<?, ?> map, String key) {
        Object val = map.get(key);
        return val == null ? "" : String.valueOf(val).trim();
    }

    private static int mapInt(Map<?, ?> map, String key, int fallback) {
        Object val = map.get(key);
        if (val instanceof Number n) {
            return n.intValue();
        }
        return val != null ? parsePositiveInt(String.valueOf(val), fallback) : fallback;
    }

    private static boolean mapBoolean(Map<?, ?> map, String key, boolean fallback) {
        Object val = map.get(key);
        if (val instanceof Boolean b) {
            return b;
        }
        return val != null ? isTruthy(String.valueOf(val)) : fallback;
    }

    private static List<String> mapStringList(Object val) {
        if (val instanceof List<?> list) {
            List<String> out = new ArrayList<>();
            for (Object item : list) {
                if (item != null) {
                    String s = String.valueOf(item).trim();
                    if (!s.isEmpty()) {
                        out.add(s);
                    }
                }
            }
            return out;
        }
        if (val instanceof String s) {
            return splitCsv(s);
        }
        return Collections.emptyList();
    }

    private static final class UriParts {
        final String userInfo;
        final String host;
        final int port;
        final Map<String, String> query;
        final String fragment;

        UriParts(String userInfo, String host, int port, Map<String, String> query, String fragment) {
            this.userInfo = userInfo;
            this.host = host;
            this.port = port;
            this.query = query;
            this.fragment = fragment;
        }
    }

    private static final class TransportOpts {
        String path = "";
        String hostHeader = "";
        String serviceName = "";
        String xhttpMode = "";
    }
}
