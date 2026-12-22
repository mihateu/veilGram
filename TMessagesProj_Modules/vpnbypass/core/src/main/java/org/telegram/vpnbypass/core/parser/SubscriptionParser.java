package org.telegram.vpnbypass.core.parser;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;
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
 * Xray JSON configs/arrays, and Clash/Meta YAML (with YAML alias-bomb protection).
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

    private static final Set<String> UTILITY_OUTBOUND_PROTOCOLS = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "freedom", "direct", "blackhole", "dns", "loopback"
    )));

    private static final Set<String> SINGBOX_UTILITY_TYPES = Collections.unmodifiableSet(new HashSet<>(Arrays.asList(
            "direct", "block", "dns", "selector", "urltest", "fallback", "loadbalance"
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

        if (looksLikeJson(text)) {
            return parseXrayJson(text);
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
            if (looksLikeJson(cleanDecoded)) {
                return parseXrayJson(cleanDecoded);
            }
            if (looksLikeClashYaml(cleanDecoded)) {
                return parseClashYaml(cleanDecoded);
            }
            return parseUriLines(cleanDecoded);
        }

        return parseUriLines(text);
    }

    private static boolean looksLikeJson(String text) {
        return text.startsWith("{") || text.startsWith("[");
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
            if (node == null && !line.toLowerCase(Locale.ROOT).startsWith("http")) {
                Matcher m = PROXY_SCHEME_PATTERN.matcher(line);
                if (m.find() && m.start() > 0) {
                    int end = m.start();
                    while (end < line.length()) {
                        char c = line.charAt(end);
                        if (Character.isWhitespace(c) || c == '<' || c == '"' || c == '\'') {
                            break;
                        }
                        end++;
                    }
                    node = parseSingleUri(line.substring(m.start(), end));
                }
            }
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

        boolean allowInsecure = security != OutboundNode.Security.REALITY
                && isTruthy(firstNonEmpty(q.get("allowInsecure"), q.get("insecure"), ""));
        String xhttpExtraJson = null;
        String rawExtra = q.get("extra");
        if (transport == OutboundNode.Transport.XHTTP && rawExtra != null && !rawExtra.trim().isEmpty()) {
            xhttpExtraJson = sanitizeXhttpExtra(rawExtra);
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
            fragment = decodeFragment(body.substring(hashIdx + 1));
            body = body.substring(0, hashIdx);
        }

        if (body.indexOf('@') < 0) {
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

        String plugin = parts.query.get("plugin");
        if (plugin != null && !plugin.trim().isEmpty()) {
            return null;
        }

        String decodedUserInfo = urlDecodePreservePlus(parts.userInfo);
        String methodAndPass;
        if (decodedUserInfo.indexOf(':') >= 0) {
            methodAndPass = decodedUserInfo;
        } else {
            String decodedCred = tryDecodeDirtyBase64(decodedUserInfo);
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

    private static List<OutboundNode> parseXrayJson(String jsonText) {
        final JsonElement root;
        try {
            root = JsonParser.parseString(jsonText);
        } catch (JsonSyntaxException e) {
            return Collections.emptyList();
        }

        List<OutboundNode> nodes = new ArrayList<>();
        if (root.isJsonArray()) {
            for (JsonElement item : root.getAsJsonArray()) {
                if (item != null && item.isJsonObject()) {
                    parseXrayConfigOrOutboundObject(item.getAsJsonObject(), nodes);
                }
            }
        } else if (root.isJsonObject()) {
            parseXrayConfigOrOutboundObject(root.getAsJsonObject(), nodes);
        }
        return Collections.unmodifiableList(nodes);
    }

    private static void parseXrayConfigOrOutboundObject(JsonObject obj, List<OutboundNode> outNodes) {
        if (obj.has("outbounds") && obj.get("outbounds").isJsonArray()) {
            String remarks = jsonString(obj, "remarks");
            JsonArray outbounds = obj.getAsJsonArray("outbounds");
            for (JsonElement el : outbounds) {
                if (el != null && el.isJsonObject()) {
                    JsonObject item = el.getAsJsonObject();
                    OutboundNode node = item.has("protocol")
                            ? parseXrayOutbound(item, remarks)
                            : (item.has("type") ? parseSingboxOutbound(item, remarks) : null);
                    if (node != null && OutboundNodeValidator.isSafeAndValid(node)) {
                        outNodes.add(node);
                    }
                }
            }
        } else if (obj.has("protocol")) {
            OutboundNode node = parseXrayOutbound(obj, jsonString(obj, "remarks"));
            if (node != null && OutboundNodeValidator.isSafeAndValid(node)) {
                outNodes.add(node);
            }
        } else if (obj.has("type")) {
            OutboundNode node = parseSingboxOutbound(obj, jsonString(obj, "remarks"));
            if (node != null && OutboundNodeValidator.isSafeAndValid(node)) {
                outNodes.add(node);
            }
        }
    }

    private static OutboundNode parseSingboxOutbound(JsonObject outbound, String configRemarks) {
        String type = jsonString(outbound, "type").toLowerCase(Locale.ROOT);
        if (type.isEmpty() || SINGBOX_UTILITY_TYPES.contains(type)) {
            return null;
        }
        String displayName = firstNonEmpty(jsonString(outbound, "tag"), configRemarks, "");
        String host = jsonString(outbound, "server");
        int port = jsonInt(outbound, "server_port", -1);

        try {
            switch (type) {
                case "vless":
                case "vmess":
                case "trojan": {
                    OutboundNode.Protocol proto = "vless".equals(type)
                            ? OutboundNode.Protocol.VLESS
                            : ("vmess".equals(type) ? OutboundNode.Protocol.VMESS : OutboundNode.Protocol.TROJAN);
                    String credential = proto == OutboundNode.Protocol.TROJAN
                            ? jsonString(outbound, "password")
                            : jsonString(outbound, "uuid");
                    StreamInfo sInfo = parseSingboxStreamInfo(
                            outbound,
                            proto == OutboundNode.Protocol.TROJAN
                    );
                    if (sInfo == null) {
                        return null;
                    }
                    OutboundNode.Builder b = OutboundNode.builder()
                            .protocol(proto)
                            .transport(sInfo.transport)
                            .security(sInfo.security)
                            .host(host)
                            .port(port)
                            .credential(credential)
                            .displayName(displayName)
                            .allowInsecure(sInfo.security != OutboundNode.Security.REALITY && sInfo.allowInsecure)
                            .sni(sInfo.sni)
                            .alpn(sInfo.alpn)
                            .fingerprint(sInfo.fingerprint)
                            .realityPublicKey(sInfo.realityPublicKey)
                            .realityShortId(sInfo.realityShortId)
                            .realitySpiderX(sInfo.realitySpiderX)
                            .path(sInfo.path)
                            .hostHeader(sInfo.hostHeader)
                            .serviceName(sInfo.serviceName)
                            .grpcMultiMode(sInfo.grpcMultiMode)
                            .xhttpMode(sInfo.xhttpMode)
                            .xhttpExtraJson(sInfo.xhttpExtraJson);
                    if (proto == OutboundNode.Protocol.VLESS) {
                        b.flow(jsonString(outbound, "flow"));
                    } else if (proto == OutboundNode.Protocol.VMESS) {
                        b.alterId(jsonInt(outbound, "alter_id", 0));
                        b.cipher(firstNonEmpty(jsonString(outbound, "security"), "auto"));
                    }
                    return b.build();
                }

                case "shadowsocks": {
                    String plugin = jsonString(outbound, "plugin");
                    if (!plugin.isEmpty()) {
                        return null;
                    }
                    return OutboundNode.builder()
                            .protocol(OutboundNode.Protocol.SHADOWSOCKS)
                            .transport(OutboundNode.Transport.TCP)
                            .security(OutboundNode.Security.NONE)
                            .host(host)
                            .port(port)
                            .credential(jsonString(outbound, "password"))
                            .cipher(jsonString(outbound, "method"))
                            .displayName(displayName)
                            .build();
                }

                case "hysteria2": {
                    StreamInfo sInfo = parseSingboxStreamInfo(outbound, true);
                    if (sInfo == null) {
                        return null;
                    }
                    JsonObject obfs = jsonObject(outbound, "obfs");
                    String obfsType = obfs != null ? jsonString(obfs, "type") : "";
                    String obfsPassword = obfs != null ? jsonString(obfs, "password") : "";
                    String hopPorts = "";
                    if (outbound.has("server_ports")) {
                        JsonElement sp = outbound.get("server_ports");
                        if (sp.isJsonArray()) {
                            List<String> list = jsonStringArray(sp);
                            StringBuilder sb = new StringBuilder();
                            for (int i = 0; i < list.size(); i++) {
                                if (i > 0) {
                                    sb.append(',');
                                }
                                sb.append(list.get(i).replace(':', '-'));
                            }
                            hopPorts = sb.toString();
                        } else if (sp.isJsonPrimitive()) {
                            hopPorts = sp.getAsString().trim().replace(':', '-');
                        }
                    }
                    List<String> alpn = sInfo.alpn.isEmpty() ? Collections.singletonList("h3") : sInfo.alpn;
                    return OutboundNode.builder()
                            .protocol(OutboundNode.Protocol.HYSTERIA2)
                            .transport(OutboundNode.Transport.QUIC_HYSTERIA2)
                            .security(OutboundNode.Security.TLS)
                            .host(host)
                            .port(port)
                            .udpCapable(true)
                            .credential(jsonString(outbound, "password"))
                            .displayName(displayName)
                            .allowInsecure(sInfo.allowInsecure)
                            .sni(sInfo.sni)
                            .alpn(alpn)
                            .fingerprint(sInfo.fingerprint)
                            .obfsType(obfsType)
                            .obfsPassword(obfsPassword)
                            .hopPorts(hopPorts)
                            .hopInterval(parseDurationSeconds(jsonString(outbound, "hop_interval"), 0))
                            .upMbps(jsonInt(outbound, "up_mbps", 0))
                            .downMbps(jsonInt(outbound, "down_mbps", 0))
                            .build();
                }

                case "wireguard": {
                    JsonObject peer0 = firstArrayObject(outbound, "peers");
                    String wgHost = !host.isEmpty() ? host : (peer0 != null ? jsonString(peer0, "server") : "");
                    int wgPort = port > 0 ? port : (peer0 != null ? jsonInt(peer0, "server_port", -1) : -1);
                    String peerPub = firstNonEmpty(
                            jsonString(outbound, "peer_public_key"),
                            peer0 != null ? jsonString(peer0, "public_key") : "",
                            ""
                    );
                    String psk = firstNonEmpty(
                            jsonString(outbound, "pre_shared_key"),
                            peer0 != null ? jsonString(peer0, "pre_shared_key") : "",
                            ""
                    );
                    List<String> addresses = jsonStringArray(outbound.get("local_address"));
                    if (addresses.isEmpty()) {
                        String singleAddr = jsonString(outbound, "local_address");
                        if (!singleAddr.isEmpty()) {
                            addresses = splitCsv(singleAddr);
                        }
                    }
                    JsonElement resEl = outbound.has("reserved")
                            ? outbound.get("reserved")
                            : (peer0 != null ? peer0.get("reserved") : null);
                    List<Integer> reserved = jsonIntArray(resEl);
                    return OutboundNode.builder()
                            .protocol(OutboundNode.Protocol.WIREGUARD)
                            .transport(OutboundNode.Transport.WIREGUARD_UDP)
                            .security(OutboundNode.Security.NONE)
                            .host(wgHost)
                            .port(wgPort)
                            .udpCapable(true)
                            .credential(jsonString(outbound, "private_key"))
                            .peerPublicKey(peerPub)
                            .preSharedKey(psk)
                            .addresses(addresses)
                            .mtu(jsonInt(outbound, "mtu", 1420))
                            .reserved(reserved)
                            .displayName(displayName)
                            .build();
                }

                default:
                    return null;
            }
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static StreamInfo parseSingboxStreamInfo(JsonObject outbound, boolean defaultTls) {
        StreamInfo info = new StreamInfo();
        JsonObject transport = jsonObject(outbound, "transport");
        if (transport == null) {
            info.transport = OutboundNode.Transport.TCP;
        } else {
            String tType = firstNonEmpty(jsonString(transport, "type"), "tcp").toLowerCase(Locale.ROOT);
            info.transport = parseTransport(tType);
            if (info.transport == null) {
                return null;
            }
            if (info.transport == OutboundNode.Transport.WS) {
                info.path = jsonString(transport, "path");
                JsonObject headers = jsonObject(transport, "headers");
                if (headers != null) {
                    info.hostHeader = firstNonEmpty(jsonString(headers, "Host"), jsonString(headers, "host"), "");
                }
            } else if (info.transport == OutboundNode.Transport.HTTPUPGRADE) {
                info.path = jsonString(transport, "path");
                info.hostHeader = jsonString(transport, "host");
                if (info.hostHeader.isEmpty()) {
                    JsonObject headers = jsonObject(transport, "headers");
                    if (headers != null) {
                        info.hostHeader = firstNonEmpty(jsonString(headers, "Host"), jsonString(headers, "host"), "");
                    }
                }
            } else if (info.transport == OutboundNode.Transport.GRPC) {
                info.serviceName = jsonString(transport, "service_name");
            } else if (info.transport == OutboundNode.Transport.XHTTP) {
                info.path = jsonString(transport, "path");
                info.hostHeader = jsonString(transport, "host");
                String mode = firstNonEmpty(jsonString(transport, "mode"), "auto").toLowerCase(Locale.ROOT);
                if (!XHTTP_MODES.contains(mode)) {
                    return null;
                }
                info.xhttpMode = mode;
            }
        }

        JsonObject tls = jsonObject(outbound, "tls");
        if (tls == null) {
            info.security = defaultTls ? OutboundNode.Security.TLS : OutboundNode.Security.NONE;
            return info;
        }
        boolean tlsEnabled = tls.has("enabled") ? jsonBoolean(tls, "enabled") : true;
        if (!tlsEnabled && !defaultTls) {
            info.security = OutboundNode.Security.NONE;
            return info;
        }

        info.sni = jsonString(tls, "server_name");
        info.alpn = jsonStringArray(tls.get("alpn"));
        JsonObject utls = jsonObject(tls, "utls");
        if (utls != null && (!utls.has("enabled") || jsonBoolean(utls, "enabled"))) {
            info.fingerprint = jsonString(utls, "fingerprint");
        }

        JsonObject reality = jsonObject(tls, "reality");
        if (reality != null && (!reality.has("enabled") || jsonBoolean(reality, "enabled"))
                && !jsonString(reality, "public_key").isEmpty()) {
            info.security = OutboundNode.Security.REALITY;
            info.allowInsecure = false;
            info.realityPublicKey = jsonString(reality, "public_key");
            info.realityShortId = jsonString(reality, "short_id");
        } else {
            info.security = OutboundNode.Security.TLS;
            info.allowInsecure = jsonBoolean(tls, "insecure");
        }
        return info;
    }

    private static int parseDurationSeconds(String raw, int fallback) {
        if (raw == null || raw.trim().isEmpty()) {
            return fallback;
        }
        Matcher m = FIRST_INT_PATTERN.matcher(raw);
        return m.find() ? parsePositiveInt(m.group(1), fallback) : fallback;
    }

    private static OutboundNode parseXrayOutbound(JsonObject outbound, String configRemarks) {
        String protoStr = jsonString(outbound, "protocol").toLowerCase(Locale.ROOT);
        if (protoStr.isEmpty() || UTILITY_OUTBOUND_PROTOCOLS.contains(protoStr)) {
            return null;
        }
        JsonObject settings = jsonObject(outbound, "settings");
        if (settings == null) {
            return null;
        }
        JsonObject stream = jsonObject(outbound, "streamSettings");
        String displayName = firstNonEmpty(configRemarks, jsonString(outbound, "tag"), "");

        try {
            switch (protoStr) {
                case "vless":
                    return parseXrayVlessOrVmess(OutboundNode.Protocol.VLESS, settings, stream, displayName);
                case "vmess":
                    return parseXrayVlessOrVmess(OutboundNode.Protocol.VMESS, settings, stream, displayName);
                case "trojan":
                    return parseXrayTrojan(settings, stream, displayName);
                case "shadowsocks":
                    return parseXrayShadowsocks(settings, stream, displayName);
                case "hysteria":
                    return parseXrayHysteria2(settings, stream, displayName);
                case "wireguard":
                    return parseXrayWireGuard(settings, displayName);
                default:
                    return null;
            }
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    private static OutboundNode parseXrayVlessOrVmess(
            OutboundNode.Protocol protocol,
            JsonObject settings,
            JsonObject stream,
            String displayName
    ) {
        JsonObject server = firstArrayObject(settings, "vnext");
        if (server == null) {
            return null;
        }
        String host = jsonString(server, "address");
        int port = jsonInt(server, "port", -1);
        JsonObject user = firstArrayObject(server, "users");
        if (user == null) {
            return null;
        }
        String id = jsonString(user, "id");
        StreamInfo sInfo = parseXrayStreamInfo(stream, "tcp", "none");
        if (sInfo == null) {
            return null;
        }

        OutboundNode.Builder b = OutboundNode.builder()
                .protocol(protocol)
                .transport(sInfo.transport)
                .security(sInfo.security)
                .host(host)
                .port(port)
                .credential(id)
                .displayName(displayName)
                .allowInsecure(sInfo.security != OutboundNode.Security.REALITY && sInfo.allowInsecure)
                .sni(sInfo.sni)
                .alpn(sInfo.alpn)
                .fingerprint(sInfo.fingerprint)
                .realityPublicKey(sInfo.realityPublicKey)
                .realityShortId(sInfo.realityShortId)
                .realitySpiderX(sInfo.realitySpiderX)
                .pinnedPeerCertSha256(sInfo.pinnedPeerCertSha256)
                .path(sInfo.path)
                .hostHeader(sInfo.hostHeader)
                .serviceName(sInfo.serviceName)
                .grpcMultiMode(sInfo.grpcMultiMode)
                .xhttpMode(sInfo.xhttpMode)
                .xhttpExtraJson(sInfo.xhttpExtraJson);

        if (protocol == OutboundNode.Protocol.VLESS) {
            b.flow(jsonString(user, "flow"));
        } else {
            b.alterId(jsonInt(user, "alterId", 0));
            b.cipher(firstNonEmpty(jsonString(user, "security"), "auto"));
        }
        return b.build();
    }

    private static OutboundNode parseXrayTrojan(JsonObject settings, JsonObject stream, String displayName) {
        JsonObject server = firstArrayObject(settings, "servers");
        if (server == null) {
            return null;
        }
        StreamInfo sInfo = parseXrayStreamInfo(stream, "tcp", "tls");
        if (sInfo == null) {
            return null;
        }
        return OutboundNode.builder()
                .protocol(OutboundNode.Protocol.TROJAN)
                .transport(sInfo.transport)
                .security(sInfo.security)
                .host(jsonString(server, "address"))
                .port(jsonInt(server, "port", -1))
                .credential(jsonString(server, "password"))
                .displayName(displayName)
                .allowInsecure(sInfo.security != OutboundNode.Security.REALITY && sInfo.allowInsecure)
                .sni(sInfo.sni)
                .alpn(sInfo.alpn)
                .fingerprint(sInfo.fingerprint)
                .realityPublicKey(sInfo.realityPublicKey)
                .realityShortId(sInfo.realityShortId)
                .realitySpiderX(sInfo.realitySpiderX)
                .pinnedPeerCertSha256(sInfo.pinnedPeerCertSha256)
                .path(sInfo.path)
                .hostHeader(sInfo.hostHeader)
                .serviceName(sInfo.serviceName)
                .grpcMultiMode(sInfo.grpcMultiMode)
                .xhttpMode(sInfo.xhttpMode)
                .xhttpExtraJson(sInfo.xhttpExtraJson)
                .build();
    }

    private static OutboundNode parseXrayShadowsocks(JsonObject settings, JsonObject stream, String displayName) {
        JsonObject server = firstArrayObject(settings, "servers");
        if (server == null) {
            return null;
        }
        StreamInfo sInfo = parseXrayStreamInfo(stream, "tcp", "none");
        if (sInfo == null) {
            return null;
        }
        return OutboundNode.builder()
                .protocol(OutboundNode.Protocol.SHADOWSOCKS)
                .transport(sInfo.transport)
                .security(sInfo.security)
                .host(jsonString(server, "address"))
                .port(jsonInt(server, "port", -1))
                .credential(jsonString(server, "password"))
                .cipher(jsonString(server, "method"))
                .displayName(displayName)
                .allowInsecure(sInfo.allowInsecure)
                .build();
    }

    private static OutboundNode parseXrayHysteria2(JsonObject settings, JsonObject stream, String displayName) {
        int version = jsonInt(settings, "version", 2);
        if (version != 2 || stream == null) {
            return null;
        }
        JsonObject hySettings = jsonObject(stream, "hysteriaSettings");
        if (hySettings == null) {
            return null;
        }
        int hyVer = jsonInt(hySettings, "version", 2);
        if (hyVer != 2) {
            return null;
        }
        StreamInfo sInfo = parseXrayStreamInfo(stream, "hysteria", "tls");
        if (sInfo == null) {
            return null;
        }
        List<String> alpn = sInfo.alpn.isEmpty() ? Collections.singletonList("h3") : sInfo.alpn;
        return OutboundNode.builder()
                .protocol(OutboundNode.Protocol.HYSTERIA2)
                .transport(OutboundNode.Transport.QUIC_HYSTERIA2)
                .security(OutboundNode.Security.TLS)
                .host(jsonString(settings, "address"))
                .port(jsonInt(settings, "port", -1))
                .udpCapable(true)
                .credential(jsonString(hySettings, "auth"))
                .displayName(displayName)
                .allowInsecure(sInfo.allowInsecure)
                .sni(sInfo.sni)
                .alpn(alpn)
                .fingerprint(sInfo.fingerprint)
                .pinnedPeerCertSha256(sInfo.pinnedPeerCertSha256)
                .obfsType(sInfo.obfsType)
                .obfsPassword(sInfo.obfsPassword)
                .hopPorts(sInfo.hopPorts)
                .hopInterval(sInfo.hopInterval)
                .upMbps(sInfo.upMbps)
                .downMbps(sInfo.downMbps)
                .build();
    }

    private static OutboundNode parseXrayWireGuard(JsonObject settings, String displayName) {
        JsonObject peer = firstArrayObject(settings, "peers");
        if (peer == null) {
            return null;
        }
        String endpoint = jsonString(peer, "endpoint");
        HostPort hp = parseHostPort(endpoint);
        if (hp == null) {
            return null;
        }
        List<String> addresses = jsonStringArray(settings.get("address"));
        List<Integer> reserved = jsonIntArray(settings.get("reserved"));
        return OutboundNode.builder()
                .protocol(OutboundNode.Protocol.WIREGUARD)
                .transport(OutboundNode.Transport.WIREGUARD_UDP)
                .security(OutboundNode.Security.NONE)
                .host(hp.host)
                .port(hp.port)
                .udpCapable(true)
                .credential(jsonString(settings, "secretKey"))
                .peerPublicKey(jsonString(peer, "publicKey"))
                .preSharedKey(jsonString(peer, "preSharedKey"))
                .addresses(addresses)
                .mtu(jsonInt(settings, "mtu", 1420))
                .reserved(reserved)
                .displayName(displayName)
                .build();
    }

    private static StreamInfo parseXrayStreamInfo(JsonObject stream, String defaultNet, String defaultSec) {
        StreamInfo info = new StreamInfo();
        String net = stream != null ? firstNonEmpty(jsonString(stream, "network"), defaultNet) : defaultNet;
        if ("hysteria".equalsIgnoreCase(net)) {
            info.transport = OutboundNode.Transport.QUIC_HYSTERIA2;
        } else {
            info.transport = parseTransport(net);
            if (info.transport == null) {
                return null;
            }
        }

        String secStr = stream != null ? firstNonEmpty(jsonString(stream, "security"), defaultSec) : defaultSec;
        info.security = parseSecurity(secStr);
        if (info.security == null) {
            return null;
        }
        if (stream == null) {
            return info;
        }

        JsonObject tls = jsonObject(stream, "tlsSettings");
        if (tls != null) {
            info.allowInsecure = jsonBoolean(tls, "allowInsecure");
            info.sni = jsonString(tls, "serverName");
            info.alpn = jsonStringArray(tls.get("alpn"));
            info.fingerprint = jsonString(tls, "fingerprint");
            info.pinnedPeerCertSha256 = jsonString(tls, "pinnedPeerCertSha256");
        }

        JsonObject reality = jsonObject(stream, "realitySettings");
        if (reality != null) {
            if (info.sni.isEmpty()) {
                info.sni = jsonString(reality, "serverName");
            }
            if (info.fingerprint.isEmpty()) {
                info.fingerprint = jsonString(reality, "fingerprint");
            }
            info.realityPublicKey = jsonString(reality, "publicKey");
            info.realityShortId = jsonString(reality, "shortId");
            info.realitySpiderX = jsonString(reality, "spiderX");
        }

        JsonObject ws = jsonObject(stream, "wsSettings");
        if (ws != null) {
            info.path = jsonString(ws, "path");
            info.hostHeader = jsonString(ws, "host");
            if (info.hostHeader.isEmpty()) {
                JsonObject headers = jsonObject(ws, "headers");
                if (headers != null) {
                    info.hostHeader = firstNonEmpty(jsonString(headers, "Host"), jsonString(headers, "host"), "");
                }
            }
        }

        JsonObject grpc = jsonObject(stream, "grpcSettings");
        if (grpc != null) {
            info.serviceName = jsonString(grpc, "serviceName");
            info.grpcMultiMode = jsonBoolean(grpc, "multiMode");
        }

        JsonObject hu = jsonObject(stream, "httpupgradeSettings");
        if (hu != null) {
            info.path = jsonString(hu, "path");
            info.hostHeader = jsonString(hu, "host");
        }

        JsonObject xhttp = jsonObject(stream, "xhttpSettings");
        if (xhttp == null) {
            xhttp = jsonObject(stream, "splithttpSettings");
        }
        if (xhttp != null) {
            info.path = jsonString(xhttp, "path");
            info.hostHeader = jsonString(xhttp, "host");
            String mode = firstNonEmpty(jsonString(xhttp, "mode"), "auto").toLowerCase(Locale.ROOT);
            if (!XHTTP_MODES.contains(mode)) {
                return null;
            }
            info.xhttpMode = mode;
            if (xhttp.has("extra") && !xhttp.get("extra").isJsonNull()) {
                info.xhttpExtraJson = sanitizeXhttpExtra(COMPACT_GSON.toJson(xhttp.get("extra")));
                if (info.xhttpExtraJson == null) {
                    return null;
                }
            }
        } else if (info.transport == OutboundNode.Transport.XHTTP) {
            info.xhttpMode = "auto";
        }

        JsonObject finalmask = jsonObject(stream, "finalmask");
        if (finalmask != null) {
            if (finalmask.has("udp") && finalmask.get("udp").isJsonArray()) {
                for (JsonElement maskEl : finalmask.getAsJsonArray("udp")) {
                    if (maskEl == null || !maskEl.isJsonObject()) {
                        continue;
                    }
                    JsonObject mask = maskEl.getAsJsonObject();
                    String type = jsonString(mask, "type").toLowerCase(Locale.ROOT);
                    JsonObject maskSettings = jsonObject(mask, "settings");
                    if (maskSettings == null) {
                        continue;
                    }
                    if ("salamander".equals(type)) {
                        info.obfsType = "salamander";
                        info.obfsPassword = jsonString(maskSettings, "password");
                    } else if ("udphop".equals(type)) {
                        info.hopPorts = firstNonEmpty(
                                jsonString(maskSettings, "remotePorts"),
                                jsonString(maskSettings, "port"),
                                ""
                        );
                        info.hopInterval = jsonInt(maskSettings, "interval", 0);
                    }
                }
            }
            JsonObject quicParams = jsonObject(finalmask, "quicParams");
            if (quicParams != null) {
                info.upMbps = parseBandwidthMbps(jsonString(quicParams, "brutalUp"));
                info.downMbps = parseBandwidthMbps(jsonString(quicParams, "brutalDown"));
                JsonObject udpHop = jsonObject(quicParams, "udpHop");
                if (udpHop == null) {
                    udpHop = jsonObject(quicParams, "udphop");
                }
                if (udpHop != null) {
                    String ports = firstNonEmpty(
                            jsonString(udpHop, "ports"),
                            jsonString(udpHop, "remotePorts"),
                            ""
                    );
                    if (!ports.isEmpty()) {
                        info.hopPorts = ports;
                    }
                    int interval = jsonInt(udpHop, "interval", 0);
                    if (interval > 0) {
                        info.hopInterval = interval;
                    }
                }
            }
        }
        return info;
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
        boolean allowInsecure = mapBoolean(entry, "skip-cert-verify", false);
        boolean udp = mapBoolean(entry, "udp", true);
        String sni = firstNonEmpty(mapString(entry, "sni"), mapString(entry, "servername"), "");
        String fp = firstNonEmpty(mapString(entry, "client-fingerprint"), mapString(entry, "fingerprint"), "");
        List<String> alpn = mapStringList(entry.get("alpn"));

        try {
            if (!"wireguard".equals(type) && (server.isEmpty() || port < 1 || port > 65535)) {
                return null;
            }
            switch (type) {
                case "vless":
                case "trojan": {
                    OutboundNode.Protocol proto = "vless".equals(type)
                            ? OutboundNode.Protocol.VLESS
                            : OutboundNode.Protocol.TROJAN;
                    String cred = proto == OutboundNode.Protocol.VLESS
                            ? mapString(entry, "uuid")
                            : mapString(entry, "password");
                    OutboundNode.Transport transport = parseClashTransport(entry);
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
                    if (tOpts == null) {
                        return null;
                    }
                    return OutboundNode.builder()
                            .protocol(proto)
                            .transport(transport)
                            .security(sec)
                            .host(server)
                            .port(port)
                            .udpCapable(udp)
                            .allowInsecure(sec != OutboundNode.Security.REALITY && allowInsecure)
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
                            .xhttpExtraJson(tOpts.xhttpExtraJson)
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
                    OutboundNode.Transport transport = parseClashTransport(entry);
                    if (transport == null) {
                        return null;
                    }
                    boolean tlsFlag = mapBoolean(entry, "tls", false);
                    TransportOpts tOpts = extractClashTransportOpts(entry, transport);
                    if (tOpts == null) {
                        return null;
                    }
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
                            .xhttpMode(tOpts.xhttpMode)
                            .xhttpExtraJson(tOpts.xhttpExtraJson)
                            .build();
                }

                case "wireguard": {
                    Map<?, ?> peer0 = firstMapElement(entry.get("peers"));
                    String wgServer = !server.isEmpty() ? server : (peer0 != null ? mapString(peer0, "server") : "");
                    int wgPort = port > 0 ? port : (peer0 != null ? mapInt(peer0, "port", -1) : -1);
                    if (wgServer.isEmpty() || wgPort < 1 || wgPort > 65535) {
                        return null;
                    }
                    String peerPub = firstNonEmpty(
                            mapString(entry, "public-key"),
                            peer0 != null ? mapString(peer0, "public-key") : "",
                            ""
                    );
                    String psk = firstNonEmpty(
                            mapString(entry, "pre-shared-key"),
                            mapString(entry, "preshared-key"),
                            ""
                    );
                    if (psk.isEmpty() && peer0 != null) {
                        psk = firstNonEmpty(
                                mapString(peer0, "pre-shared-key"),
                                mapString(peer0, "preshared-key"),
                                ""
                        );
                    }
                    List<String> addresses = new ArrayList<>();
                    String ip = mapString(entry, "ip");
                    if (!ip.isEmpty()) {
                        addresses.add(ip.indexOf('/') >= 0 ? ip : ip + "/32");
                    }
                    String ipv6 = mapString(entry, "ipv6");
                    if (!ipv6.isEmpty()) {
                        addresses.add(ipv6.indexOf('/') >= 0 ? ipv6 : ipv6 + "/128");
                    }
                    Object reservedObj = entry.containsKey("reserved")
                            ? entry.get("reserved")
                            : (peer0 != null ? peer0.get("reserved") : null);
                    List<Integer> reserved = parseReservedObject(reservedObj);
                    return OutboundNode.builder()
                            .protocol(OutboundNode.Protocol.WIREGUARD)
                            .transport(OutboundNode.Transport.WIREGUARD_UDP)
                            .security(OutboundNode.Security.NONE)
                            .host(wgServer)
                            .port(wgPort)
                            .udpCapable(true)
                            .allowInsecure(allowInsecure)
                            .credential(mapString(entry, "private-key"))
                            .peerPublicKey(peerPub)
                            .preSharedKey(psk)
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

    private static OutboundNode.Transport parseClashTransport(Map<?, ?> entry) {
        OutboundNode.Transport transport = parseTransport(firstNonEmpty(mapString(entry, "network"), "tcp"));
        if (transport == OutboundNode.Transport.WS) {
            Map<?, ?> ws = asMap(entry.get("ws-opts"));
            if (ws != null && mapBoolean(ws, "v2ray-http-upgrade", false)) {
                return OutboundNode.Transport.HTTPUPGRADE;
            }
        }
        return transport;
    }

    private static TransportOpts extractClashTransportOpts(Map<?, ?> entry, OutboundNode.Transport transport) {
        TransportOpts opts = new TransportOpts();
        if (transport == OutboundNode.Transport.WS || transport == OutboundNode.Transport.HTTPUPGRADE) {
            Map<?, ?> ws = asMap(entry.get("ws-opts"));
            Map<?, ?> hu = asMap(entry.get("httpupgrade-opts"));
            Map<?, ?> chosen = hu != null ? hu : ws;
            if (chosen != null) {
                opts.path = mapString(chosen, "path");
                opts.hostHeader = mapString(chosen, "host");
                if (opts.hostHeader.isEmpty()) {
                    Map<?, ?> headers = asMap(chosen.get("headers"));
                    if (headers != null) {
                        opts.hostHeader = firstNonEmpty(mapString(headers, "Host"), mapString(headers, "host"), "");
                    }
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
                String mode = firstNonEmpty(mapString(xhttp, "mode"), "auto").toLowerCase(Locale.ROOT);
                if (!XHTTP_MODES.contains(mode)) {
                    return null;
                }
                opts.xhttpMode = mode;
                if (xhttp.containsKey("extra") && xhttp.get("extra") != null) {
                    opts.xhttpExtraJson = sanitizeXhttpExtra(COMPACT_GSON.toJson(xhttp.get("extra")));
                    if (opts.xhttpExtraJson == null) {
                        return null;
                    }
                }
            } else {
                opts.xhttpMode = "auto";
            }
        }
        return opts;
    }

    static String sanitizeXhttpExtra(String rawExtraJson) {
        if (rawExtraJson == null || rawExtraJson.trim().isEmpty() || rawExtraJson.length() > 8192) {
            return null;
        }
        try {
            JsonElement parsed = JsonParser.parseString(rawExtraJson);
            if (!parsed.isJsonObject()) {
                return null;
            }
            JsonObject src = parsed.getAsJsonObject();
            JsonObject clean = new JsonObject();

            if (src.has("xmux") && !src.get("xmux").isJsonNull()) {
                if (!src.get("xmux").isJsonObject()) {
                    return null;
                }
                JsonObject sanitizedXmux = sanitizeBoundedSubObject(src.getAsJsonObject("xmux"));
                if (sanitizedXmux == null) {
                    return null;
                }
                clean.add("xmux", sanitizedXmux);
            }
            if (src.has("headers") && !src.get("headers").isJsonNull()) {
                if (!src.get("headers").isJsonObject()) {
                    return null;
                }
                JsonObject sanitizedHeaders = sanitizeBoundedSubObject(src.getAsJsonObject("headers"));
                if (sanitizedHeaders == null) {
                    return null;
                }
                clean.add("headers", sanitizedHeaders);
            }
            if (!copyPrimitiveIfMatch(src, clean, "scMaxEachPostBytes", false)
                    || !copyPrimitiveIfMatch(src, clean, "scMinPostsIntervalMs", false)
                    || !copyPrimitiveIfMatch(src, clean, "noGRPCHeaders", true)
                    || !copyPrimitiveIfMatch(src, clean, "xPaddingBytes", false)) {
                return null;
            }

            return COMPACT_GSON.toJson(clean);
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static JsonObject sanitizeBoundedSubObject(JsonObject srcObj) {
        if (srcObj.size() > 32) {
            return null;
        }
        JsonObject out = new JsonObject();
        for (Map.Entry<String, JsonElement> entry : srcObj.entrySet()) {
            String key = entry.getKey();
            if (key == null || hasControlChars(key)) {
                return null;
            }
            JsonElement val = entry.getValue();
            if (val == null || val.isJsonNull()) {
                continue;
            }
            if (!isValidBoundedValue(val, 1)) {
                return null;
            }
            out.add(key, val);
        }
        return out;
    }

    private static boolean isValidBoundedValue(JsonElement el, int remainingDepth) {
        if (el.isJsonPrimitive()) {
            com.google.gson.JsonPrimitive prim = el.getAsJsonPrimitive();
            return !prim.isString() || !hasControlChars(prim.getAsString());
        }
        if (remainingDepth <= 0) {
            return false;
        }
        if (el.isJsonArray()) {
            JsonArray arr = el.getAsJsonArray();
            if (arr.size() > 32) {
                return false;
            }
            for (JsonElement item : arr) {
                if (item == null || item.isJsonNull() || !isValidBoundedValue(item, remainingDepth - 1)) {
                    return false;
                }
            }
            return true;
        }
        if (el.isJsonObject()) {
            JsonObject obj = el.getAsJsonObject();
            if (obj.size() > 32) {
                return false;
            }
            for (Map.Entry<String, JsonElement> entry : obj.entrySet()) {
                String k = entry.getKey();
                if (k == null || hasControlChars(k)) {
                    return false;
                }
                JsonElement v = entry.getValue();
                if (v == null || v.isJsonNull()) {
                    continue;
                }
                if (!isValidBoundedValue(v, remainingDepth - 1)) {
                    return false;
                }
            }
            return true;
        }
        return false;
    }

    private static boolean hasControlChars(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < 0x20 || c == 0x7F) {
                return true;
            }
        }
        return false;
    }

    private static boolean copyPrimitiveIfMatch(JsonObject src, JsonObject dst, String key, boolean booleanOnly) {
        if (!src.has(key) || !src.get(key).isJsonPrimitive()) {
            return true;
        }
        com.google.gson.JsonPrimitive prim = src.getAsJsonPrimitive(key);
        if (booleanOnly) {
            if (prim.isBoolean()) {
                dst.add(key, prim);
            }
            return true;
        }
        if (prim.isString()) {
            if (hasControlChars(prim.getAsString())) {
                return false;
            }
            dst.add(key, prim);
        } else if (prim.isNumber()) {
            dst.add(key, prim);
        }
        return true;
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
            fragment = decodeFragment(body.substring(hashIdx + 1));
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

        int slashIdx = authority.indexOf('/');
        if (slashIdx >= 0) {
            authority = authority.substring(0, slashIdx);
        }

        HostPort hp = parseHostPort(authority);
        if (hp == null) {
            return null;
        }

        Map<String, String> queryMap = parseQuery(queryStr);
        return new UriParts(userInfo, hp.host, hp.port, queryMap, fragment);
    }

    private static HostPort parseHostPort(String authority) {
        if (authority == null || authority.isEmpty()) {
            return null;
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
        return new HostPort(host, port);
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
            String k = eq >= 0 ? urlDecodePreservePlus(pair.substring(0, eq)) : urlDecodePreservePlus(pair);
            String v = eq >= 0 ? urlDecodePreservePlus(pair.substring(eq + 1)) : "";
            if (!k.isEmpty()) {
                map.put(k, v);
            }
        }
        return map;
    }

    private static String decodeFragment(String rawFragment) {
        if (rawFragment == null || rawFragment.isEmpty()) {
            return "";
        }
        try {
            return urlDecodePreservePlus(rawFragment);
        } catch (IllegalArgumentException e) {
            return rawFragment;
        }
    }

    private static String urlDecodePreservePlus(String s) {
        if (s == null || s.isEmpty()) {
            return "";
        }
        try {
            return URLDecoder.decode(s.replace("+", "%2B"), "UTF-8");
        } catch (UnsupportedEncodingException e) {
            throw new IllegalStateException("UTF-8 unsupported", e);
        }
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

    private static JsonObject jsonObject(JsonObject obj, String key) {
        if (obj == null || !obj.has(key) || !obj.get(key).isJsonObject()) {
            return null;
        }
        return obj.getAsJsonObject(key);
    }

    private static JsonObject firstArrayObject(JsonObject obj, String key) {
        if (obj == null || !obj.has(key) || !obj.get(key).isJsonArray()) {
            return null;
        }
        JsonArray arr = obj.getAsJsonArray(key);
        if (arr.size() == 0 || !arr.get(0).isJsonObject()) {
            return null;
        }
        return arr.get(0).getAsJsonObject();
    }

    private static List<String> jsonStringArray(JsonElement el) {
        if (el == null || !el.isJsonArray()) {
            return Collections.emptyList();
        }
        List<String> out = new ArrayList<>();
        for (JsonElement item : el.getAsJsonArray()) {
            if (item != null && item.isJsonPrimitive()) {
                String s = item.getAsString().trim();
                if (!s.isEmpty()) {
                    out.add(s);
                }
            }
        }
        return out;
    }

    private static List<Integer> jsonIntArray(JsonElement el) {
        if (el == null || !el.isJsonArray()) {
            return Collections.emptyList();
        }
        List<Integer> out = new ArrayList<>();
        for (JsonElement item : el.getAsJsonArray()) {
            if (item != null && item.isJsonPrimitive()) {
                try {
                    out.add(item.getAsInt());
                } catch (NumberFormatException ignored) {
                    return Collections.emptyList();
                }
            }
        }
        return out;
    }

    private static String jsonString(JsonObject obj, String key) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
            return "";
        }
        JsonElement el = obj.get(key);
        return el.isJsonPrimitive() ? el.getAsString().trim() : "";
    }

    private static int jsonInt(JsonObject obj, String key, int fallback) {
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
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
        if (obj == null || !obj.has(key) || obj.get(key).isJsonNull()) {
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

    private static Map<?, ?> firstMapElement(Object obj) {
        if (obj instanceof List<?> list && !list.isEmpty()) {
            return asMap(list.get(0));
        }
        return null;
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

    private static final class HostPort {
        final String host;
        final int port;

        HostPort(String host, int port) {
            this.host = host;
            this.port = port;
        }
    }

    private static final class TransportOpts {
        String path = "";
        String hostHeader = "";
        String serviceName = "";
        String xhttpMode = "";
        String xhttpExtraJson;
    }

    private static final class StreamInfo {
        OutboundNode.Transport transport = OutboundNode.Transport.TCP;
        OutboundNode.Security security = OutboundNode.Security.NONE;
        boolean allowInsecure;
        String sni = "";
        List<String> alpn = Collections.emptyList();
        String fingerprint = "";
        String realityPublicKey = "";
        String realityShortId = "";
        String realitySpiderX = "";
        String pinnedPeerCertSha256 = "";
        String path = "";
        String hostHeader = "";
        String serviceName = "";
        boolean grpcMultiMode;
        String xhttpMode = "";
        String xhttpExtraJson;
        String obfsType = "";
        String obfsPassword = "";
        String hopPorts = "";
        int hopInterval;
        int upMbps;
        int downMbps;
    }
}
