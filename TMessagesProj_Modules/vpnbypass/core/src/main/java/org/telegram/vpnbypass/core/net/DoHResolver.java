package org.telegram.vpnbypass.core.net;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import org.bouncycastle.util.IPAddress;
import org.telegram.vpnbypass.core.parser.OutboundNodeValidator;
import org.telegram.vpnbypass.core.util.SafeLogger;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URL;
import java.net.URLEncoder;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * DNS-over-HTTPS (JSON API) resolver with fallback across Cloudflare, Google, and Quad9.
 */
public final class DoHResolver {

    private static final String TAG = "DoHResolver";
    private static final int MAX_DNS_JSON_BYTES = 64 * 1024;
    private static final int PER_ENDPOINT_TIMEOUT_CAP_MS = 2500;
    private static final List<String> DEFAULT_ENDPOINTS = Collections.unmodifiableList(Arrays.asList(
            "https://1.1.1.1/dns-query",
            "https://8.8.8.8/resolve",
            "https://9.9.9.9:5053/dns-query",
            "https://dns.adguard-dns.com/resolve"
    ));

    private final List<String> endpoints;
    private final boolean allowLoopbackForTest;

    public DoHResolver() {
        this(DEFAULT_ENDPOINTS, false);
    }

    public DoHResolver(List<String> endpoints) {
        this(endpoints, false);
    }

    DoHResolver(List<String> endpoints, boolean allowLoopbackForTest) {
        if (endpoints == null || endpoints.isEmpty()) {
            throw new IllegalArgumentException("DoH endpoints must not be empty");
        }
        this.endpoints = Collections.unmodifiableList(new ArrayList<>(endpoints));
        this.allowLoopbackForTest = allowLoopbackForTest;
    }

    /**
     * Resolves {@code hostname} via DoH JSON endpoints. Returns an empty list if all endpoints fail.
     * Literal IP addresses and {@code localhost} are resolved locally without network traffic.
     */
    public List<InetAddress> resolve(String hostname, int timeoutMs) {
        if (hostname == null) {
            return Collections.emptyList();
        }
        String host = hostname.trim();
        if (host.isEmpty()) {
            return Collections.emptyList();
        }
        if (IPAddress.isValid(host)) {
            try {
                InetAddress addr = InetAddress.getByName(host);
                if (OutboundNodeValidator.isForbiddenTargetHost(host)) {
                    if (allowLoopbackForTest && addr.isLoopbackAddress()) {
                        return Collections.singletonList(addr);
                    }
                    return Collections.emptyList();
                }
                return Collections.singletonList(addr);
            } catch (UnknownHostException e) {
                return Collections.emptyList();
            }
        }
        if ("localhost".equalsIgnoreCase(host)) {
            return allowLoopbackForTest
                    ? Collections.singletonList(InetAddress.getLoopbackAddress())
                    : Collections.emptyList();
        }

        int effectiveTimeout = timeoutMs > 0 ? timeoutMs : 5000;
        int perEndpointTimeout = Math.min(effectiveTimeout, PER_ENDPOINT_TIMEOUT_CAP_MS);
        Set<InetAddress> results = new LinkedHashSet<>();

        for (String endpoint : endpoints) {
            try {
                results.addAll(queryEndpoint(endpoint, host, "A", perEndpointTimeout));
                if (results.isEmpty()) {
                    results.addAll(queryEndpoint(endpoint, host, "AAAA", perEndpointTimeout));
                }
                if (!results.isEmpty()) {
                    return new ArrayList<>(results);
                }
            } catch (Exception e) {
                SafeLogger.warn(TAG, "DoH query failed against endpoint: " + e.getMessage());
            }
        }

        return Collections.emptyList();
    }

    private List<InetAddress> queryEndpoint(String endpoint, String host, String recordType, int timeoutMs)
            throws IOException {
        String separator = endpoint.contains("?") ? "&" : "?";
        String queryUrl = endpoint
                + separator + "name=" + URLEncoder.encode(host, "UTF-8")
                + "&type=" + recordType;

        HttpURLConnection conn = (HttpURLConnection) new URL(queryUrl).openConnection();
        conn.setRequestMethod("GET");
        conn.setConnectTimeout(timeoutMs);
        conn.setReadTimeout(timeoutMs);
        conn.setInstanceFollowRedirects(false);
        conn.setRequestProperty("Accept", "application/dns-json");

        try {
            int code = conn.getResponseCode();
            if (code != 200) {
                throw new IOException("HTTP " + code);
            }
            byte[] body = readBounded(conn.getInputStream(), MAX_DNS_JSON_BYTES);
            return parseDnsJson(new String(body, StandardCharsets.UTF_8));
        } finally {
            conn.disconnect();
        }
    }

    static List<InetAddress> parseDnsJson(String json) {
        JsonElement rootElem = JsonParser.parseString(json);
        if (!rootElem.isJsonObject()) {
            return Collections.emptyList();
        }
        JsonObject root = rootElem.getAsJsonObject();
        JsonElement statusElem = root.get("Status");
        if (statusElem != null && statusElem.isJsonPrimitive() && statusElem.getAsInt() != 0) {
            return Collections.emptyList();
        }
        JsonElement answerElem = root.get("Answer");
        if (answerElem == null || !answerElem.isJsonArray()) {
            return Collections.emptyList();
        }

        JsonArray answers = answerElem.getAsJsonArray();
        List<InetAddress> addresses = new ArrayList<>();
        for (JsonElement item : answers) {
            if (!item.isJsonObject()) {
                continue;
            }
            JsonObject ans = item.getAsJsonObject();
            JsonElement typeElem = ans.get("type");
            JsonElement dataElem = ans.get("data");
            if (typeElem == null || dataElem == null || !dataElem.isJsonPrimitive()) {
                continue;
            }
            int type = typeElem.getAsInt();
            if (type != 1 && type != 28) {
                continue;
            }
            String ipLiteral = dataElem.getAsString().trim();
            if (IPAddress.isValid(ipLiteral) && !OutboundNodeValidator.isForbiddenTargetHost(ipLiteral)) {
                try {
                    InetAddress addr = InetAddress.getByName(ipLiteral);
                    if (!isDisallowedDohAddress(addr)) {
                        addresses.add(addr);
                    }
                } catch (UnknownHostException ignored) {
                }
            }
        }
        return addresses;
    }

    private static boolean isDisallowedDohAddress(InetAddress addr) {
        return addr.isLoopbackAddress()
                || addr.isLinkLocalAddress()
                || addr.isSiteLocalAddress()
                || addr.isAnyLocalAddress()
                || addr.isMulticastAddress();
    }

    private static byte[] readBounded(InputStream is, int maxBytes) throws IOException {
        if (is == null) {
            return new byte[0];
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int total = 0;
        int read;
        while ((read = is.read(buf)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new IOException("DoH response exceeded " + maxBytes + " bytes");
            }
            out.write(buf, 0, read);
        }
        return out.toByteArray();
    }
}
