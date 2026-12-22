package org.telegram.vpnbypass.core.net;

import org.bouncycastle.util.IPAddress;
import org.telegram.vpnbypass.core.parser.OutboundNodeValidator;
import org.telegram.vpnbypass.core.security.SessionCredentials;
import org.telegram.vpnbypass.core.util.SafeLogger;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.BufferedInputStream;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Constructor;
import java.lang.reflect.Method;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

/**
 * Fetches manifest or subscription bytes with proxy-first routing through an authenticated
 * loopback SOCKS5 proxy, falling back to direct HTTP(S) across mirrors using {@link DoHResolver}
 * and SNI-preserving TLS.
 */
public final class CensorshipResistantFetcher {

    public static final int MAX_PAYLOAD_BYTES = 2 * 1024 * 1024;
    private static final String TAG = "CensorshipResistantFetcher";
    private static final String DEFAULT_USER_AGENT = "v2rayNG/1.10.16";
    private static final int MAX_REDIRECTS = 6;
    private static final int MAX_HEADER_BYTES = 32 * 1024;
    private static final int CONNECT_TIMEOUT_CAP_MS = 5000;
    private static final int DOH_FALLBACK_TIMEOUT_CAP_MS = 2500;

    private final DoHResolver doHResolver;
    private final SSLSocketFactory sslSocketFactory;
    private final HostnameVerifier hostnameVerifier;
    private final boolean allowLoopbackAndHttpForTest;

    public CensorshipResistantFetcher() {
        this(new DoHResolver(), (SSLSocketFactory) SSLSocketFactory.getDefault());
    }

    public CensorshipResistantFetcher(DoHResolver doHResolver) {
        this(doHResolver, (SSLSocketFactory) SSLSocketFactory.getDefault());
    }

    public CensorshipResistantFetcher(DoHResolver doHResolver, SSLSocketFactory sslSocketFactory) {
        this(doHResolver, sslSocketFactory, HttpsURLConnection.getDefaultHostnameVerifier(), false);
    }

    CensorshipResistantFetcher(boolean allowLoopbackAndHttpForTest) {
        this(
                new DoHResolver(),
                (SSLSocketFactory) SSLSocketFactory.getDefault(),
                HttpsURLConnection.getDefaultHostnameVerifier(),
                allowLoopbackAndHttpForTest
        );
    }

    CensorshipResistantFetcher(DoHResolver doHResolver, boolean allowLoopbackAndHttpForTest) {
        this(
                doHResolver,
                (SSLSocketFactory) SSLSocketFactory.getDefault(),
                HttpsURLConnection.getDefaultHostnameVerifier(),
                allowLoopbackAndHttpForTest
        );
    }

    CensorshipResistantFetcher(
            DoHResolver doHResolver,
            SSLSocketFactory sslSocketFactory,
            HostnameVerifier hostnameVerifier
    ) {
        this(doHResolver, sslSocketFactory, hostnameVerifier, false);
    }

    CensorshipResistantFetcher(
            DoHResolver doHResolver,
            SSLSocketFactory sslSocketFactory,
            HostnameVerifier hostnameVerifier,
            boolean allowLoopbackAndHttpForTest
    ) {
        if (doHResolver == null) {
            throw new IllegalArgumentException("doHResolver must not be null");
        }
        if (sslSocketFactory == null) {
            throw new IllegalArgumentException("sslSocketFactory must not be null");
        }
        if (hostnameVerifier == null) {
            throw new IllegalArgumentException("hostnameVerifier must not be null");
        }
        this.doHResolver = doHResolver;
        this.sslSocketFactory = sslSocketFactory;
        this.hostnameVerifier = hostnameVerifier;
        this.allowLoopbackAndHttpForTest = allowLoopbackAndHttpForTest;
    }

    /**
     * Fetches bytes from the first succeeding URL in {@code candidateUrls}.
     * When {@code activeLocalProxy} is non-null, attempts authenticated SOCKS5 proxy routing first,
     * then falls back to direct fetches (system DNS first, then DoH fallback) across all candidate URLs.
     */
    public byte[] fetchBytes(
            List<String> candidateUrls,
            SessionCredentials activeLocalProxy,
            int timeoutMs,
            int maxBytes
    ) throws IOException {
        return fetchBytes(
                candidateUrls,
                activeLocalProxy,
                timeoutMs,
                maxBytes,
                DEFAULT_USER_AGENT,
                Collections.<String, String>emptyMap()
        );
    }

    /**
     * Fetches bytes from the first succeeding URL in {@code candidateUrls} using the supplied
     * {@code userAgent} and sanitized {@code extraHeaders}.
     */
    public byte[] fetchBytes(
            List<String> candidateUrls,
            SessionCredentials activeLocalProxy,
            int timeoutMs,
            int maxBytes,
            String userAgent,
            Map<String, String> extraHeaders
    ) throws IOException {
        return fetchBytes(
                candidateUrls,
                activeLocalProxy,
                timeoutMs,
                maxBytes,
                userAgent,
                extraHeaders,
                true
        );
    }

    /**
     * Fetches bytes from the first succeeding URL in {@code candidateUrls} with explicit control
     * over whether direct fallback is allowed when {@code activeLocalProxy} is non-null.
     */
    public byte[] fetchBytes(
            List<String> candidateUrls,
            SessionCredentials activeLocalProxy,
            int timeoutMs,
            int maxBytes,
            String userAgent,
            Map<String, String> extraHeaders,
            boolean allowDirectFallback
    ) throws IOException {
        if (candidateUrls == null || candidateUrls.isEmpty()) {
            throw new IllegalArgumentException("candidateUrls must not be empty");
        }
        if (maxBytes <= 0) {
            throw new IllegalArgumentException("maxBytes must be positive");
        }

        String effectiveUa = sanitizeHeaderValue(
                (userAgent != null && !userAgent.trim().isEmpty()) ? userAgent.trim() : DEFAULT_USER_AGENT,
                "User-Agent"
        );
        Map<String, String> sanitizedHeaders = sanitizeExtraHeaders(extraHeaders);

        int effectiveMaxBytes = Math.min(maxBytes, MAX_PAYLOAD_BYTES);
        int effectiveTimeoutMs = timeoutMs > 0 ? timeoutMs : 10_000;
        IOException lastFailure = null;
        Set<String> securityRejectedUrls = new HashSet<>();

        if (activeLocalProxy != null) {
            for (String url : candidateUrls) {
                try {
                    return fetchWithRedirects(
                            url,
                            activeLocalProxy,
                            effectiveTimeoutMs,
                            effectiveMaxBytes,
                            effectiveUa,
                            sanitizedHeaders
                    );
                } catch (RedirectSecurityException e) {
                    lastFailure = e;
                    securityRejectedUrls.add(url);
                    SafeLogger.warn(TAG, "Proxy fetch rejected URL/redirect, trying next candidate: " + e.getMessage());
                } catch (IOException e) {
                    lastFailure = e;
                    SafeLogger.warn(TAG, "Proxy fetch failed, trying next candidate: " + e.getMessage());
                }
            }
            if (!allowDirectFallback) {
                throw new IOException("All proxy fetch attempts failed", lastFailure);
            }
        }

        for (String url : candidateUrls) {
            if (securityRejectedUrls.contains(url)) {
                continue;
            }
            try {
                return fetchWithRedirects(
                        url,
                        null,
                        effectiveTimeoutMs,
                        effectiveMaxBytes,
                        effectiveUa,
                        sanitizedHeaders
                );
            } catch (IOException e) {
                lastFailure = e;
                SafeLogger.warn(TAG, "Direct fetch failed, trying next candidate: " + e.getMessage());
            }
        }

        throw new IOException("All fetch attempts failed", lastFailure);
    }

    private byte[] fetchWithRedirects(
            String rawUrl,
            SessionCredentials proxy,
            int timeoutMs,
            int maxBytes,
            String userAgent,
            Map<String, String> extraHeaders
    ) throws IOException {
        URI current = parseHttpUri(rawUrl);
        String initialHost = extractHost(current);
        if (OutboundNodeValidator.isForbiddenTargetHost(initialHost)
                && !(allowLoopbackAndHttpForTest && isLocalhostOrLoopbackLiteral(initialHost))) {
            throw new RedirectSecurityException("Refusing forbidden private/loopback host");
        }
        for (int redirectCount = 0; redirectCount <= MAX_REDIRECTS; redirectCount++) {
            HttpResponse response = executeSingleHttpGet(
                    current,
                    proxy,
                    timeoutMs,
                    maxBytes,
                    userAgent,
                    extraHeaders
            );
            int status = response.statusCode;
            if (status >= 200 && status < 300) {
                return response.body;
            }
            if ((status == 301 || status == 302 || status == 303 || status == 307 || status == 308)
                    && response.location != null && redirectCount < MAX_REDIRECTS) {
                URI resolved;
                try {
                    resolved = current.resolve(response.location);
                } catch (IllegalArgumentException e) {
                    throw new IOException("Malformed redirect Location header", e);
                }
                URI nextUri = parseHttpUri(resolved.toString());
                if ("https".equalsIgnoreCase(current.getScheme())
                        && !"https".equalsIgnoreCase(nextUri.getScheme())) {
                    throw new RedirectSecurityException("Refusing HTTPS to HTTP redirect downgrade");
                }
                String currentHost = extractHost(current);
                String nextHost = extractHost(nextUri);
                boolean allowTestLoopbackRedirect = allowLoopbackAndHttpForTest
                        && isLocalhostOrLoopbackLiteral(currentHost)
                        && isLocalhostOrLoopbackLiteral(nextHost);
                if (OutboundNodeValidator.isForbiddenTargetHost(nextHost) && !allowTestLoopbackRedirect) {
                    throw new RedirectSecurityException("Refusing forbidden private/loopback host");
                }
                current = nextUri;
                continue;
            }
            throw new IOException("Unexpected HTTP status " + status);
        }
        throw new IOException("Too many redirects");
    }

    private HttpResponse executeSingleHttpGet(
            URI uri,
            SessionCredentials proxy,
            int timeoutMs,
            int maxBytes,
            String userAgent,
            Map<String, String> extraHeaders
    ) throws IOException {
        String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
        boolean isHttps = "https".equals(scheme);
        String host = extractHost(uri);
        int port = uri.getPort() > 0 ? uri.getPort() : (isHttps ? 443 : 80);

        if (proxy != null) {
            try (Socket socket = connectViaSocks5(proxy, host, port, timeoutMs)) {
                return performHttpOverSocket(
                        socket, uri, host, port, isHttps, timeoutMs, maxBytes, userAgent, extraHeaders);
            }
        }

        int connectTimeoutMs = Math.min(timeoutMs, CONNECT_TIMEOUT_CAP_MS);
        List<InetAddress> systemAddresses = resolveSystemAddresses(host);
        Set<String> triedIps = new HashSet<>();
        IOException lastError = null;

        for (InetAddress address : systemAddresses) {
            triedIps.add(address.getHostAddress());
            try (Socket rawSocket = new Socket()) {
                rawSocket.connect(new InetSocketAddress(address, port), connectTimeoutMs);
                rawSocket.setSoTimeout(timeoutMs);
                return performHttpOverSocket(
                        rawSocket, uri, host, port, isHttps, timeoutMs, maxBytes, userAgent, extraHeaders);
            } catch (IOException e) {
                lastError = e;
            }
        }

        List<InetAddress> dohAddresses = doHResolver.resolve(host, Math.min(timeoutMs, DOH_FALLBACK_TIMEOUT_CAP_MS));
        for (InetAddress address : dohAddresses) {
            if (!triedIps.add(address.getHostAddress())) {
                continue;
            }
            try (Socket rawSocket = new Socket()) {
                rawSocket.connect(new InetSocketAddress(address, port), connectTimeoutMs);
                rawSocket.setSoTimeout(timeoutMs);
                return performHttpOverSocket(
                        rawSocket, uri, host, port, isHttps, timeoutMs, maxBytes, userAgent, extraHeaders);
            } catch (IOException e) {
                lastError = e;
            }
        }

        throw lastError != null ? lastError : new IOException("No resolved addresses for host");
    }

    private List<InetAddress> resolveSystemAddresses(String host) {
        boolean allowLoopback = allowLoopbackAndHttpForTest && isLocalhostOrLoopbackLiteral(host);
        try {
            InetAddress[] resolved = InetAddress.getAllByName(host);
            List<InetAddress> filtered = new ArrayList<>(resolved.length);
            for (InetAddress addr : resolved) {
                if ((allowLoopback && addr.isLoopbackAddress())
                        || !OutboundNodeValidator.isForbiddenTargetHost(addr.getHostAddress())) {
                    filtered.add(addr);
                }
            }
            return filtered;
        } catch (IOException ignored) {
            return Collections.emptyList();
        }
    }

    private static boolean isLocalhostOrLoopbackLiteral(String host) {
        if ("localhost".equalsIgnoreCase(host)) {
            return true;
        }
        if (!IPAddress.isValid(host)) {
            return false;
        }
        try {
            return InetAddress.getByName(host).isLoopbackAddress();
        } catch (IOException e) {
            return false;
        }
    }

    private HttpResponse performHttpOverSocket(
            Socket rawSocket,
            URI uri,
            String host,
            int port,
            boolean isHttps,
            int timeoutMs,
            int maxBytes,
            String userAgent,
            Map<String, String> extraHeaders
    ) throws IOException {
        Socket transportSocket = rawSocket;
        boolean wrappedTls = false;
        if (isHttps) {
            transportSocket = wrapTlsWithSni(rawSocket, host, port, timeoutMs);
            wrappedTls = true;
        }

        try {
            String path = uri.getRawPath();
            if (path == null || path.isEmpty()) {
                path = "/";
            }
            if (uri.getRawQuery() != null && !uri.getRawQuery().isEmpty()) {
                path = path + "?" + uri.getRawQuery();
            }
            String hostHeader = formatHostHeader(host, port, isHttps);

            StringBuilder reqBuilder = new StringBuilder(256);
            reqBuilder.append("GET ").append(path).append(" HTTP/1.1\r\n")
                    .append("Host: ").append(hostHeader).append("\r\n")
                    .append("User-Agent: ").append(userAgent).append("\r\n")
                    .append("Accept: */*\r\n")
                    .append("Accept-Encoding: gzip, deflate, identity\r\n");
            for (Map.Entry<String, String> entry : extraHeaders.entrySet()) {
                reqBuilder.append(entry.getKey()).append(": ").append(entry.getValue()).append("\r\n");
            }
            reqBuilder.append("Connection: close\r\n\r\n");

            OutputStream out = transportSocket.getOutputStream();
            out.write(reqBuilder.toString().getBytes(StandardCharsets.UTF_8));
            out.flush();

            BufferedInputStream in = new BufferedInputStream(transportSocket.getInputStream());
            return readHttpResponse(in, maxBytes);
        } finally {
            if (wrappedTls) {
                try {
                    transportSocket.close();
                } catch (IOException ignored) {
                }
            }
        }
    }

    private SSLSocket wrapTlsWithSni(Socket rawSocket, String host, int port, int timeoutMs) throws IOException {
        SSLSocket sslSocket = (SSLSocket) sslSocketFactory.createSocket(rawSocket, host, port, true);
        try {
            sslSocket.setSoTimeout(timeoutMs);
            SSLParameters params = sslSocket.getSSLParameters();
            configureTlsParameters(sslSocket, params, host);
            sslSocket.setSSLParameters(params);
            sslSocket.startHandshake();

            if (!hostnameVerifier.verify(host, sslSocket.getSession())) {
                throw new IOException("TLS hostname verification failed");
            }
            return sslSocket;
        } catch (IOException | RuntimeException e) {
            try {
                sslSocket.close();
            } catch (IOException ignored) {
            }
            throw e;
        }
    }

    private static void configureTlsParameters(SSLSocket sslSocket, SSLParameters params, String host) {
        // API 24+ / OpenJDK: SSLParameters#setEndpointIdentificationAlgorithm("HTTPS")
        try {
            Method setEndpointId = SSLParameters.class.getMethod("setEndpointIdentificationAlgorithm", String.class);
            setEndpointId.invoke(params, "HTTPS");
        } catch (ReflectiveOperationException | SecurityException ignored) {
        }

        if (!IPAddress.isValid(host)) {
            // API 24+ / OpenJDK: reflective SNI host configuration via SSLParameters#setServerNames(List)
            try {
                Class<?> sniClass = Class.forName("javax.net.ssl." + "SNI" + "HostName");
                Constructor<?> sniCtor = sniClass.getConstructor(String.class);
                Object sniHostName = sniCtor.newInstance(host);
                Method setServerNames = SSLParameters.class.getMethod("setServerNames", List.class);
                setServerNames.invoke(params, Collections.singletonList(sniHostName));
            } catch (ReflectiveOperationException | SecurityException ignored) {
            }

            // API 23 Conscrypt OpenSSLSocketImpl#setHostname(String)
            try {
                Method setHostname = sslSocket.getClass().getMethod("setHostname", String.class);
                setHostname.invoke(sslSocket, host);
            } catch (ReflectiveOperationException | SecurityException ignored) {
            }
        }
    }

    /**
     * Minimal thread-safe RFC 1928 + RFC 1929 (username/password auth 0x01) SOCKS5 connector.
     */
    private static Socket connectViaSocks5(
            SessionCredentials proxy,
            String targetHost,
            int targetPort,
            int timeoutMs
    ) throws IOException {
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(proxy.getHost(), proxy.getSocksPort()), timeoutMs);
            socket.setSoTimeout(timeoutMs);

            InputStream in = socket.getInputStream();
            OutputStream out = socket.getOutputStream();

            // Greeting: VER=5, NMETHODS=1, METHOD=0x02 (USERNAME/PASSWORD)
            out.write(new byte[]{0x05, 0x01, 0x02});
            out.flush();

            byte[] methodChoice = readExact(in, 2);
            if (methodChoice[0] != 0x05 || methodChoice[1] != 0x02) {
                throw new IOException("SOCKS5 proxy rejected username/password auth method");
            }

            // RFC 1929 sub-negotiation
            byte[] userBytes = proxy.getUsername().getBytes(StandardCharsets.UTF_8);
            byte[] passBytes = proxy.getPassword().getBytes(StandardCharsets.UTF_8);
            if (userBytes.length > 255 || passBytes.length > 255) {
                throw new IOException("SOCKS5 credential exceeds 255 bytes");
            }
            ByteArrayOutputStream authReq = new ByteArrayOutputStream(3 + userBytes.length + passBytes.length);
            authReq.write(0x01);
            authReq.write(userBytes.length);
            authReq.write(userBytes);
            authReq.write(passBytes.length);
            authReq.write(passBytes);
            out.write(authReq.toByteArray());
            out.flush();

            byte[] authResp = readExact(in, 2);
            if (authResp[0] != 0x01 || authResp[1] != 0x00) {
                throw new IOException("SOCKS5 authentication failed");
            }

            // RFC 1928 CONNECT request
            ByteArrayOutputStream connectReq = new ByteArrayOutputStream();
            connectReq.write(0x05); // VER
            connectReq.write(0x01); // CMD = CONNECT
            connectReq.write(0x00); // RSV
            if (IPAddress.isValid(targetHost)) {
                byte[] addrBytes = InetAddress.getByName(targetHost).getAddress();
                connectReq.write(addrBytes.length == 4 ? 0x01 : 0x04);
                connectReq.write(addrBytes);
            } else {
                byte[] hostBytes = targetHost.getBytes(StandardCharsets.UTF_8);
                if (hostBytes.length > 255) {
                    throw new IOException("Target hostname exceeds 255 bytes");
                }
                connectReq.write(0x03);
                connectReq.write(hostBytes.length);
                connectReq.write(hostBytes);
            }
            connectReq.write((targetPort >>> 8) & 0xFF);
            connectReq.write(targetPort & 0xFF);
            out.write(connectReq.toByteArray());
            out.flush();

            byte[] replyHeader = readExact(in, 4);
            if (replyHeader[0] != 0x05 || replyHeader[1] != 0x00) {
                throw new IOException("SOCKS5 CONNECT failed with reply code " + (replyHeader[1] & 0xFF));
            }
            int atyp = replyHeader[3] & 0xFF;
            if (atyp == 0x01) {
                readExact(in, 4 + 2);
            } else if (atyp == 0x04) {
                readExact(in, 16 + 2);
            } else if (atyp == 0x03) {
                int len = in.read();
                if (len < 0) {
                    throw new EOFException("Unexpected EOF reading SOCKS5 bound domain length");
                }
                readExact(in, len + 2);
            } else {
                throw new IOException("Unsupported SOCKS5 reply ATYP: " + atyp);
            }
            return socket;
        } catch (IOException e) {
            try {
                socket.close();
            } catch (IOException ignored) {
            }
            throw e;
        }
    }

    private static HttpResponse readHttpResponse(InputStream in, int maxBytes) throws IOException {
        String statusLine = readLine(in, MAX_HEADER_BYTES);
        if (statusLine == null || !statusLine.startsWith("HTTP/")) {
            throw new IOException("Invalid HTTP status line");
        }
        String[] parts = statusLine.split(" ", 3);
        if (parts.length < 2) {
            throw new IOException("Malformed HTTP status line");
        }
        int statusCode;
        try {
            statusCode = Integer.parseInt(parts[1].trim());
        } catch (NumberFormatException e) {
            throw new IOException("Invalid HTTP status code", e);
        }

        long contentLength = -1;
        boolean chunked = false;
        String location = null;
        String contentEncoding = "";
        int totalHeaderBytes = statusLine.length();

        while (true) {
            String line = readLine(in, MAX_HEADER_BYTES - totalHeaderBytes);
            if (line == null) {
                throw new EOFException("Unexpected EOF in HTTP headers");
            }
            totalHeaderBytes += line.length() + 2;
            if (line.isEmpty()) {
                break;
            }
            int colon = line.indexOf(':');
            if (colon <= 0) {
                continue;
            }
            String name = line.substring(0, colon).trim().toLowerCase(Locale.ROOT);
            String value = line.substring(colon + 1).trim();
            if ("content-length".equals(name)) {
                try {
                    contentLength = Long.parseLong(value);
                } catch (NumberFormatException ignored) {
                }
            } else if ("transfer-encoding".equals(name)) {
                if (value.toLowerCase(Locale.ROOT).contains("chunked")) {
                    chunked = true;
                }
            } else if ("location".equals(name)) {
                location = value;
            } else if ("content-encoding".equals(name)) {
                contentEncoding = value.toLowerCase(Locale.ROOT);
            }
        }

        if (contentLength > maxBytes) {
            throw new IOException("Response Content-Length exceeds maxBytes limit (" + contentLength + " > " + maxBytes + ")");
        }

        byte[] body;
        if (chunked) {
            body = readChunkedBody(in, maxBytes);
        } else if (contentLength >= 0) {
            body = readFixedBody(in, (int) contentLength, maxBytes);
        } else {
            body = readUntilEof(in, maxBytes);
        }

        if ("gzip".equals(contentEncoding) || "x-gzip".equals(contentEncoding)) {
            try (InputStream gz = new GZIPInputStream(new ByteArrayInputStream(body))) {
                body = readUntilEof(gz, maxBytes);
            }
        } else if ("deflate".equals(contentEncoding)) {
            try (InputStream inf = new InflaterInputStream(new ByteArrayInputStream(body))) {
                body = readUntilEof(inf, maxBytes);
            }
        }

        return new HttpResponse(statusCode, location, body);
    }

    private static Map<String, String> sanitizeExtraHeaders(Map<String, String> extraHeaders) {
        if (extraHeaders == null || extraHeaders.isEmpty()) {
            return Collections.emptyMap();
        }
        Map<String, String> sanitized = new LinkedHashMap<>();
        for (Map.Entry<String, String> entry : extraHeaders.entrySet()) {
            String rawName = entry.getKey();
            String rawValue = entry.getValue();
            if (rawName == null || rawValue == null) {
                continue;
            }
            String name = sanitizeHeaderName(rawName);
            String value = sanitizeHeaderValue(rawValue, name);
            String lower = name.toLowerCase(Locale.ROOT);
            if ("host".equals(lower)
                    || "user-agent".equals(lower)
                    || "connection".equals(lower)
                    || "accept-encoding".equals(lower)) {
                continue;
            }
            sanitized.put(name, value);
        }
        return sanitized;
    }

    private static String sanitizeHeaderName(String name) {
        String trimmed = name.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Header name must not be empty");
        }
        for (int i = 0; i < trimmed.length(); i++) {
            char c = trimmed.charAt(i);
            if (c <= 0x20 || c >= 0x7F || c == ':') {
                throw new IllegalArgumentException("Invalid character in HTTP header name");
            }
        }
        return trimmed;
    }

    private static String sanitizeHeaderValue(String value, String headerName) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c == '\r' || c == '\n' || c == '\0') {
                throw new IllegalArgumentException("Invalid control character in HTTP header " + headerName);
            }
        }
        return value;
    }

    private static byte[] readChunkedBody(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        while (true) {
            String sizeLine = readLine(in, 4096);
            if (sizeLine == null) {
                throw new EOFException("Unexpected EOF reading chunk size");
            }
            int semi = sizeLine.indexOf(';');
            String hex = (semi >= 0 ? sizeLine.substring(0, semi) : sizeLine).trim();
            int chunkSize;
            try {
                chunkSize = Integer.parseInt(hex, 16);
            } catch (NumberFormatException e) {
                throw new IOException("Invalid HTTP chunk size: " + hex, e);
            }
            if (chunkSize < 0) {
                throw new IOException("Negative HTTP chunk size");
            }
            if (chunkSize == 0) {
                // Consume trailing headers up to empty line
                while (true) {
                    String trailer = readLine(in, 4096);
                    if (trailer == null || trailer.isEmpty()) {
                        break;
                    }
                }
                return out.toByteArray();
            }
            if ((long) out.size() + chunkSize > maxBytes) {
                throw new IOException("Chunked response exceeds maxBytes limit (" + maxBytes + ")");
            }
            byte[] buf = new byte[Math.min(chunkSize, 8192)];
            int remaining = chunkSize;
            while (remaining > 0) {
                int toRead = Math.min(remaining, buf.length);
                int r = in.read(buf, 0, toRead);
                if (r < 0) {
                    throw new EOFException("Unexpected EOF inside HTTP chunk");
                }
                out.write(buf, 0, r);
                remaining -= r;
            }
            // Consume CRLF after chunk data
            String crlf = readLine(in, 64);
            if (crlf == null || !crlf.isEmpty()) {
                throw new IOException("Missing CRLF after HTTP chunk");
            }
        }
    }

    private static byte[] readFixedBody(InputStream in, int length, int maxBytes) throws IOException {
        if (length > maxBytes) {
            throw new IOException("Response exceeds maxBytes limit");
        }
        byte[] out = new byte[length];
        int offset = 0;
        while (offset < length) {
            int r = in.read(out, offset, length - offset);
            if (r < 0) {
                throw new EOFException("Truncated HTTP body");
            }
            offset += r;
        }
        return out;
    }

    private static byte[] readUntilEof(InputStream in, int maxBytes) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int r;
        while ((r = in.read(buf)) != -1) {
            if ((long) out.size() + r > maxBytes) {
                throw new IOException("Response exceeds maxBytes limit (" + maxBytes + ")");
            }
            out.write(buf, 0, r);
        }
        return out.toByteArray();
    }

    private static String readLine(InputStream in, int maxLen) throws IOException {
        ByteArrayOutputStream line = new ByteArrayOutputStream();
        int prev = -1;
        while (true) {
            int b = in.read();
            if (b == -1) {
                if (line.size() == 0) {
                    return null;
                }
                break;
            }
            if (b == '\n') {
                byte[] bytes = line.toByteArray();
                int len = (prev == '\r' && bytes.length > 0) ? bytes.length - 1 : bytes.length;
                return new String(bytes, 0, len, StandardCharsets.US_ASCII);
            }
            if (line.size() >= maxLen) {
                throw new IOException("HTTP line exceeded maximum length");
            }
            line.write(b);
            prev = b;
        }
        return new String(line.toByteArray(), StandardCharsets.US_ASCII);
    }

    private static byte[] readExact(InputStream in, int len) throws IOException {
        byte[] buf = new byte[len];
        int offset = 0;
        while (offset < len) {
            int r = in.read(buf, offset, len - offset);
            if (r < 0) {
                throw new EOFException("Unexpected EOF");
            }
            offset += r;
        }
        return buf;
    }

    private URI parseHttpUri(String rawUrl) throws IOException {
        if (rawUrl == null || rawUrl.trim().isEmpty()) {
            throw new IOException("URL must not be empty");
        }
        URI uri;
        try {
            uri = new URI(rawUrl.trim());
        } catch (URISyntaxException e) {
            throw new IOException("Invalid URL syntax", e);
        }
        String scheme = uri.getScheme();
        boolean isHttps = "https".equalsIgnoreCase(scheme);
        boolean isAllowedHttp = allowLoopbackAndHttpForTest && "http".equalsIgnoreCase(scheme);
        if (scheme == null || (!isHttps && !isAllowedHttp)) {
            throw new IOException("Unsupported URL scheme");
        }
        extractHost(uri);
        return uri;
    }

    private static String extractHost(URI uri) throws IOException {
        String host = uri.getHost();
        if (host != null && !host.isEmpty()) {
            return stripIpv6Brackets(host);
        }
        String authority = uri.getRawAuthority();
        if (authority == null || authority.isEmpty()) {
            throw new IOException("URL missing host");
        }
        int at = authority.lastIndexOf('@');
        String hostPort = at >= 0 ? authority.substring(at + 1) : authority;
        if (hostPort.startsWith("[")) {
            int close = hostPort.indexOf(']');
            if (close > 1) {
                return hostPort.substring(1, close);
            }
        }
        int colon = hostPort.indexOf(':');
        String extracted = colon >= 0 ? hostPort.substring(0, colon) : hostPort;
        if (extracted.isEmpty()) {
            throw new IOException("URL missing host");
        }
        return extracted;
    }

    private static String stripIpv6Brackets(String host) {
        if (host.startsWith("[") && host.endsWith("]") && host.length() > 2) {
            return host.substring(1, host.length() - 1);
        }
        return host;
    }

    private static String formatHostHeader(String host, int port, boolean isHttps) {
        String formattedHost = host.contains(":") ? "[" + host + "]" : host;
        if ((isHttps && port == 443) || (!isHttps && port == 80)) {
            return formattedHost;
        }
        return formattedHost + ":" + port;
    }

    private static final class RedirectSecurityException extends IOException {
        RedirectSecurityException(String message) {
            super(message);
        }
    }

    private static final class HttpResponse {
        final int statusCode;
        final String location;
        final byte[] body;

        HttpResponse(int statusCode, String location, byte[] body) {
            this.statusCode = statusCode;
            this.location = location;
            this.body = body;
        }
    }
}
