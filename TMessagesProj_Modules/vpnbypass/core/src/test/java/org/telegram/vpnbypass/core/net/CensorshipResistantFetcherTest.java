package org.telegram.vpnbypass.core.net;

import com.sun.net.httpserver.HttpServer;
import org.junit.Test;
import org.telegram.vpnbypass.core.security.SessionCredentials;

import javax.net.ssl.HandshakeCompletedListener;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.zip.GZIPOutputStream;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class CensorshipResistantFetcherTest {

    @Test
    public void fetchBytes_mirrorFailover_succeedsOnSecondMirrorWithChunkedResponse() throws Exception {
        byte[] expectedPayload = "{\"v\":15,\"status\":\"ok\"}".getBytes(StandardCharsets.UTF_8);

        HttpServer failingMirror = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        failingMirror.createContext("/manifest.json", exchange -> {
            byte[] err = "unavailable".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(503, err.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(err);
            }
        });
        failingMirror.start();

        HttpServer healthyMirror = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        healthyMirror.createContext("/manifest.json", exchange -> {
            // 0 forces chunked transfer encoding on HttpServer
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(expectedPayload);
            }
        });
        healthyMirror.start();

        try {
            String url1 = "http://127.0.0.1:" + failingMirror.getAddress().getPort() + "/manifest.json";
            String url2 = "http://127.0.0.1:" + healthyMirror.getAddress().getPort() + "/manifest.json";

            CensorshipResistantFetcher fetcher = new CensorshipResistantFetcher(true);
            byte[] actual = fetcher.fetchBytes(List.of(url1, url2), null, 3000, 2 * 1024 * 1024);
            assertArrayEquals(expectedPayload, actual);
        } finally {
            failingMirror.stop(0);
            healthyMirror.stop(0);
        }
    }

    @Test
    public void fetchBytes_rejectsPayloadOver2Mb() throws Exception {
        int oversizedLen = (2 * 1024 * 1024) + 64;
        byte[] oversized = new byte[oversizedLen];
        Arrays.fill(oversized, (byte) 'A');

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/huge.json", exchange -> {
            exchange.sendResponseHeaders(200, oversized.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(oversized);
            }
        });
        server.createContext("/huge-chunked.json", exchange -> {
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(oversized);
            }
        });
        server.start();

        try {
            CensorshipResistantFetcher fetcher = new CensorshipResistantFetcher(true);
            String urlContentLength = "http://127.0.0.1:" + server.getAddress().getPort() + "/huge.json";
            String urlChunked = "http://127.0.0.1:" + server.getAddress().getPort() + "/huge-chunked.json";

            assertThrows(IOException.class, () ->
                    fetcher.fetchBytes(List.of(urlContentLength), null, 5000, 2 * 1024 * 1024));
            // Even if caller requests > 2MB, the 2MB hard cap must still reject it
            assertThrows(IOException.class, () ->
                    fetcher.fetchBytes(List.of(urlChunked), null, 5000, 4 * 1024 * 1024));
        } finally {
            server.stop(0);
        }
    }

    @Test
    public void fetchBytes_socks5ProxyFirst_authenticatesAndFallsBackWhenProxyUnavailable() throws Exception {
        byte[] expected = "proxied-manifest-body".getBytes(StandardCharsets.UTF_8);

        HttpServer target = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        target.createContext("/sub", exchange -> {
            exchange.sendResponseHeaders(200, expected.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(expected);
            }
        });
        target.start();

        AtomicBoolean authSucceeded = new AtomicBoolean(false);
        AtomicInteger proxyHits = new AtomicInteger(0);
        ExecutorService executor = Executors.newCachedThreadPool();

        try (ServerSocket socksListener = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))) {
            int socksPort = socksListener.getLocalPort();
            SessionCredentials validCreds = SessionCredentials.of(socksPort, 0, "tguser_test", "tgpass_secret_123");

            Thread acceptThread = new Thread(() -> {
                while (!socksListener.isClosed()) {
                    try {
                        Socket client = socksListener.accept();
                        proxyHits.incrementAndGet();
                        executor.submit(() -> handleSocks5(client, validCreds, authSucceeded));
                    } catch (IOException ignored) {
                        break;
                    }
                }
            });
            acceptThread.setDaemon(true);
            acceptThread.start();

            String targetUrl = "http://127.0.0.1:" + target.getAddress().getPort() + "/sub";
            CensorshipResistantFetcher fetcher = new CensorshipResistantFetcher(true);

            // 1. Valid SOCKS5 proxy -> routes through authenticated proxy
            byte[] viaProxy = fetcher.fetchBytes(List.of(targetUrl), validCreds, 3000, 1024 * 1024);
            assertArrayEquals(expected, viaProxy);
            assertTrue("SOCKS5 proxy must be tried first", proxyHits.get() >= 1);
            assertTrue("SOCKS5 username/password auth must succeed", authSucceeded.get());

            // 2. Wrong proxy credentials -> proxy rejects auth -> falls back to direct HTTP
            authSucceeded.set(false);
            SessionCredentials wrongCreds = SessionCredentials.of(socksPort, 0, "tguser_test", "wrong_password");
            byte[] fallbackAfterAuthFail = fetcher.fetchBytes(List.of(targetUrl), wrongCreds, 3000, 1024 * 1024);
            assertArrayEquals(expected, fallbackAfterAuthFail);
            assertFalse(authSucceeded.get());

            // 3. Closed proxy port -> falls back to direct HTTP
            socksListener.close();
            byte[] fallbackAfterClose = fetcher.fetchBytes(List.of(targetUrl), validCreds, 3000, 1024 * 1024);
            assertArrayEquals(expected, fallbackAfterClose);
        } finally {
            target.stop(0);
            executor.shutdownNow();
        }
    }

    @Test
    public void dohResolver_resolvesLiteralsAndFiltersPrivateIpsFromDohJson() throws Exception {
        HttpServer dohServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        dohServer.createContext("/dns-query", exchange -> {
            String accept = exchange.getRequestHeaders().getFirst("Accept");
            assertEquals("application/dns-json", accept);
            byte[] body = ("{\"Status\":0,\"Answer\":["
                    + "{\"name\":\"mirror.example.invalid.\",\"type\":1,\"TTL\":60,\"data\":\"127.0.0.1\"},"
                    + "{\"name\":\"mirror.example.invalid.\",\"type\":1,\"TTL\":60,\"data\":\"192.168.1.1\"},"
                    + "{\"name\":\"mirror.example.invalid.\",\"type\":1,\"TTL\":60,\"data\":\"169.254.169.254\"},"
                    + "{\"name\":\"mirror.example.invalid.\",\"type\":1,\"TTL\":60,\"data\":\"0.0.0.0\"},"
                    + "{\"name\":\"mirror.example.invalid.\",\"type\":1,\"TTL\":60,\"data\":\"224.0.0.1\"},"
                    + "{\"name\":\"mirror.example.invalid.\",\"type\":1,\"TTL\":60,\"data\":\"93.184.216.34\"}"
                    + "]}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/dns-json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        dohServer.start();

        try {
            String endpoint = "http://127.0.0.1:" + dohServer.getAddress().getPort() + "/dns-query";
            DoHResolver resolver = new DoHResolver(List.of(endpoint), true);

            List<InetAddress> resolved = resolver.resolve("mirror.example.invalid", 3000);
            assertEquals(1, resolved.size());
            assertEquals("93.184.216.34", resolved.get(0).getHostAddress());

            List<InetAddress> literal = resolver.resolve("127.0.0.1", 1000);
            assertEquals(1, literal.size());
            assertEquals("127.0.0.1", literal.get(0).getHostAddress());
        } finally {
            dohServer.stop(0);
        }
    }

    @Test
    public void dohResolver_filtersUlaCgnatNat64And6to4FromDohJson() throws Exception {
        HttpServer dohServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        dohServer.createContext("/dns-query", exchange -> {
            byte[] body = ("{\"Status\":0,\"Answer\":["
                    + "{\"name\":\"mirror.example.invalid.\",\"type\":1,\"TTL\":60,\"data\":\"100.64.0.1\"},"
                    + "{\"name\":\"mirror.example.invalid.\",\"type\":1,\"TTL\":60,\"data\":\"100.127.255.254\"},"
                    + "{\"name\":\"mirror.example.invalid.\",\"type\":28,\"TTL\":60,\"data\":\"fd12:3456:789a::1\"},"
                    + "{\"name\":\"mirror.example.invalid.\",\"type\":28,\"TTL\":60,\"data\":\"fc00::1\"},"
                    + "{\"name\":\"mirror.example.invalid.\",\"type\":28,\"TTL\":60,\"data\":\"64:ff9b::10.0.0.1\"},"
                    + "{\"name\":\"mirror.example.invalid.\",\"type\":28,\"TTL\":60,\"data\":\"2002:c0a8:0101::1\"},"
                    + "{\"name\":\"mirror.example.invalid.\",\"type\":28,\"TTL\":60,\"data\":\"2001:4860:4860::8888\"}"
                    + "]}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", "application/dns-json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        dohServer.start();

        try {
            String endpoint = "http://127.0.0.1:" + dohServer.getAddress().getPort() + "/dns-query";
            DoHResolver resolver = new DoHResolver(List.of(endpoint), true);

            List<InetAddress> resolved = resolver.resolve("mirror.example.invalid", 3000);
            assertEquals(1, resolved.size());
            assertEquals(InetAddress.getByName("2001:4860:4860::8888"), resolved.get(0));
        } finally {
            dohServer.stop(0);
        }
    }

    @Test
    public void fetchBytes_directHttpsViaDoh_preservesSniInTlsClientHello() throws Exception {
        byte[] capturedClientHello = new byte[2048];
        AtomicInteger capturedLen = new AtomicInteger(0);
        CountDownLatch helloReceived = new CountDownLatch(1);

        try (ServerSocket tlsSink = new ServerSocket(0, 4, InetAddress.getByName("127.0.0.1"))) {
            Thread listener = new Thread(() -> {
                try (Socket s = tlsSink.accept()) {
                    s.setSoTimeout(2000);
                    int n = s.getInputStream().read(capturedClientHello);
                    if (n > 0) {
                        capturedLen.set(n);
                    }
                    helloReceived.countDown();
                } catch (IOException ignored) {
                    helloReceived.countDown();
                }
            });
            listener.setDaemon(true);
            listener.start();

            CensorshipResistantFetcher fetcher = new CensorshipResistantFetcher(true);
            String httpsUrl = "https://localhost:" + tlsSink.getLocalPort() + "/manifest.json";

            // Expect IOException because tlsSink closes after reading ClientHello
            assertThrows(IOException.class, () ->
                    fetcher.fetchBytes(List.of(httpsUrl), null, 3000, 1024 * 1024));

            assertTrue(helloReceived.await(3, TimeUnit.SECONDS));
            int len = capturedLen.get();
            assertTrue("Expected TLS ClientHello bytes", len > 5);
            assertEquals("Expected TLS Handshake record (0x16)", 0x16, capturedClientHello[0] & 0xFF);
            String helloAscii = new String(capturedClientHello, 0, len, StandardCharsets.ISO_8859_1);
            assertTrue("TLS ClientHello must preserve SNI hostname", helloAscii.contains("localhost"));
        }
    }

    @Test
    public void fetchBytes_malformedLocationRedirect_failsOverToNextMirror() throws Exception {
        byte[] expected = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);

        HttpServer badRedirect = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        badRedirect.createContext("/manifest.json", exchange -> {
            exchange.getResponseHeaders().set("Location", "http://[::1");
            exchange.sendResponseHeaders(302, -1);
        });
        badRedirect.start();

        HttpServer goodMirror = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        goodMirror.createContext("/manifest.json", exchange -> {
            exchange.sendResponseHeaders(200, expected.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(expected);
            }
        });
        goodMirror.start();

        try {
            String url1 = "http://127.0.0.1:" + badRedirect.getAddress().getPort() + "/manifest.json";
            String url2 = "http://127.0.0.1:" + goodMirror.getAddress().getPort() + "/manifest.json";

            CensorshipResistantFetcher fetcher = new CensorshipResistantFetcher(true);
            byte[] actual = fetcher.fetchBytes(List.of(url1, url2), null, 3000, 1024 * 1024);
            assertArrayEquals(expected, actual);
        } finally {
            badRedirect.stop(0);
            goodMirror.stop(0);
        }
    }

    @Test
    public void fetchBytes_httpsToHttpRedirectDowngrade_isRejected() throws Exception {
        AtomicInteger downgradedHits = new AtomicInteger(0);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int port = server.getAddress().getPort();
        server.createContext("/start", exchange -> {
            exchange.getResponseHeaders().set("Location", "http://127.0.0.1:" + port + "/downgraded");
            exchange.sendResponseHeaders(302, -1);
        });
        server.createContext("/downgraded", exchange -> {
            downgradedHits.incrementAndGet();
            byte[] body = "downgraded".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();

        try {
            SSLSocketFactory passthroughTlsFactory = new PassthroughSSLSocketFactory();
            CensorshipResistantFetcher fetcher = new CensorshipResistantFetcher(
                    new DoHResolver(),
                    passthroughTlsFactory,
                    (host, session) -> true,
                    true
            );

            IOException ex = assertThrows(IOException.class, () ->
                    fetcher.fetchBytes(List.of("https://127.0.0.1:" + port + "/start"), null, 3000, 1024 * 1024));
            assertNotNullCauseMessage(ex, "downgrade");
            assertEquals(0, downgradedHits.get());
        } finally {
            server.stop(0);
        }
    }

    @Test
    public void fetchBytes_customUserAgentAndExtraHeaders_transmittedVerbatimAndRejectsCrlf() throws Exception {
        AtomicReference<String> seenUa = new AtomicReference<>();
        AtomicReference<String> seenHwid = new AtomicReference<>();
        AtomicReference<String> seenOs = new AtomicReference<>();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/sub", exchange -> {
            seenUa.set(exchange.getRequestHeaders().getFirst("User-Agent"));
            seenHwid.set(exchange.getRequestHeaders().getFirst("X-HWID"));
            seenOs.set(exchange.getRequestHeaders().getFirst("X-Device-OS"));
            byte[] body = "vless://ok".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();

        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/sub";
            CensorshipResistantFetcher fetcher = new CensorshipResistantFetcher(true);
            Map<String, String> headers = new LinkedHashMap<>();
            headers.put("X-HWID", "0123456789abcdef");
            headers.put("X-Device-OS", "Android");

            byte[] result = fetcher.fetchBytes(
                    List.of(url),
                    null,
                    3000,
                    1024 * 1024,
                    "Happ/2.5.0/android",
                    headers
            );
            assertEquals("vless://ok", new String(result, StandardCharsets.UTF_8));
            assertEquals("Happ/2.5.0/android", seenUa.get());
            assertEquals("0123456789abcdef", seenHwid.get());
            assertEquals("Android", seenOs.get());

            assertThrows(IllegalArgumentException.class, () ->
                    fetcher.fetchBytes(
                            List.of(url),
                            null,
                            3000,
                            1024,
                            "Bad\r\nUA",
                            headers
                    ));
            assertThrows(IllegalArgumentException.class, () ->
                    fetcher.fetchBytes(
                            List.of(url),
                            null,
                            3000,
                            1024,
                            "Happ/2.5.0/android",
                            Map.of("X-HWID", "abc\nEvil: 1")
                    ));
        } finally {
            server.stop(0);
        }
    }

    @Test
    public void fetchBytes_gzipDecompressesAndRejectsGzipBombExceedingMaxBytes() throws Exception {
        byte[] original = "{\"nodes\":[\"vless://a\",\"vless://b\"]}".getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream gzBuf = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(gzBuf)) {
            gz.write(original);
        }
        byte[] compressedValid = gzBuf.toByteArray();

        // 16 KiB of zeros compresses to < 100 bytes, exceeding maxBytes = 2048 upon decompression
        byte[] bombRaw = new byte[16 * 1024];
        ByteArrayOutputStream bombGz = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(bombGz)) {
            gz.write(bombRaw);
        }
        byte[] compressedBomb = bombGz.toByteArray();
        assertTrue(compressedBomb.length < 512);

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/gzip-ok", exchange -> {
            exchange.getResponseHeaders().set("Content-Encoding", "gzip");
            exchange.sendResponseHeaders(200, compressedValid.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(compressedValid);
            }
        });
        server.createContext("/gzip-bomb", exchange -> {
            exchange.getResponseHeaders().set("Content-Encoding", "gzip");
            exchange.sendResponseHeaders(200, compressedBomb.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(compressedBomb);
            }
        });
        server.start();

        try {
            CensorshipResistantFetcher fetcher = new CensorshipResistantFetcher(true);
            String okUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/gzip-ok";
            String bombUrl = "http://127.0.0.1:" + server.getAddress().getPort() + "/gzip-bomb";

            byte[] decompressed = fetcher.fetchBytes(List.of(okUrl), null, 3000, 2048);
            assertArrayEquals(original, decompressed);

            IOException ex = assertThrows(IOException.class, () ->
                    fetcher.fetchBytes(List.of(bombUrl), null, 3000, 2048));
            assertNotNullCauseMessage(ex, "maxbytes");
        } finally {
            server.stop(0);
        }
    }

    @Test
    public void fetchBytes_systemDnsFirstSucceedsWhenDohEndpointsAreUnreachable() throws Exception {
        byte[] expected = "system-dns-ok".getBytes(StandardCharsets.UTF_8);
        AtomicInteger dohHits = new AtomicInteger(0);

        // Unreachable / failing DoH server
        HttpServer deadDoh = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        deadDoh.createContext("/dns-query", exchange -> {
            dohHits.incrementAndGet();
            exchange.sendResponseHeaders(500, -1);
        });
        deadDoh.start();

        HttpServer target = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        target.createContext("/sub", exchange -> {
            exchange.sendResponseHeaders(200, expected.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(expected);
            }
        });
        target.start();

        try {
            String deadDohUrl = "http://127.0.0.1:" + deadDoh.getAddress().getPort() + "/dns-query";
            CensorshipResistantFetcher fetcher = new CensorshipResistantFetcher(
                    new DoHResolver(List.of(deadDohUrl), true),
                    true
            );
            String targetUrl = "http://localhost:" + target.getAddress().getPort() + "/sub";

            byte[] actual = fetcher.fetchBytes(List.of(targetUrl), null, 3000, 64 * 1024);
            assertArrayEquals(expected, actual);
            assertEquals("System DNS should succeed without hitting DoH fallback", 0, dohHits.get());
        } finally {
            deadDoh.stop(0);
            target.stop(0);
        }
    }

    @Test
    public void fetchBytes_externalToPrivateOrLoopbackRedirect_isRejected() throws Exception {
        AtomicInteger secretHits = new AtomicInteger(0);
        AtomicBoolean authSucceeded = new AtomicBoolean(false);
        ExecutorService executor = Executors.newCachedThreadPool();

        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        int httpPort = server.getAddress().getPort();
        server.createContext("/start", exchange -> {
            exchange.getResponseHeaders().set("Location", "http://127.0.0.1:" + httpPort + "/secret");
            exchange.sendResponseHeaders(302, -1);
        });
        server.createContext("/start-meta", exchange -> {
            exchange.getResponseHeaders().set("Location", "http://169.254.169.254/latest/meta-data");
            exchange.sendResponseHeaders(302, -1);
        });
        server.createContext("/secret", exchange -> {
            secretHits.incrementAndGet();
            byte[] body = "secret".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        server.start();

        try (ServerSocket socksListener = new ServerSocket(0, 8, InetAddress.getByName("127.0.0.1"))) {
            int socksPort = socksListener.getLocalPort();
            SessionCredentials creds = SessionCredentials.of(socksPort, 0, "tguser_ssrf", "tgpass_ssrf_secret");
            Map<String, String> hostOverrides = Map.of("public.example.invalid", "127.0.0.1");

            Thread acceptThread = new Thread(() -> {
                while (!socksListener.isClosed()) {
                    try {
                        Socket client = socksListener.accept();
                        executor.submit(() -> handleSocks5(client, creds, authSucceeded, hostOverrides));
                    } catch (IOException ignored) {
                        break;
                    }
                }
            });
            acceptThread.setDaemon(true);
            acceptThread.start();

            CensorshipResistantFetcher fetcher = new CensorshipResistantFetcher(true);
            IOException exLoopback = assertThrows(IOException.class, () -> fetcher.fetchBytes(
                    List.of("http://public.example.invalid:" + httpPort + "/start"),
                    creds,
                    3000,
                    1024 * 1024
            ));
            assertNotNullCauseMessage(exLoopback, "private/loopback");

            IOException exMeta = assertThrows(IOException.class, () -> fetcher.fetchBytes(
                    List.of("http://public.example.invalid:" + httpPort + "/start-meta"),
                    creds,
                    3000,
                    1024 * 1024
            ));
            assertNotNullCauseMessage(exMeta, "private/loopback");

            assertTrue(authSucceeded.get());
            assertEquals(0, secretHits.get());
        } finally {
            server.stop(0);
            executor.shutdownNow();
        }
    }

    @Test
    public void productionMode_rejectsCleartextHttpPrivateLoopbackAndDisabledDirectFallback() throws Exception {
        CensorshipResistantFetcher prodFetcher = new CensorshipResistantFetcher();

        for (String blockedUrl : Arrays.asList(
                "http://192.168.1.1/",
                "http://169.254.169.254/",
                "http://127.0.0.1/",
                "https://169.254.169.254/",
                "https://127.0.0.1/",
                "http://example.com/"
        )) {
            assertThrows("Production fetcher must reject " + blockedUrl, IOException.class, () ->
                    prodFetcher.fetchBytes(List.of(blockedUrl), null, 1000, 1024));
        }

        DoHResolver prodDoh = new DoHResolver(List.of("https://1.1.1.1/dns-query"));
        assertTrue(prodDoh.resolve("127.0.0.1", 500).isEmpty());
        assertTrue(prodDoh.resolve("localhost", 500).isEmpty());
        assertTrue(prodDoh.resolve("192.168.1.1", 500).isEmpty());

        AtomicInteger directHits = new AtomicInteger(0);
        HttpServer target = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        target.createContext("/sub", exchange -> {
            directHits.incrementAndGet();
            byte[] body = "ok".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        });
        target.start();

        int deadProxyPort;
        try (ServerSocket tmp = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))) {
            deadProxyPort = tmp.getLocalPort();
        }

        try {
            SessionCredentials deadProxy = SessionCredentials.of(deadProxyPort, 0, "u", "p");
            CensorshipResistantFetcher testFetcher = new CensorshipResistantFetcher(true);
            String url = "http://127.0.0.1:" + target.getAddress().getPort() + "/sub";
            assertThrows(IOException.class, () -> testFetcher.fetchBytes(
                    List.of(url),
                    deadProxy,
                    1000,
                    1024,
                    "v2rayNG/1.10.16",
                    Collections.emptyMap(),
                    false
            ));
            assertEquals("allowDirectFallback=false must not fall back to direct fetch", 0, directHits.get());
        } finally {
            target.stop(0);
        }
    }

    private static void assertNotNullCauseMessage(Throwable t, String needle) {
        Throwable cur = t;
        while (cur != null) {
            if (cur.getMessage() != null && cur.getMessage().toLowerCase().contains(needle)) {
                return;
            }
            cur = cur.getCause();
        }
        throw new AssertionError("Expected cause message containing '" + needle + "', got: " + t);
    }

    private static final class PassthroughSSLSocketFactory extends SSLSocketFactory {
        @Override
        public String[] getDefaultCipherSuites() {
            return new String[0];
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return new String[0];
        }

        @Override
        public Socket createSocket(Socket s, String host, int port, boolean autoClose) {
            return new PassthroughSSLSocket(s);
        }

        @Override
        public Socket createSocket(String host, int port) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Socket createSocket(String host, int port, InetAddress localHost, int localPort) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Socket createSocket(InetAddress host, int port) {
            throw new UnsupportedOperationException();
        }

        @Override
        public Socket createSocket(InetAddress address, int port, InetAddress localAddress, int localPort) {
            throw new UnsupportedOperationException();
        }
    }

    private static final class PassthroughSSLSocket extends SSLSocket {
        private final Socket delegate;
        private SSLParameters params = new SSLParameters();

        PassthroughSSLSocket(Socket delegate) {
            this.delegate = delegate;
        }

        @Override
        public InputStream getInputStream() throws IOException {
            return delegate.getInputStream();
        }

        @Override
        public OutputStream getOutputStream() throws IOException {
            return delegate.getOutputStream();
        }

        @Override
        public synchronized void close() throws IOException {
            delegate.close();
        }

        @Override
        public void setSoTimeout(int timeout) throws java.net.SocketException {
            delegate.setSoTimeout(timeout);
        }

        @Override
        public SSLParameters getSSLParameters() {
            return params;
        }

        @Override
        public void setSSLParameters(SSLParameters params) {
            this.params = params;
        }

        @Override
        public void startHandshake() {
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return new String[0];
        }

        @Override
        public String[] getEnabledCipherSuites() {
            return new String[0];
        }

        @Override
        public void setEnabledCipherSuites(String[] suites) {
        }

        @Override
        public String[] getSupportedProtocols() {
            return new String[0];
        }

        @Override
        public String[] getEnabledProtocols() {
            return new String[0];
        }

        @Override
        public void setEnabledProtocols(String[] protocols) {
        }

        @Override
        public SSLSession getSession() {
            return null;
        }

        @Override
        public void addHandshakeCompletedListener(HandshakeCompletedListener listener) {
        }

        @Override
        public void removeHandshakeCompletedListener(HandshakeCompletedListener listener) {
        }

        @Override
        public void setUseClientMode(boolean mode) {
        }

        @Override
        public boolean getUseClientMode() {
            return true;
        }

        @Override
        public void setNeedClientAuth(boolean need) {
        }

        @Override
        public boolean getNeedClientAuth() {
            return false;
        }

        @Override
        public void setWantClientAuth(boolean want) {
        }

        @Override
        public boolean getWantClientAuth() {
            return false;
        }

        @Override
        public void setEnableSessionCreation(boolean flag) {
        }

        @Override
        public boolean getEnableSessionCreation() {
            return false;
        }
    }

    private static void handleSocks5(Socket client, SessionCredentials expected, AtomicBoolean authSucceeded) {
        handleSocks5(client, expected, authSucceeded, Collections.emptyMap());
    }

    private static void handleSocks5(
            Socket client,
            SessionCredentials expected,
            AtomicBoolean authSucceeded,
            Map<String, String> hostOverrides
    ) {
        try (Socket c = client) {
            InputStream in = c.getInputStream();
            OutputStream out = c.getOutputStream();

            int ver = in.read();
            int nMethods = in.read();
            if (ver != 0x05 || nMethods <= 0) {
                return;
            }
            byte[] methods = in.readNBytes(nMethods);
            boolean supportsUserPass = false;
            for (byte m : methods) {
                if (m == 0x02) {
                    supportsUserPass = true;
                }
            }
            if (!supportsUserPass) {
                out.write(new byte[]{0x05, (byte) 0xFF});
                out.flush();
                return;
            }
            out.write(new byte[]{0x05, 0x02});
            out.flush();

            // RFC 1929 sub-negotiation
            int authVer = in.read();
            int uLen = in.read();
            String user = new String(in.readNBytes(uLen), StandardCharsets.UTF_8);
            int pLen = in.read();
            String pass = new String(in.readNBytes(pLen), StandardCharsets.UTF_8);
            if (authVer != 0x01 || !expected.getUsername().equals(user) || !expected.getPassword().equals(pass)) {
                out.write(new byte[]{0x01, 0x01});
                out.flush();
                return;
            }
            authSucceeded.set(true);
            out.write(new byte[]{0x01, 0x00});
            out.flush();

            // RFC 1928 CONNECT request
            byte[] hdr = in.readNBytes(4);
            if (hdr.length < 4 || hdr[0] != 0x05 || hdr[1] != 0x01) {
                return;
            }
            String destHost;
            int atyp = hdr[3] & 0xFF;
            if (atyp == 0x01) {
                destHost = InetAddress.getByAddress(in.readNBytes(4)).getHostAddress();
            } else if (atyp == 0x03) {
                int len = in.read();
                destHost = new String(in.readNBytes(len), StandardCharsets.UTF_8);
            } else if (atyp == 0x04) {
                destHost = InetAddress.getByAddress(in.readNBytes(16)).getHostAddress();
            } else {
                return;
            }
            byte[] portBytes = in.readNBytes(2);
            int destPort = ((portBytes[0] & 0xFF) << 8) | (portBytes[1] & 0xFF);

            String connectHost = hostOverrides.getOrDefault(destHost, destHost);
            try (Socket upstream = new Socket(connectHost, destPort)) {
                out.write(new byte[]{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0});
                out.flush();

                CountDownLatch done = new CountDownLatch(2);
                Thread t1 = new Thread(() -> pipe(in, getOutput(upstream), done));
                Thread t2 = new Thread(() -> pipe(getInput(upstream), out, done));
                t1.start();
                t2.start();
                done.await(5, TimeUnit.SECONDS);
            }
        } catch (Exception ignored) {
        }
    }

    private static InputStream getInput(Socket s) {
        try {
            return s.getInputStream();
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static OutputStream getOutput(Socket s) {
        try {
            return s.getOutputStream();
        } catch (IOException e) {
            throw new RuntimeException(e);
        }
    }

    private static void pipe(InputStream in, OutputStream out, CountDownLatch done) {
        try {
            byte[] buf = new byte[4096];
            int r;
            while ((r = in.read(buf)) != -1) {
                out.write(buf, 0, r);
                out.flush();
            }
        } catch (IOException ignored) {
        } finally {
            done.countDown();
        }
    }
}
