package org.telegram.vpnbypass.core;

import org.junit.After;
import org.junit.Test;
import org.telegram.vpnbypass.core.security.SessionCredentials;
import org.telegram.vpnbypass.core.util.SafeLogger;

import java.util.ArrayList;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class FoundationSecurityTest {

    @After
    public void resetLoggerSink() {
        SafeLogger.setSink(null);
    }

    @Test
    public void redact_stripsProxyUrisTokensUuidsAndExternalIps_keepsLoopback() {
        assertEquals("", SafeLogger.redact(null));

        String raw = "Connecting via vless://550e8400-e29b-41d4-a716-446655440000@198.51.100.42:443?security=reality#DE "
                + "fallback hy2://secretpass@203.0.113.9:8443?sni=example.com "
                + "invite tgvpn://v1/eyJrIjoiYWJjIn0 "
                + "sub https://panel.example.com/sub/secretToken123?flag=xray "
                + "uuid 550e8400-e29b-41d4-a716-446655440000 "
                + "token=0123456789abcdef0123456789abcdef0123456789abcdef "
                + "ext4 93.184.216.34 ext6 [2001:db8::42]:443 "
                + "local 127.0.0.1:10808 zero 0.0.0.0 loopback6 ::1";

        String redacted = SafeLogger.redact(raw);

        assertFalse(redacted.contains("550e8400-e29b-41d4-a716-446655440000"));
        assertFalse(redacted.contains("198.51.100.42"));
        assertFalse(redacted.contains("203.0.113.9"));
        assertFalse(redacted.contains("secretpass"));
        assertFalse(redacted.contains("eyJrIjoiYWJjIn0"));
        assertFalse(redacted.contains("panel.example.com"));
        assertFalse(redacted.contains("secretToken123"));
        assertFalse(redacted.contains("0123456789abcdef"));
        assertFalse(redacted.contains("93.184.216.34"));
        assertFalse(redacted.contains("2001:db8::42"));

        assertTrue(redacted.contains("[REDACTED]"));
        assertTrue(redacted.contains("[REDACTED_URL]"));
        assertTrue(redacted.contains("[REDACTED_UUID]"));
        assertTrue(redacted.contains("[REDACTED_SECRET]"));
        assertTrue(redacted.contains("[REDACTED_IP]"));

        assertTrue(redacted.contains("127.0.0.1:10808"));
        assertTrue(redacted.contains("0.0.0.0"));
        assertTrue(redacted.contains("::1"));
    }

    @Test
    public void redact_stripsOtherSchemesAndQueryUrlsAndLogsViaSink() {
        String otherUris = "vmess://eyJhZGQiOiIxLjIuMy40In0= hysteria2://pw@1.2.3.4:443 "
                + "trojan://pass@1.2.3.4:443 ss://YWVzLTI1Ni1nY206cGFzcw==@1.2.3.4:8388 "
                + "wireguard://privkey@1.2.3.4:51820 "
                + "url1 https://api.example.org/subscribe?id=99 "
                + "url2 https://api.example.org/path?token=mysecretvalue "
                + "url3 https://api.example.org/config?foo=bar";

        String redacted = SafeLogger.redact(otherUris);
        assertFalse(redacted.contains("eyJhZGQiOiIxLjIuMy40In0="));
        assertFalse(redacted.contains("1.2.3.4"));
        assertFalse(redacted.contains("api.example.org"));
        assertFalse(redacted.contains("mysecretvalue"));

        List<String> captured = new ArrayList<>();
        List<Throwable> capturedThrowables = new ArrayList<>();
        SafeLogger.setSink((level, tag, message, t) -> {
            captured.add(level + ":" + tag + ":" + message);
            capturedThrowables.add(t);
        });
        SafeLogger.info("Core", "vless://abc@8.8.8.8:443");
        SafeLogger.warn("Core", "https://panel.example.com/sub/abc123");
        SafeLogger.error("Core", "ip 8.8.4.4", new RuntimeException("boom https://panel.tld/a8f92c1e",
                new IllegalStateException("cause 203.0.113.5")));

        assertEquals(3, captured.size());
        assertFalse(captured.get(0).contains("8.8.8.8"));
        assertTrue(captured.get(1).contains("[REDACTED_URL]"));
        assertTrue(captured.get(2).contains("[REDACTED_IP]"));
        assertTrue(captured.get(2).contains("RuntimeException: boom [REDACTED_URL] <- IllegalStateException: cause [REDACTED_IP]"));
        assertFalse(captured.get(2).contains("a8f92c1e"));
        assertFalse(captured.get(2).contains("203.0.113.5"));
        assertEquals(null, capturedThrowables.get(2));

        // Non-root paths without /sub/ are also redacted, while root host is preserved
        assertEquals("[REDACTED_URL]", SafeLogger.redact("https://panel.tld/a8f92c1e"));
        assertEquals("https://panel.tld/", SafeLogger.redact("https://panel.tld/"));

        // Cause chain bounded to 6 levels
        Throwable chain = new IllegalArgumentException("level7");
        for (int i = 6; i >= 1; i--) {
            chain = new RuntimeException("level" + i, chain);
        }
        String redactedChain = SafeLogger.redactThrowable(chain);
        assertTrue(redactedChain.contains("level1"));
        assertTrue(redactedChain.contains("level6"));
        assertFalse(redactedChain.contains("level7"));
    }

    @Test
    public void sessionCredentials_generates256BitRandomAuth_masksToString_rejectsInvalidPorts() {
        SessionCredentials creds = SessionCredentials.generate(10808, 10809);
        assertEquals("127.0.0.1", creds.getHost());
        assertEquals(10808, creds.getSocksPort());
        assertEquals(10809, creds.getHttpPort());
        assertTrue(creds.getUsername().matches("^[0-9a-f]{32}$"));
        assertTrue(creds.getPassword().matches("^[0-9a-f]{64}$"));

        SessionCredentials second = SessionCredentials.generate(10808, 0);
        assertEquals(0, second.getHttpPort());
        assertNotEquals(creds.getUsername(), second.getUsername());
        assertNotEquals(creds.getPassword(), second.getPassword());

        String text = creds.toString();
        assertFalse(text.contains(creds.getPassword()));
        assertTrue(text.contains("***"));
        assertTrue(text.contains("127.0.0.1"));

        SessionCredentials updated = second.withHttpPort(18080);
        assertEquals(18080, updated.getHttpPort());
        assertEquals(second.getUsername(), updated.getUsername());
        assertEquals(second.getPassword(), updated.getPassword());

        SessionCredentials manual = SessionCredentials.of(20808, 0, "user1", "pass1");
        assertEquals("127.0.0.1", manual.getHost());
        assertEquals("user1", manual.getUsername());
        assertEquals("pass1", manual.getPassword());
        assertFalse(manual.toString().contains("pass1"));

        assertThrows(IllegalArgumentException.class, () -> SessionCredentials.generate(0, 10809));
        assertThrows(IllegalArgumentException.class, () -> SessionCredentials.generate(1023, 10809));
        assertThrows(IllegalArgumentException.class, () -> SessionCredentials.generate(65536, 10809));
        assertThrows(IllegalArgumentException.class, () -> SessionCredentials.generate(10808, 1023));
        assertThrows(IllegalArgumentException.class, () -> SessionCredentials.generate(10808, 65536));
        assertThrows(IllegalArgumentException.class, () -> SessionCredentials.generate(10808, 10808));
        assertThrows(IllegalArgumentException.class, () -> creds.withHttpPort(10808));
        assertThrows(IllegalArgumentException.class, () -> creds.withHttpPort(80));
        assertThrows(IllegalArgumentException.class, () -> SessionCredentials.of(10808, 10809, "", "pass"));
        assertThrows(IllegalArgumentException.class, () -> SessionCredentials.of(10808, 10809, "user", null));
    }
}
