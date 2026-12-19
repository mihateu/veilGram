package org.telegram.vpnbypass.core.security;

import java.security.SecureRandom;
import java.util.Objects;

/**
 * Immutable per-session loopback proxy credentials kept exclusively in RAM.
 */
public final class SessionCredentials {

    private static final String LOOPBACK_HOST = "127.0.0.1";
    private static final int MIN_EPHEMERAL_PORT = 1024;
    private static final int MAX_PORT = 65535;
    private static final int USERNAME_BYTES = 16;
    private static final int PASSWORD_BYTES = 32;
    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();

    private final int socksPort;
    private final int httpPort;
    private final String username;
    private final String password;

    private SessionCredentials(int socksPort, int httpPort, String username, String password) {
        this.socksPort = socksPort;
        this.httpPort = httpPort;
        this.username = username;
        this.password = password;
    }

    public static SessionCredentials generate(int socksPort, int httpPort) {
        validatePorts(socksPort, httpPort);
        return new SessionCredentials(
                socksPort,
                httpPort,
                randomHex(USERNAME_BYTES),
                randomHex(PASSWORD_BYTES)
        );
    }

    public static SessionCredentials of(int socksPort, int httpPort, String username, String password) {
        validatePorts(socksPort, httpPort);
        if (username == null || username.isEmpty()) {
            throw new IllegalArgumentException("username must not be empty");
        }
        if (password == null || password.isEmpty()) {
            throw new IllegalArgumentException("password must not be empty");
        }
        return new SessionCredentials(socksPort, httpPort, username, password);
    }

    public String getHost() {
        return LOOPBACK_HOST;
    }

    public int getSocksPort() {
        return socksPort;
    }

    public int getHttpPort() {
        return httpPort;
    }

    public String getUsername() {
        return username;
    }

    public String getPassword() {
        return password;
    }

    public SessionCredentials withHttpPort(int newHttpPort) {
        validatePorts(this.socksPort, newHttpPort);
        return new SessionCredentials(this.socksPort, newHttpPort, this.username, this.password);
    }

    @Override
    public String toString() {
        return "SessionCredentials{"
                + "host='" + LOOPBACK_HOST + '\''
                + ", socksPort=" + socksPort
                + ", httpPort=" + httpPort
                + ", username='" + username + '\''
                + ", password='***'"
                + '}';
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) {
            return true;
        }
        if (!(o instanceof SessionCredentials that)) {
            return false;
        }
        return socksPort == that.socksPort
                && httpPort == that.httpPort
                && Objects.equals(username, that.username)
                && Objects.equals(password, that.password);
    }

    @Override
    public int hashCode() {
        return Objects.hash(socksPort, httpPort, username, password);
    }

    private static void validatePorts(int socksPort, int httpPort) {
        if (socksPort < MIN_EPHEMERAL_PORT || socksPort > MAX_PORT) {
            throw new IllegalArgumentException("socksPort must be in 1024..65535, got " + socksPort);
        }
        if (httpPort != 0 && (httpPort < MIN_EPHEMERAL_PORT || httpPort > MAX_PORT || httpPort == socksPort)) {
            throw new IllegalArgumentException(
                    "httpPort must be 0 or in 1024..65535 and != socksPort, got " + httpPort
            );
        }
    }

    private static String randomHex(int byteCount) {
        byte[] bytes = new byte[byteCount];
        SECURE_RANDOM.nextBytes(bytes);
        char[] chars = new char[byteCount * 2];
        for (int i = 0; i < byteCount; i++) {
            int v = bytes[i] & 0xFF;
            chars[i * 2] = HEX_CHARS[v >>> 4];
            chars[i * 2 + 1] = HEX_CHARS[v & 0x0F];
        }
        return new String(chars);
    }
}
