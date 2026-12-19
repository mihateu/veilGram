package org.telegram.vpnbypass.core.crypto;

import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.macs.HMac;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.KeyParameter;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;

/**
 * Deterministic URL canonicalization and key derivation matching the offline operator CLI.
 */
public final class CanonicalUrlDeriver {

    private static final byte[] LEGACY_URL_SALT = "tgvpn-apk-salt-v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] LEGACY_URL_INFO = "tgvpn-legacy-url-v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] SLOT_ID_INFO = "tgvpn-slot-id-v1".getBytes(StandardCharsets.UTF_8);
    private static final byte[] SLOT_ENC_INFO = "tgvpn-slot-enc-v1".getBytes(StandardCharsets.UTF_8);
    private static final char[] HEX_CHARS = "0123456789abcdef".toCharArray();

    private CanonicalUrlDeriver() {
    }

    /**
     * Canonicalizes a legacy subscription URL into {@code raw_path + ("?" + raw_query)},
     * stripping leading/trailing whitespace, {@code #fragment}, and a single trailing slash
     * when {@code raw_path.length() > 1}.
     */
    public static String canonicalizePathAndQuery(String url) {
        if (url == null) {
            throw new IllegalArgumentException("URL must not be null");
        }
        String cleaned = url.trim();
        if (cleaned.isEmpty()) {
            throw new IllegalArgumentException("URL must not be empty");
        }
        int hashIdx = cleaned.indexOf('#');
        if (hashIdx >= 0) {
            cleaned = cleaned.substring(0, hashIdx);
        }

        URI uri;
        try {
            uri = new URI(cleaned);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("Invalid URL syntax", e);
        }

        String scheme = uri.getScheme();
        String authority = uri.getRawAuthority();
        if (scheme == null || scheme.isEmpty() || authority == null || authority.isEmpty()) {
            throw new IllegalArgumentException("Invalid URL: missing scheme or host");
        }

        String rawPath = uri.getRawPath();
        if (rawPath == null || rawPath.isEmpty()) {
            rawPath = "/";
        } else if (rawPath.length() > 1 && rawPath.endsWith("/")) {
            rawPath = rawPath.substring(0, rawPath.length() - 1);
        }

        String rawQuery = uri.getRawQuery();
        if (rawQuery != null && !rawQuery.isEmpty()) {
            return rawPath + "?" + rawQuery;
        }
        return rawPath;
    }

    /**
     * Derives the 32-byte deterministic client secret from a legacy subscription URL.
     */
    public static byte[] deriveLegacySecret(String url) {
        byte[] ikm = canonicalizePathAndQuery(url).getBytes(StandardCharsets.UTF_8);
        return hkdfSha256(ikm, LEGACY_URL_SALT, LEGACY_URL_INFO, 32);
    }

    /**
     * Derives the 16-character lowercase hex slot identifier via HMAC-SHA256.
     */
    public static String deriveSlotId(byte[] clientSecret) {
        validateLength(clientSecret, 32, "clientSecret");
        HMac hmac = new HMac(new SHA256Digest());
        hmac.init(new KeyParameter(clientSecret));
        hmac.update(SLOT_ID_INFO, 0, SLOT_ID_INFO.length);
        byte[] digest = new byte[hmac.getMacSize()];
        hmac.doFinal(digest, 0);
        return toHex(digest, 8);
    }

    /**
     * Derives the 32-byte AES-256-GCM key for a client slot given the 16-byte manifest salt.
     */
    public static byte[] deriveSlotKey(byte[] clientSecret, byte[] manifestSalt) {
        validateLength(clientSecret, 32, "clientSecret");
        validateLength(manifestSalt, 16, "manifestSalt");
        return hkdfSha256(clientSecret, manifestSalt, SLOT_ENC_INFO, 32);
    }

    private static byte[] hkdfSha256(byte[] ikm, byte[] salt, byte[] info, int outLen) {
        HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
        hkdf.init(new HKDFParameters(ikm, salt, info));
        byte[] out = new byte[outLen];
        hkdf.generateBytes(out, 0, outLen);
        return out;
    }

    private static void validateLength(byte[] data, int expectedLen, String name) {
        if (data == null || data.length != expectedLen) {
            throw new IllegalArgumentException(
                    name + " must be exactly " + expectedLen + " bytes"
            );
        }
    }

    private static String toHex(byte[] bytes, int byteCount) {
        char[] chars = new char[byteCount * 2];
        for (int i = 0; i < byteCount; i++) {
            int v = bytes[i] & 0xFF;
            chars[i * 2] = HEX_CHARS[v >>> 4];
            chars[i * 2 + 1] = HEX_CHARS[v & 0x0F];
        }
        return new String(chars);
    }
}
