package org.telegram.vpnbypass;

import java.util.Collections;
import java.util.List;

/**
 * Build-time operator trust anchor and default manifest mirror configuration.
 */
public final class VpnBypassBuildConfig {

    /**
     * 32-byte Ed25519 public key (64 hex chars) used to verify signed subscription manifests.
     * Replace with the operator's production Ed25519 public key before release builds.
     */
    public static final String OPERATOR_ED25519_PUBKEY_HEX =
            "0000000000000000000000000000000000000000000000000000000000000000";

    /**
     * Default CDN/DoH-accessible manifest mirrors checked during bootstrap and updates.
     */
    public static final List<String> DEFAULT_MANIFEST_MIRRORS = Collections.emptyList();

    private VpnBypassBuildConfig() {
    }

    public static boolean hasConfiguredOperatorPubKey() {
        byte[] key = getOperatorEd25519PubKey();
        if (key.length != 32) {
            return false;
        }
        for (byte b : key) {
            if (b != 0) {
                return true;
            }
        }
        return false;
    }

    public static byte[] getOperatorEd25519PubKey() {
        String hex = OPERATOR_ED25519_PUBKEY_HEX != null ? OPERATOR_ED25519_PUBKEY_HEX.trim() : "";
        if (hex.length() != 64) {
            throw new IllegalStateException("OPERATOR_ED25519_PUBKEY_HEX must be 64 hex characters");
        }
        byte[] out = new byte[32];
        for (int i = 0; i < 32; i++) {
            int hi = Character.digit(hex.charAt(i * 2), 16);
            int lo = Character.digit(hex.charAt(i * 2 + 1), 16);
            if (hi < 0 || lo < 0) {
                throw new IllegalStateException("Invalid hex character in OPERATOR_ED25519_PUBKEY_HEX");
            }
            out[i] = (byte) ((hi << 4) | lo);
        }
        return out;
    }
}
