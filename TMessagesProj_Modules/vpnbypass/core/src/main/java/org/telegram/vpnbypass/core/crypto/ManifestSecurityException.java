package org.telegram.vpnbypass.core.crypto;

/**
 * Thrown when signed manifest verification, anti-rollback checks, freshness bounds,
 * or slot AEAD decryption fails.
 */
public class ManifestSecurityException extends Exception {

    public ManifestSecurityException(String message) {
        super(message);
    }

    public ManifestSecurityException(String message, Throwable cause) {
        super(message, cause);
    }
}
