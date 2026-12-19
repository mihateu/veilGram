package org.telegram.vpnbypass.core.crypto;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonSyntaxException;

import org.telegram.vpnbypass.core.util.Base64Compat;

import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Parsed activation credential from either a {@code tgvpn://v1/...} invite link
 * or a legacy {@code http(s)://...} subscription URL.
 */
public final class ActivationCredential {

    private static final String INVITE_PREFIX = "tgvpn://v1/";

    private final byte[] clientSecret;
    private final List<String> initialSubUrls;
    private final List<String> bootstrapMirrors;
    private final String slotId;

    private ActivationCredential(
            byte[] clientSecret,
            List<String> initialSubUrls,
            List<String> bootstrapMirrors
    ) {
        this.clientSecret = clientSecret.clone();
        this.initialSubUrls = Collections.unmodifiableList(new ArrayList<>(initialSubUrls));
        this.bootstrapMirrors = Collections.unmodifiableList(new ArrayList<>(bootstrapMirrors));
        this.slotId = CanonicalUrlDeriver.deriveSlotId(this.clientSecret);
    }

    /**
     * Parses a {@code tgvpn://v1/<base64url>} invite link or {@code http(s)://...} subscription URL.
     */
    public static ActivationCredential parse(String rawInput) {
        if (rawInput == null) {
            throw new IllegalArgumentException("Activation credential input must not be null");
        }
        String trimmed = rawInput.trim();
        if (trimmed.isEmpty()) {
            throw new IllegalArgumentException("Activation credential input must not be empty");
        }

        if (trimmed.regionMatches(true, 0, "tgvpn://", 0, "tgvpn://".length())) {
            return parseInviteLink(trimmed);
        }

        return parseHttpUrl(trimmed);
    }

    private static ActivationCredential parseInviteLink(String trimmed) {
        if (!trimmed.regionMatches(true, 0, INVITE_PREFIX, 0, INVITE_PREFIX.length())) {
            throw new IllegalArgumentException("Unsupported tgvpn invite version or format");
        }
        String encodedPayload = trimmed.substring(INVITE_PREFIX.length()).trim();
        if (encodedPayload.isEmpty()) {
            throw new IllegalArgumentException("Empty tgvpn invite payload");
        }

        byte[] jsonBytes;
        try {
            jsonBytes = Base64Compat.decodeUrl(encodedPayload);
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid base64url encoding in invite link", e);
        }

        JsonObject obj;
        try {
            JsonElement parsed = JsonParser.parseString(new String(jsonBytes, StandardCharsets.UTF_8));
            if (!parsed.isJsonObject()) {
                throw new IllegalArgumentException("Invite payload must be a JSON object");
            }
            obj = parsed.getAsJsonObject();
        } catch (JsonSyntaxException e) {
            throw new IllegalArgumentException("Malformed JSON in invite link", e);
        }

        JsonElement kElem = obj.get("k");
        if (kElem == null || !kElem.isJsonPrimitive() || !kElem.getAsJsonPrimitive().isString()) {
            throw new IllegalArgumentException("Invite payload missing 'k' secret");
        }
        byte[] secret;
        try {
            secret = Base64Compat.decodeUrl(kElem.getAsString());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid base64url 'k' secret in invite", e);
        }
        if (secret.length != 32) {
            throw new IllegalArgumentException("Invite 'k' secret must decode to 32 bytes");
        }

        List<String> initialUrls = new ArrayList<>();
        JsonElement uElem = obj.get("u");
        if (uElem != null && !uElem.isJsonNull()) {
            if (!uElem.isJsonPrimitive() || !uElem.getAsJsonPrimitive().isString()) {
                throw new IllegalArgumentException("Invite 'u' field must be a string");
            }
            String u = uElem.getAsString().trim();
            if (!u.isEmpty()) {
                validateHttpScheme(u);
                initialUrls.add(u);
            }
        }

        List<String> mirrors = new ArrayList<>();
        JsonElement mElem = obj.get("m");
        if (mElem != null && !mElem.isJsonNull()) {
            if (!mElem.isJsonArray()) {
                throw new IllegalArgumentException("Invite 'm' field must be a JSON array");
            }
            JsonArray arr = mElem.getAsJsonArray();
            for (JsonElement item : arr) {
                if (!item.isJsonPrimitive() || !item.getAsJsonPrimitive().isString()) {
                    throw new IllegalArgumentException("Invite mirror entry must be a string");
                }
                String mirror = item.getAsString().trim();
                if (!mirror.isEmpty()) {
                    validateHttpScheme(mirror);
                    mirrors.add(mirror);
                }
            }
        }

        return new ActivationCredential(secret, initialUrls, mirrors);
    }

    private static ActivationCredential parseHttpUrl(String trimmed) {
        String withoutFragment = trimmed;
        int hashIdx = withoutFragment.indexOf('#');
        if (hashIdx >= 0) {
            withoutFragment = withoutFragment.substring(0, hashIdx);
        }
        validateHttpScheme(withoutFragment);
        byte[] secret = CanonicalUrlDeriver.deriveLegacySecret(trimmed);
        return new ActivationCredential(
                secret,
                Collections.singletonList(withoutFragment),
                Collections.emptyList()
        );
    }

    private static void validateHttpScheme(String url) {
        URI uri;
        try {
            uri = new URI(url);
        } catch (URISyntaxException e) {
            throw new IllegalArgumentException("Invalid URL syntax", e);
        }
        String scheme = uri.getScheme();
        String authority = uri.getRawAuthority();
        if (scheme == null || authority == null || authority.isEmpty()) {
            throw new IllegalArgumentException("URL must include scheme and host");
        }
        String lower = scheme.toLowerCase(Locale.ROOT);
        if (!"http".equals(lower) && !"https".equals(lower)) {
            throw new IllegalArgumentException("Unsupported URL scheme: " + scheme);
        }
    }

    public byte[] getClientSecret() {
        return clientSecret.clone();
    }

    public List<String> getInitialSubUrls() {
        return initialSubUrls;
    }

    public List<String> getBootstrapMirrors() {
        return bootstrapMirrors;
    }

    public String getSlotId() {
        return slotId;
    }

    public String getMaskedDisplayId() {
        return "#" + slotId.substring(0, 6);
    }

    @Override
    public String toString() {
        return "ActivationCredential{"
                + "maskedId='" + getMaskedDisplayId() + '\''
                + ", initialSubCount=" + initialSubUrls.size()
                + ", mirrorCount=" + bootstrapMirrors.size()
                + '}';
    }
}
