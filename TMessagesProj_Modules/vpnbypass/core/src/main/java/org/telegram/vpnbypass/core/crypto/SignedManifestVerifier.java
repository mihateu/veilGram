package org.telegram.vpnbypass.core.crypto;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.JsonPrimitive;
import com.google.gson.JsonSyntaxException;
import org.bouncycastle.crypto.InvalidCipherTextException;
import org.bouncycastle.crypto.engines.AESEngine;
import org.bouncycastle.crypto.modes.GCMBlockCipher;
import org.bouncycastle.crypto.params.AEADParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.params.KeyParameter;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.telegram.vpnbypass.core.util.Base64Compat;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

/**
 * Verifies Ed25519-signed subscription manifests, enforces anti-rollback and clock-skew bounds,
 * and decrypts the client's AES-256-GCM slot.
 */
public final class SignedManifestVerifier {

    public static final long CLOCK_SKEW_TOLERANCE_SEC = 300L;
    private static final int DEFAULT_REFRESH_SEC = 21600;
    private static final String MANIFEST_SIG_PREFIX = "tgvpn-manifest-v1";
    private static final int GCM_NONCE_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int GCM_TAG_BYTES = GCM_TAG_BITS / 8;

    private SignedManifestVerifier() {
    }

    public enum SlotStatus {
        ACTIVE,
        REVOKED,
        NOT_FOUND
    }

    public static final class ManifestSlotResult {
        private final long version;
        private final SlotStatus status;
        private final List<String> subUrls;
        private final List<String> mirrors;
        private final int refreshSec;

        public ManifestSlotResult(
                long version,
                SlotStatus status,
                List<String> subUrls,
                List<String> mirrors,
                int refreshSec
        ) {
            this.version = version;
            this.status = status;
            this.subUrls = Collections.unmodifiableList(new ArrayList<>(subUrls));
            this.mirrors = Collections.unmodifiableList(new ArrayList<>(mirrors));
            this.refreshSec = refreshSec;
        }

        public long getVersion() {
            return version;
        }

        public SlotStatus getStatus() {
            return status;
        }

        public List<String> getSubUrls() {
            return subUrls;
        }

        public List<String> getMirrors() {
            return mirrors;
        }

        public int getRefreshSec() {
            return refreshSec;
        }
    }

    public static ManifestSlotResult verifyAndDecryptSlot(
            String manifestJson,
            byte[] operatorEd25519PubKey32,
            byte[] clientSecret,
            long lastSeenVersion,
            long nowEpochSec
    ) throws ManifestSecurityException {
        if (manifestJson == null || manifestJson.trim().isEmpty()) {
            throw new ManifestSecurityException("Manifest JSON is empty");
        }
        if (operatorEd25519PubKey32 == null || operatorEd25519PubKey32.length != 32) {
            throw new ManifestSecurityException("Operator Ed25519 public key must be 32 bytes");
        }
        if (clientSecret == null || clientSecret.length != 32) {
            throw new ManifestSecurityException("Client secret must be 32 bytes");
        }

        JsonObject root = parseJsonObject(manifestJson, "Manifest");
        long version = requireLong(root, "v");
        long iat = requireLong(root, "iat");
        long exp = requireLong(root, "exp");
        String saltB64 = requireString(root, "salt");
        byte[] saltBytes = decodeBase64(saltB64, "salt");
        if (saltBytes.length != 16) {
            throw new ManifestSecurityException("Manifest salt must decode to 16 bytes");
        }

        List<String> manifestMirrors = requireStringList(root, "mirrors");
        TreeMap<String, String> sortedSlots = requireSlotsMap(root);

        String sigB64 = requireString(root, "sig");
        byte[] sigBytes = decodeBase64(sigB64, "sig");
        if (sigBytes.length != 64) {
            throw new ManifestSecurityException("Manifest signature must decode to 64 bytes");
        }

        byte[] canonicalMessage = buildCanonicalMessage(version, iat, exp, saltB64, manifestMirrors, sortedSlots);
        verifyEd25519Signature(operatorEd25519PubKey32, canonicalMessage, sigBytes);

        if (version < 0 || version < lastSeenVersion) {
            throw new ManifestSecurityException(
                    "Manifest version rollback rejected: v=" + version + ", lastSeen=" + lastSeenVersion
            );
        }
        if (exp < iat) {
            throw new ManifestSecurityException("Manifest exp is earlier than iat");
        }
        if (iat > nowEpochSec + CLOCK_SKEW_TOLERANCE_SEC) {
            throw new ManifestSecurityException("Manifest issued too far in the future");
        }
        if (nowEpochSec > exp + CLOCK_SKEW_TOLERANCE_SEC) {
            throw new ManifestSecurityException("Manifest has expired");
        }

        String slotId = CanonicalUrlDeriver.deriveSlotId(clientSecret);
        String encryptedSlotB64 = sortedSlots.get(slotId);
        if (encryptedSlotB64 == null) {
            return new ManifestSlotResult(
                    version,
                    SlotStatus.NOT_FOUND,
                    Collections.emptyList(),
                    manifestMirrors,
                    DEFAULT_REFRESH_SEC
            );
        }

        byte[] slotKey = CanonicalUrlDeriver.deriveSlotKey(clientSecret, saltBytes);
        byte[] plaintextBytes = decryptSlotPayload(encryptedSlotB64, slotKey, version, slotId);
        JsonObject slotObj = parseJsonObject(new String(plaintextBytes, StandardCharsets.UTF_8), "Decrypted slot");

        String statusStr = requireString(slotObj, "status");
        SlotStatus status;
        if ("active".equals(statusStr)) {
            status = SlotStatus.ACTIVE;
        } else if ("revoked".equals(statusStr)) {
            status = SlotStatus.REVOKED;
        } else {
            throw new ManifestSecurityException("Unsupported slot status: " + statusStr);
        }

        List<String> subUrls = status == SlotStatus.REVOKED
                ? Collections.emptyList()
                : optionalStringList(slotObj, "sub_urls", Collections.emptyList());
        List<String> slotMirrors = optionalStringList(slotObj, "mirrors", manifestMirrors);
        int refreshSec = optionalPositiveInt(slotObj, "refresh_sec", DEFAULT_REFRESH_SEC);

        return new ManifestSlotResult(version, status, subUrls, slotMirrors, refreshSec);
    }

    private static byte[] buildCanonicalMessage(
            long version,
            long iat,
            long exp,
            String saltB64,
            List<String> mirrors,
            TreeMap<String, String> sortedSlots
    ) {
        List<String> sortedMirrors = new ArrayList<>(mirrors);
        Collections.sort(sortedMirrors);

        StringBuilder slotLines = new StringBuilder();
        int idx = 0;
        for (Map.Entry<String, String> entry : sortedSlots.entrySet()) {
            if (idx++ > 0) {
                slotLines.append('\n');
            }
            slotLines.append(entry.getKey()).append(':').append(entry.getValue());
        }

        String msg = MANIFEST_SIG_PREFIX + "\n"
                + version + "\n"
                + iat + "\n"
                + exp + "\n"
                + saltB64 + "\n"
                + joinComma(sortedMirrors) + "\n"
                + slotLines;
        return msg.getBytes(StandardCharsets.UTF_8);
    }

    private static String joinComma(List<String> items) {
        if (items == null || items.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(items.get(i));
        }
        return sb.toString();
    }

    private static void verifyEd25519Signature(byte[] pubKey32, byte[] message, byte[] sigBytes)
            throws ManifestSecurityException {
        try {
            Ed25519PublicKeyParameters pubParams = new Ed25519PublicKeyParameters(pubKey32, 0);
            Ed25519Signer verifier = new Ed25519Signer();
            verifier.init(false, pubParams);
            verifier.update(message, 0, message.length);
            if (!verifier.verifySignature(sigBytes)) {
                throw new ManifestSecurityException("Ed25519 signature verification failed");
            }
        } catch (ManifestSecurityException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new ManifestSecurityException("Ed25519 verification error", e);
        }
    }

    private static byte[] decryptSlotPayload(String slotB64, byte[] slotKey, long version, String slotId)
            throws ManifestSecurityException {
        byte[] raw = decodeBase64(slotB64, "slot");
        if (raw.length < GCM_NONCE_BYTES + GCM_TAG_BYTES) {
            throw new ManifestSecurityException("Encrypted slot payload too short");
        }
        byte[] nonce = Arrays.copyOfRange(raw, 0, GCM_NONCE_BYTES);
        byte[] cipherAndTag = Arrays.copyOfRange(raw, GCM_NONCE_BYTES, raw.length);
        byte[] aad = ("v" + version + "|" + slotId).getBytes(StandardCharsets.UTF_8);

        GCMBlockCipher gcm = (GCMBlockCipher) GCMBlockCipher.newInstance(AESEngine.newInstance());
        AEADParameters params = new AEADParameters(new KeyParameter(slotKey), GCM_TAG_BITS, nonce, aad);
        gcm.init(false, params);

        byte[] output = new byte[gcm.getOutputSize(cipherAndTag.length)];
        try {
            int len = gcm.processBytes(cipherAndTag, 0, cipherAndTag.length, output, 0);
            len += gcm.doFinal(output, len);
            return len == output.length ? output : Arrays.copyOf(output, len);
        } catch (InvalidCipherTextException e) {
            throw new ManifestSecurityException("Slot AES-256-GCM decryption/authentication failed", e);
        }
    }

    private static JsonObject parseJsonObject(String json, String label) throws ManifestSecurityException {
        try {
            JsonElement elem = JsonParser.parseString(json);
            if (!elem.isJsonObject()) {
                throw new ManifestSecurityException(label + " must be a JSON object");
            }
            return elem.getAsJsonObject();
        } catch (JsonSyntaxException e) {
            throw new ManifestSecurityException(label + " contains malformed JSON", e);
        }
    }

    private static long requireLong(JsonObject obj, String key) throws ManifestSecurityException {
        JsonElement elem = obj.get(key);
        if (elem == null || !elem.isJsonPrimitive()) {
            throw new ManifestSecurityException("Missing numeric field: " + key);
        }
        JsonPrimitive prim = elem.getAsJsonPrimitive();
        if (!prim.isNumber()) {
            throw new ManifestSecurityException("Field must be numeric: " + key);
        }
        try {
            return prim.getAsLong();
        } catch (NumberFormatException e) {
            throw new ManifestSecurityException("Invalid integer field: " + key, e);
        }
    }

    private static String requireString(JsonObject obj, String key) throws ManifestSecurityException {
        JsonElement elem = obj.get(key);
        if (elem == null || !elem.isJsonPrimitive() || !elem.getAsJsonPrimitive().isString()) {
            throw new ManifestSecurityException("Missing string field: " + key);
        }
        return elem.getAsString();
    }

    private static List<String> requireStringList(JsonObject obj, String key) throws ManifestSecurityException {
        JsonElement elem = obj.get(key);
        if (elem == null || !elem.isJsonArray()) {
            throw new ManifestSecurityException("Missing array field: " + key);
        }
        return extractStringList(elem.getAsJsonArray(), key);
    }

    private static List<String> optionalStringList(JsonObject obj, String key, List<String> fallback)
            throws ManifestSecurityException {
        JsonElement elem = obj.get(key);
        if (elem == null || elem.isJsonNull()) {
            return fallback;
        }
        if (!elem.isJsonArray()) {
            throw new ManifestSecurityException("Field must be an array: " + key);
        }
        return extractStringList(elem.getAsJsonArray(), key);
    }

    private static List<String> extractStringList(JsonArray arr, String key) throws ManifestSecurityException {
        List<String> out = new ArrayList<>(arr.size());
        for (JsonElement item : arr) {
            if (!item.isJsonPrimitive() || !item.getAsJsonPrimitive().isString()) {
                throw new ManifestSecurityException("Array element must be a string in " + key);
            }
            out.add(item.getAsString());
        }
        return out;
    }

    private static TreeMap<String, String> requireSlotsMap(JsonObject obj) throws ManifestSecurityException {
        JsonElement elem = obj.get("slots");
        if (elem == null || !elem.isJsonObject()) {
            throw new ManifestSecurityException("Missing 'slots' object");
        }
        TreeMap<String, String> map = new TreeMap<>();
        for (Map.Entry<String, JsonElement> entry : elem.getAsJsonObject().entrySet()) {
            JsonElement val = entry.getValue();
            if (!val.isJsonPrimitive() || !val.getAsJsonPrimitive().isString()) {
                throw new ManifestSecurityException("Slot value must be a string for key " + entry.getKey());
            }
            map.put(entry.getKey(), val.getAsString());
        }
        return map;
    }

    private static int optionalPositiveInt(JsonObject obj, String key, int defaultValue)
            throws ManifestSecurityException {
        JsonElement elem = obj.get(key);
        if (elem == null || elem.isJsonNull()) {
            return defaultValue;
        }
        if (!elem.isJsonPrimitive() || !elem.getAsJsonPrimitive().isNumber()) {
            throw new ManifestSecurityException("Field must be numeric: " + key);
        }
        int val = elem.getAsInt();
        return val > 0 ? val : defaultValue;
    }

    private static byte[] decodeBase64(String b64, String field) throws ManifestSecurityException {
        try {
            return Base64Compat.decode(b64);
        } catch (IllegalArgumentException e) {
            throw new ManifestSecurityException("Invalid Base64 in field: " + field, e);
        }
    }
}
