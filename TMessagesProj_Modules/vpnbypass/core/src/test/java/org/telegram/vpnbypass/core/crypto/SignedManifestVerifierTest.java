package org.telegram.vpnbypass.core.crypto;

import com.google.gson.Gson;
import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;
import org.junit.BeforeClass;
import org.junit.Test;
import org.telegram.vpnbypass.core.util.Base64Compat;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

public class SignedManifestVerifierTest {

    private static final Gson GSON = new Gson();
    private static JsonObject vectors;
    private static byte[] pubKey32;
    private static String manifestV15Json;

    @BeforeClass
    public static void loadVectors() throws Exception {
        try (InputStream is = SignedManifestVerifierTest.class.getResourceAsStream("/crypto_vectors.json")) {
            assertNotNull("crypto_vectors.json must exist in test resources", is);
            vectors = GSON.fromJson(new InputStreamReader(is, StandardCharsets.UTF_8), JsonObject.class);
        }
        pubKey32 = hexToBytes(vectors.get("ed25519_pubkey_hex").getAsString());
        assertEquals(32, pubKey32.length);
        manifestV15Json = GSON.toJson(vectors.getAsJsonObject("manifest_v15"));
    }

    @Test
    public void canonicalUrlDeriver_matchesAllCrossLanguageVectors() {
        JsonArray cases = vectors.getAsJsonArray("canonicalization_cases");
        assertTrue(cases.size() >= 8);
        for (JsonElement elem : cases) {
            JsonObject c = elem.getAsJsonObject();
            String input = c.get("input").getAsString();
            String expected = c.get("expected").getAsString();
            assertEquals("Failed for input: " + input, expected, CanonicalUrlDeriver.canonicalizePathAndQuery(input));
        }

        assertThrows(IllegalArgumentException.class, () -> CanonicalUrlDeriver.canonicalizePathAndQuery(null));
        assertThrows(IllegalArgumentException.class, () -> CanonicalUrlDeriver.canonicalizePathAndQuery("   "));
        assertThrows(IllegalArgumentException.class, () -> CanonicalUrlDeriver.canonicalizePathAndQuery("not-a-url"));
        assertThrows(IllegalArgumentException.class, () -> CanonicalUrlDeriver.canonicalizePathAndQuery("/sub/only"));
    }

    @Test
    public void activationCredential_parsesInviteLinkAndMasksToString() {
        JsonObject invite = vectors.getAsJsonObject("invite_client");
        ActivationCredential cred = ActivationCredential.parse(invite.get("invite_link").getAsString());

        byte[] secret = cred.getClientSecret();
        assertArrayEquals(hexToBytes(invite.get("client_secret_hex").getAsString()), secret);

        // Verify defensive copy
        Arrays.fill(secret, (byte) 0);
        assertArrayEquals(hexToBytes(invite.get("client_secret_hex").getAsString()), cred.getClientSecret());

        assertEquals(invite.get("slot_id").getAsString(), cred.getSlotId());
        assertEquals("#" + invite.get("slot_id").getAsString().substring(0, 6), cred.getMaskedDisplayId());
        assertEquals(List.of(invite.get("initial_sub_url").getAsString()), cred.getInitialSubUrls());

        JsonArray expectedMirrors = invite.getAsJsonArray("mirrors");
        assertEquals(expectedMirrors.size(), cred.getBootstrapMirrors().size());
        for (int i = 0; i < expectedMirrors.size(); i++) {
            assertEquals(expectedMirrors.get(i).getAsString(), cred.getBootstrapMirrors().get(i));
        }

        String text = cred.toString();
        assertTrue(text.contains(cred.getMaskedDisplayId()));
        assertFalse(text.contains(invite.get("client_secret_hex").getAsString()));
        assertFalse(text.contains(invite.get("client_secret_b64url").getAsString()));
        assertFalse(text.contains(invite.get("initial_sub_url").getAsString()));
        assertFalse(text.contains(invite.get("slot_id").getAsString()));
    }

    @Test
    public void activationCredential_parsesLegacyUrlAndRejectsInvalidSchemes() {
        JsonObject legacy = vectors.getAsJsonObject("legacy_url_client");
        ActivationCredential cred = ActivationCredential.parse(legacy.get("raw_url").getAsString());

        assertArrayEquals(hexToBytes(legacy.get("client_secret_hex").getAsString()), cred.getClientSecret());
        assertEquals(legacy.get("slot_id").getAsString(), cred.getSlotId());
        assertEquals(List.of("https://Panel.Old.com:8443/sub/AbCd_123/?flag=xray"), cred.getInitialSubUrls());
        assertTrue(cred.getBootstrapMirrors().isEmpty());

        String text = cred.toString();
        assertFalse(text.contains(legacy.get("client_secret_hex").getAsString()));
        assertFalse(text.contains("AbCd_123"));

        assertThrows(IllegalArgumentException.class, () -> ActivationCredential.parse(null));
        assertThrows(IllegalArgumentException.class, () -> ActivationCredential.parse("   "));
        assertThrows(IllegalArgumentException.class, () -> ActivationCredential.parse("ftp://example.com/sub"));
        assertThrows(IllegalArgumentException.class, () -> ActivationCredential.parse("http://example.com/sub"));
        assertThrows(IllegalArgumentException.class, () -> ActivationCredential.parse("vless://uuid@host:443"));
        assertThrows(IllegalArgumentException.class, () -> ActivationCredential.parse("tgvpn://v2/abc"));
        assertThrows(IllegalArgumentException.class, () -> ActivationCredential.parse("tgvpn://v1/!!!"));
        String httpInvitePayload = Base64Compat.encodeUrlNoPad(
                "{\"k\":\"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\",\"u\":\"http://panel.example/sub\",\"m\":[]}"
                        .getBytes(StandardCharsets.UTF_8));
        assertThrows(IllegalArgumentException.class, () -> ActivationCredential.parse("tgvpn://v1/" + httpInvitePayload));
    }

    @Test
    public void verifyAndDecryptSlot_inviteClient_active() throws Exception {
        JsonObject invite = vectors.getAsJsonObject("invite_client");
        ActivationCredential cred = ActivationCredential.parse(invite.get("invite_link").getAsString());

        SignedManifestVerifier.ManifestSlotResult result = SignedManifestVerifier.verifyAndDecryptSlot(
                manifestV15Json,
                pubKey32,
                cred.getClientSecret(),
                15L,
                1760000100L
        );

        assertEquals(15L, result.getVersion());
        assertEquals(SignedManifestVerifier.SlotStatus.ACTIVE, result.getStatus());

        JsonObject expected = invite.getAsJsonObject("expected_plaintext");
        assertEquals(expected.get("refresh_sec").getAsInt(), result.getRefreshSec());
        assertEquals(List.of(
                "https://panel.new.example/sub/InviteClientToken",
                "https://backup.new.example/sub/InviteClientToken"
        ), result.getSubUrls());
        assertEquals(List.of(
                "https://mirror2.example.invalid/manifest.json",
                "https://mirror1.example.invalid/manifest.json"
        ), result.getMirrors());
    }

    @Test
    public void verifyAndDecryptSlot_legacyUrlClient_active() throws Exception {
        JsonObject legacy = vectors.getAsJsonObject("legacy_url_client");
        ActivationCredential cred = ActivationCredential.parse(legacy.get("raw_url").getAsString());

        SignedManifestVerifier.ManifestSlotResult result = SignedManifestVerifier.verifyAndDecryptSlot(
                manifestV15Json,
                pubKey32,
                cred.getClientSecret(),
                0L,
                1760000100L
        );

        assertEquals(15L, result.getVersion());
        assertEquals(SignedManifestVerifier.SlotStatus.ACTIVE, result.getStatus());
        assertEquals(List.of("https://panel.new.example:8443/sub/AbCd_123?flag=xray"), result.getSubUrls());
        assertEquals(21600, result.getRefreshSec());
    }

    @Test
    public void verifyAndDecryptSlot_revokedClient_revoked() throws Exception {
        JsonObject revoked = vectors.getAsJsonObject("revoked_client");
        byte[] revokedSecret = hexToBytes(revoked.get("client_secret_hex").getAsString());

        SignedManifestVerifier.ManifestSlotResult result = SignedManifestVerifier.verifyAndDecryptSlot(
                manifestV15Json,
                pubKey32,
                revokedSecret,
                15L,
                1760000100L
        );

        assertEquals(15L, result.getVersion());
        assertEquals(SignedManifestVerifier.SlotStatus.REVOKED, result.getStatus());
        assertTrue(result.getSubUrls().isEmpty());
        assertEquals(21600, result.getRefreshSec());
    }

    @Test
    public void verifyAndDecryptSlot_unknownClient_notFound() throws Exception {
        byte[] unknownSecret = new byte[32];
        Arrays.fill(unknownSecret, (byte) 0x42);

        SignedManifestVerifier.ManifestSlotResult result = SignedManifestVerifier.verifyAndDecryptSlot(
                manifestV15Json,
                pubKey32,
                unknownSecret,
                15L,
                1760000100L
        );

        assertEquals(15L, result.getVersion());
        assertEquals(SignedManifestVerifier.SlotStatus.NOT_FOUND, result.getStatus());
        assertTrue(result.getSubUrls().isEmpty());
        assertEquals(List.of(
                "https://mirror2.example.invalid/manifest.json",
                "https://mirror1.example.invalid/manifest.json"
        ), result.getMirrors());
    }

    @Test
    public void verifyAndDecryptSlot_tamperedManifest_throwsManifestSecurityException() {
        String tamperedJson = GSON.toJson(vectors.getAsJsonObject("tampered_manifest"));
        byte[] secret = hexToBytes(vectors.getAsJsonObject("invite_client").get("client_secret_hex").getAsString());

        assertThrows(ManifestSecurityException.class, () ->
                SignedManifestVerifier.verifyAndDecryptSlot(tamperedJson, pubKey32, secret, 0L, 1760000100L));

        JsonObject badSigManifest = GSON.fromJson(manifestV15Json, JsonObject.class);
        byte[] sig = Base64.getDecoder().decode(badSigManifest.get("sig").getAsString());
        sig[0] ^= 0x01;
        badSigManifest.addProperty("sig", Base64.getEncoder().encodeToString(sig));
        assertThrows(ManifestSecurityException.class, () ->
                SignedManifestVerifier.verifyAndDecryptSlot(GSON.toJson(badSigManifest), pubKey32, secret, 0L, 1760000100L));
    }

    @Test
    public void verifyAndDecryptSlot_tamperedCiphertextAndAad_throwsManifestSecurityException() throws Exception {
        byte[] seed = new byte[32];
        new SecureRandom().nextBytes(seed);
        Ed25519PrivateKeyParameters priv = new Ed25519PrivateKeyParameters(seed, 0);
        Ed25519PublicKeyParameters pub = priv.generatePublicKey();
        byte[] customPub32 = pub.getEncoded();

        byte[] secret = hexToBytes(vectors.getAsJsonObject("invite_client").get("client_secret_hex").getAsString());
        String slotId = CanonicalUrlDeriver.deriveSlotId(secret);
        byte[] salt = Base64.getDecoder().decode(vectors.getAsJsonObject("manifest_v15").get("salt").getAsString());
        byte[] slotKey = CanonicalUrlDeriver.deriveSlotKey(secret, salt);

        // Encrypt a valid slot for v=15
        byte[] nonce = new byte[12];
        Arrays.fill(nonce, (byte) 0x55);
        byte[] plaintext = "{\"status\":\"active\",\"sub_urls\":[\"https://ok.example/sub\"],\"mirrors\":[\"https://m.example/m.json\"],\"refresh_sec\":3600}"
                .getBytes(StandardCharsets.UTF_8);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(slotKey, "AES"), new GCMParameterSpec(128, nonce));
        cipher.updateAAD(("v15|" + slotId).getBytes(StandardCharsets.UTF_8));
        byte[] ct = cipher.doFinal(plaintext);
        byte[] combined = new byte[nonce.length + ct.length];
        System.arraycopy(nonce, 0, combined, 0, nonce.length);
        System.arraycopy(ct, 0, combined, nonce.length, ct.length);

        // Case 1: Tamper ciphertext byte and re-sign with valid key -> GCM auth tag mismatch
        byte[] tamperedCombined = combined.clone();
        tamperedCombined[tamperedCombined.length - 1] ^= 0x01;
        String tamperedSlotManifest = buildSignedManifest(
                priv, 15L, 1760000000L, 1762592000L,
                Base64.getEncoder().encodeToString(salt),
                List.of("https://m.example/m.json"),
                Map.of(slotId, Base64.getEncoder().encodeToString(tamperedCombined))
        );
        assertThrows(ManifestSecurityException.class, () ->
                SignedManifestVerifier.verifyAndDecryptSlot(tamperedSlotManifest, customPub32, secret, 0L, 1760000100L));

        // Case 2: Valid v15 ciphertext placed into v16 signed manifest -> AAD mismatch
        String aadMismatchManifest = buildSignedManifest(
                priv, 16L, 1760000000L, 1762592000L,
                Base64.getEncoder().encodeToString(salt),
                List.of("https://m.example/m.json"),
                Map.of(slotId, Base64.getEncoder().encodeToString(combined))
        );
        assertThrows(ManifestSecurityException.class, () ->
                SignedManifestVerifier.verifyAndDecryptSlot(aadMismatchManifest, customPub32, secret, 0L, 1760000100L));
    }

    @Test
    public void verifyAndDecryptSlot_rollback_throwsManifestSecurityException() {
        byte[] secret = hexToBytes(vectors.getAsJsonObject("invite_client").get("client_secret_hex").getAsString());
        assertThrows(ManifestSecurityException.class, () ->
                SignedManifestVerifier.verifyAndDecryptSlot(manifestV15Json, pubKey32, secret, 16L, 1760000100L));
    }

    @Test
    public void verifyAndDecryptSlot_expirationAndClockSkewTolerance() throws Exception {
        byte[] secret = hexToBytes(vectors.getAsJsonObject("invite_client").get("client_secret_hex").getAsString());
        long iat = 1760000000L;
        long exp = 1762592000L;

        // +240s past exp is within 300s skew tolerance
        SignedManifestVerifier.ManifestSlotResult withinExpSkew = SignedManifestVerifier.verifyAndDecryptSlot(
                manifestV15Json, pubKey32, secret, 15L, exp + 240L);
        assertEquals(SignedManifestVerifier.SlotStatus.ACTIVE, withinExpSkew.getStatus());

        // +300s exact boundary is allowed
        SignedManifestVerifier.ManifestSlotResult atExpBoundary = SignedManifestVerifier.verifyAndDecryptSlot(
                manifestV15Json, pubKey32, secret, 15L, exp + 300L);
        assertEquals(SignedManifestVerifier.SlotStatus.ACTIVE, atExpBoundary.getStatus());

        // +301s past exp is rejected
        assertThrows(ManifestSecurityException.class, () ->
                SignedManifestVerifier.verifyAndDecryptSlot(manifestV15Json, pubKey32, secret, 15L, exp + 301L));

        // -240s before iat is within 300s skew tolerance
        SignedManifestVerifier.ManifestSlotResult withinIatSkew = SignedManifestVerifier.verifyAndDecryptSlot(
                manifestV15Json, pubKey32, secret, 15L, iat - 240L);
        assertEquals(SignedManifestVerifier.SlotStatus.ACTIVE, withinIatSkew.getStatus());

        // -301s before iat is rejected
        assertThrows(ManifestSecurityException.class, () ->
                SignedManifestVerifier.verifyAndDecryptSlot(manifestV15Json, pubKey32, secret, 15L, iat - 301L));
    }

    @Test
    public void base64Compat_strictStandardAndUrlSafeRoundTripAndValidation() {
        byte[][] payloads = new byte[][]{
                new byte[0],
                new byte[]{0x01},
                new byte[]{0x01, 0x02},
                new byte[]{0x01, 0x02, 0x03},
                new byte[]{(byte) 0xFB, (byte) 0xFF, (byte) 0xBF, 0x00, 0x7F},
                hexToBytes(vectors.getAsJsonObject("invite_client").get("client_secret_hex").getAsString())
        };
        for (byte[] p : payloads) {
            String std = Base64Compat.encode(p);
            assertArrayEquals(p, Base64Compat.decode(std));
            String url = Base64Compat.encodeUrlNoPad(p);
            assertFalse(url.contains("="));
            assertArrayEquals(p, Base64Compat.decodeUrl(url));
        }

        // Standard decode rejects URL-safe chars, whitespace, and malformed padding
        assertThrows(IllegalArgumentException.class, () -> Base64Compat.decode(null));
        assertThrows(IllegalArgumentException.class, () -> Base64Compat.decode("a-b_"));
        assertThrows(IllegalArgumentException.class, () -> Base64Compat.decode("ab cd"));
        assertThrows(IllegalArgumentException.class, () -> Base64Compat.decode("a=bc"));
        assertThrows(IllegalArgumentException.class, () -> Base64Compat.decode("a"));
        assertThrows(IllegalArgumentException.class, () -> Base64Compat.decode("AA="));
        assertThrows(IllegalArgumentException.class, () -> Base64Compat.decode("A==="));

        // URL-safe decode rejects standard +/ chars, whitespace, and malformed padding
        assertThrows(IllegalArgumentException.class, () -> Base64Compat.decodeUrl(null));
        assertThrows(IllegalArgumentException.class, () -> Base64Compat.decodeUrl("a+b/"));
        assertThrows(IllegalArgumentException.class, () -> Base64Compat.decodeUrl("ab cd"));
        assertThrows(IllegalArgumentException.class, () -> Base64Compat.decodeUrl("a=bc"));
        assertThrows(IllegalArgumentException.class, () -> Base64Compat.decodeUrl("a"));
        assertArrayEquals(new byte[]{0x00}, Base64Compat.decodeUrl("AA=="));
    }

    private static String buildSignedManifest(
            Ed25519PrivateKeyParameters priv,
            long v,
            long iat,
            long exp,
            String saltB64,
            List<String> mirrors,
            Map<String, String> slots
    ) {
        List<String> sortedMirrors = mirrors.stream().sorted().toList();
        TreeMap<String, String> sortedSlots = new TreeMap<>(slots);
        StringBuilder slotLines = new StringBuilder();
        int idx = 0;
        for (Map.Entry<String, String> entry : sortedSlots.entrySet()) {
            if (idx++ > 0) {
                slotLines.append('\n');
            }
            slotLines.append(entry.getKey()).append(':').append(entry.getValue());
        }
        String canonical = "tgvpn-manifest-v1\n"
                + v + "\n"
                + iat + "\n"
                + exp + "\n"
                + saltB64 + "\n"
                + String.join(",", sortedMirrors) + "\n"
                + slotLines;

        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, priv);
        byte[] msgBytes = canonical.getBytes(StandardCharsets.UTF_8);
        signer.update(msgBytes, 0, msgBytes.length);
        byte[] sig = signer.generateSignature();

        JsonObject obj = new JsonObject();
        obj.addProperty("v", v);
        obj.addProperty("iat", iat);
        obj.addProperty("exp", exp);
        obj.addProperty("salt", saltB64);
        obj.add("mirrors", GSON.toJsonTree(mirrors));
        obj.add("slots", GSON.toJsonTree(slots));
        obj.addProperty("sig", Base64.getEncoder().encodeToString(sig));
        return GSON.toJson(obj);
    }

    private static byte[] hexToBytes(String hex) {
        int len = hex.length();
        byte[] out = new byte[len / 2];
        for (int i = 0; i < len; i += 2) {
            out[i / 2] = (byte) Integer.parseInt(hex.substring(i, i + 2), 16);
        }
        return out;
    }
}
