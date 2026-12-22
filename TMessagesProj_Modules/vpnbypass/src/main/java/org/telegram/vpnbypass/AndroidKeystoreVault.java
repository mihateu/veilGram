package org.telegram.vpnbypass;

import android.content.Context;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;

import com.google.gson.JsonArray;
import com.google.gson.JsonElement;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;

import org.telegram.vpnbypass.core.model.OutboundNode;
import org.telegram.vpnbypass.core.parser.OutboundNodeValidator;
import org.telegram.vpnbypass.core.util.Base64Compat;
import org.telegram.vpnbypass.core.util.SafeLogger;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Hardware/KeyStore-backed encrypted storage for subscription credentials,
 * manifest metadata, and cached {@link OutboundNode} definitions.
 * Ephemeral {@code SessionCredentials} are never stored here.
 */
public final class AndroidKeystoreVault {

    private static final String TAG = "AndroidKeystoreVault";
    private static final String KEYSTORE_PROVIDER = "AndroidKeyStore";
    private static final String KEY_ALIAS = "tg_vpnbypass_vault_key_v1";
    private static final String CIPHER_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int GCM_TAG_BITS = 128;
    private static final int VAULT_FORMAT_VERSION = 1;
    private static final String VAULT_FILE_NAME = "vpnbypass_vault.bin";
    private static final String VAULT_TMP_NAME = "vpnbypass_vault.bin.tmp";

    public static final class VaultData {
        public boolean bypassEnabled;
        public byte[] clientSecret;
        public String maskedId = "";
        public List<String> initialSubUrls = new ArrayList<>();
        public List<String> activeSubUrls = new ArrayList<>();
        public List<String> bootstrapMirrors = new ArrayList<>();
        public List<String> cachedMirrors = new ArrayList<>();
        public long lastSeenManifestVersion;
        public long lastManifestRefreshEpochSec;
        public int refreshIntervalSec = 21600;
        public String selectedNodeId = "";
        public List<OutboundNode> cachedNodes = new ArrayList<>();

        public boolean hasCredential() {
            return clientSecret != null && clientSecret.length == 32;
        }

        public VaultData copy() {
            VaultData c = new VaultData();
            c.bypassEnabled = this.bypassEnabled;
            c.clientSecret = this.clientSecret != null ? this.clientSecret.clone() : null;
            c.maskedId = this.maskedId != null ? this.maskedId : "";
            c.initialSubUrls = new ArrayList<>(this.initialSubUrls);
            c.activeSubUrls = new ArrayList<>(this.activeSubUrls);
            c.bootstrapMirrors = new ArrayList<>(this.bootstrapMirrors);
            c.cachedMirrors = new ArrayList<>(this.cachedMirrors);
            c.lastSeenManifestVersion = this.lastSeenManifestVersion;
            c.lastManifestRefreshEpochSec = this.lastManifestRefreshEpochSec;
            c.refreshIntervalSec = this.refreshIntervalSec;
            c.selectedNodeId = this.selectedNodeId != null ? this.selectedNodeId : "";
            c.cachedNodes = new ArrayList<>(this.cachedNodes);
            return c;
        }
    }

    private final File vaultFile;
    private final File vaultTempFile;
    private final File legacyVaultFile;
    private final File legacyVaultTempFile;
    private final Object lock = new Object();

    public AndroidKeystoreVault(Context context) {
        Context appContext = context.getApplicationContext();
        File filesDir = appContext.getFilesDir();
        File noBackupDir = appContext.getNoBackupFilesDir();
        File storageDir = noBackupDir != null ? noBackupDir : filesDir;
        this.vaultFile = new File(storageDir, VAULT_FILE_NAME);
        this.vaultTempFile = new File(storageDir, VAULT_TMP_NAME);
        if (noBackupDir != null && filesDir != null && !noBackupDir.equals(filesDir)) {
            this.legacyVaultFile = new File(filesDir, VAULT_FILE_NAME);
            this.legacyVaultTempFile = new File(filesDir, VAULT_TMP_NAME);
        } else {
            this.legacyVaultFile = null;
            this.legacyVaultTempFile = null;
        }
    }

    public VaultData load() {
        synchronized (lock) {
            if (vaultFile.exists()) {
                VaultData loaded = decryptVaultFileLocked(vaultFile);
                if (loaded == null) {
                    wipeFileLocked();
                    return new VaultData();
                }
                wipeLegacyFilesLocked();
                return loaded;
            }
            if (legacyVaultFile != null && legacyVaultFile.exists()) {
                VaultData migrated = decryptVaultFileLocked(legacyVaultFile);
                if (migrated == null) {
                    wipeLegacyFilesLocked();
                    return new VaultData();
                }
                try {
                    save(migrated);
                    wipeLegacyFilesLocked();
                } catch (IOException e) {
                    SafeLogger.error(TAG, "Failed to migrate vault to noBackupFilesDir", e);
                }
                return migrated;
            }
            return new VaultData();
        }
    }

    private VaultData decryptVaultFileLocked(File sourceFile) {
        byte[] plaintext = null;
        try {
            byte[] fileBytes = readFileBytes(sourceFile);
            if (fileBytes.length < 3) {
                return null;
            }
            int version = fileBytes[0] & 0xFF;
            int ivLen = fileBytes[1] & 0xFF;
            if (version != VAULT_FORMAT_VERSION || ivLen <= 0 || ivLen > 32
                    || fileBytes.length <= 2 + ivLen) {
                SafeLogger.warn(TAG, "Invalid vault header; resetting vault");
                return null;
            }
            byte[] iv = Arrays.copyOfRange(fileBytes, 2, 2 + ivLen);
            byte[] ciphertext = Arrays.copyOfRange(fileBytes, 2 + ivLen, fileBytes.length);

            SecretKey key = getOrCreateSecretKeyLocked(false);
            if (key == null) {
                SafeLogger.warn(TAG, "Vault KeyStore key missing; resetting vault");
                return null;
            }
            Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, iv));
            plaintext = cipher.doFinal(ciphertext);
            return deserializeVaultData(new String(plaintext, StandardCharsets.UTF_8));
        } catch (GeneralSecurityException | IOException | RuntimeException e) {
            SafeLogger.error(TAG, "Failed to decrypt vault; wiping corrupted state", e);
            return null;
        } finally {
            if (plaintext != null) {
                Arrays.fill(plaintext, (byte) 0);
            }
        }
    }

    public void save(VaultData data) throws IOException {
        synchronized (lock) {
            VaultData safeData = data != null ? data : new VaultData();
            byte[] plaintext = serializeVaultData(safeData).getBytes(StandardCharsets.UTF_8);
            try {
                SecretKey key = getOrCreateSecretKeyLocked(true);
                Cipher cipher = Cipher.getInstance(CIPHER_TRANSFORMATION);
                cipher.init(Cipher.ENCRYPT_MODE, key);
                byte[] iv = cipher.getIV();
                if (iv == null || iv.length == 0 || iv.length > 255) {
                    throw new IOException("Unexpected GCM IV length");
                }
                byte[] ciphertext = cipher.doFinal(plaintext);

                ByteArrayOutputStream out = new ByteArrayOutputStream(2 + iv.length + ciphertext.length);
                out.write(VAULT_FORMAT_VERSION);
                out.write(iv.length);
                out.write(iv);
                out.write(ciphertext);

                writeFileAtomicallyLocked(out.toByteArray());
            } catch (GeneralSecurityException e) {
                throw new IOException("Failed to encrypt vault data", e);
            } finally {
                Arrays.fill(plaintext, (byte) 0);
            }
        }
    }

    public void wipeAll() {
        synchronized (lock) {
            wipeFileLocked();
            wipeLegacyFilesLocked();
            try {
                KeyStore keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER);
                keyStore.load(null);
                if (keyStore.containsAlias(KEY_ALIAS)) {
                    keyStore.deleteEntry(KEY_ALIAS);
                }
            } catch (GeneralSecurityException | IOException e) {
                SafeLogger.error(TAG, "Failed to delete KeyStore vault alias", e);
            }
        }
    }

    private SecretKey getOrCreateSecretKeyLocked(boolean createIfMissing)
            throws GeneralSecurityException, IOException {
        KeyStore keyStore = KeyStore.getInstance(KEYSTORE_PROVIDER);
        keyStore.load(null);
        if (keyStore.containsAlias(KEY_ALIAS)) {
            KeyStore.Entry entry = keyStore.getEntry(KEY_ALIAS, null);
            if (entry instanceof KeyStore.SecretKeyEntry) {
                return ((KeyStore.SecretKeyEntry) entry).getSecretKey();
            }
        }
        if (!createIfMissing) {
            return null;
        }
        KeyGenerator keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER);
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT
        )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setRandomizedEncryptionRequired(true)
                .build();
        keyGenerator.init(spec);
        return keyGenerator.generateKey();
    }

    private void wipeFileLocked() {
        overwriteAndDelete(vaultTempFile);
        overwriteAndDelete(vaultFile);
    }

    private void wipeLegacyFilesLocked() {
        overwriteAndDelete(legacyVaultTempFile);
        overwriteAndDelete(legacyVaultFile);
    }

    private static void overwriteAndDelete(File file) {
        if (file == null || !file.exists()) {
            return;
        }
        long length = file.length();
        if (length > 0 && length <= 4 * 1024 * 1024) {
            byte[] noise = new byte[(int) Math.min(length, 4096)];
            new SecureRandom().nextBytes(noise);
            try (FileOutputStream fos = new FileOutputStream(file, false)) {
                long remaining = length;
                while (remaining > 0) {
                    int chunk = (int) Math.min(remaining, noise.length);
                    fos.write(noise, 0, chunk);
                    remaining -= chunk;
                }
                fos.getFD().sync();
            } catch (IOException ignored) {
            }
        }
        //noinspection ResultOfMethodCallIgnored
        file.delete();
    }

    private void writeFileAtomicallyLocked(byte[] bytes) throws IOException {
        try (FileOutputStream fos = new FileOutputStream(vaultTempFile, false)) {
            fos.write(bytes);
            fos.getFD().sync();
        }
        if (vaultFile.exists() && !vaultFile.delete()) {
            throw new IOException("Unable to replace existing vault file");
        }
        if (!vaultTempFile.renameTo(vaultFile)) {
            try (FileOutputStream fos = new FileOutputStream(vaultFile, false)) {
                fos.write(bytes);
                fos.getFD().sync();
            }
            //noinspection ResultOfMethodCallIgnored
            vaultTempFile.delete();
        }
    }

    private static byte[] readFileBytes(File file) throws IOException {
        long len = file.length();
        if (len > 8 * 1024 * 1024) {
            throw new IOException("Vault file exceeds size bound");
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream((int) Math.max(256, len));
        byte[] buf = new byte[4096];
        try (FileInputStream fis = new FileInputStream(file)) {
            int r;
            while ((r = fis.read(buf)) != -1) {
                out.write(buf, 0, r);
            }
        }
        return out.toByteArray();
    }

    private static String serializeVaultData(VaultData data) {
        JsonObject root = new JsonObject();
        root.addProperty("bypassEnabled", data.bypassEnabled);
        root.addProperty(
                "clientSecretB64",
                data.clientSecret != null && data.clientSecret.length > 0
                        ? Base64Compat.encode(data.clientSecret)
                        : ""
        );
        root.addProperty("maskedId", data.maskedId != null ? data.maskedId : "");
        root.add("initialSubUrls", toJsonStringArray(data.initialSubUrls));
        root.add("activeSubUrls", toJsonStringArray(data.activeSubUrls));
        root.add("bootstrapMirrors", toJsonStringArray(data.bootstrapMirrors));
        root.add("cachedMirrors", toJsonStringArray(data.cachedMirrors));
        root.addProperty("lastSeenManifestVersion", data.lastSeenManifestVersion);
        root.addProperty("lastManifestRefreshEpochSec", data.lastManifestRefreshEpochSec);
        root.addProperty("refreshIntervalSec", data.refreshIntervalSec);
        root.addProperty("selectedNodeId", data.selectedNodeId != null ? data.selectedNodeId : "");

        JsonArray nodesArr = new JsonArray();
        if (data.cachedNodes != null) {
            for (OutboundNode node : data.cachedNodes) {
                if (node != null && OutboundNodeValidator.isSafeAndValid(node)) {
                    nodesArr.add(nodeToJson(node));
                }
            }
        }
        root.add("cachedNodes", nodesArr);
        return root.toString();
    }

    private static VaultData deserializeVaultData(String json) {
        VaultData data = new VaultData();
        JsonElement parsed = JsonParser.parseString(json);
        if (!parsed.isJsonObject()) {
            return data;
        }
        JsonObject root = parsed.getAsJsonObject();
        data.bypassEnabled = optBoolean(root, "bypassEnabled", false);
        String secretB64 = optString(root, "clientSecretB64", "");
        if (!secretB64.isEmpty()) {
            byte[] decoded = Base64Compat.decode(secretB64);
            if (decoded.length == 32) {
                data.clientSecret = decoded;
            }
        }
        data.maskedId = optString(root, "maskedId", "");
        data.initialSubUrls = fromJsonStringArray(root.get("initialSubUrls"));
        data.activeSubUrls = fromJsonStringArray(root.get("activeSubUrls"));
        data.bootstrapMirrors = fromJsonStringArray(root.get("bootstrapMirrors"));
        data.cachedMirrors = fromJsonStringArray(root.get("cachedMirrors"));
        data.lastSeenManifestVersion = optLong(root, "lastSeenManifestVersion", 0L);
        data.lastManifestRefreshEpochSec = optLong(root, "lastManifestRefreshEpochSec", 0L);
        data.refreshIntervalSec = optInt(root, "refreshIntervalSec", 21600);
        data.selectedNodeId = optString(root, "selectedNodeId", "");

        JsonElement nodesEl = root.get("cachedNodes");
        if (nodesEl != null && nodesEl.isJsonArray()) {
            for (JsonElement el : nodesEl.getAsJsonArray()) {
                if (el != null && el.isJsonObject()) {
                    OutboundNode node = nodeFromJson(el.getAsJsonObject());
                    if (node != null && OutboundNodeValidator.isSafeAndValid(node)) {
                        data.cachedNodes.add(node);
                    }
                }
            }
        }
        return data;
    }

    private static JsonObject nodeToJson(OutboundNode node) {
        JsonObject obj = new JsonObject();
        obj.addProperty("displayName", node.getDisplayName());
        obj.addProperty("protocol", node.getProtocol().name());
        obj.addProperty("transport", node.getTransport().name());
        obj.addProperty("security", node.getSecurity().name());
        obj.addProperty("host", node.getHost());
        obj.addProperty("port", node.getPort());
        obj.addProperty("udpCapable", node.isUdpCapable());
        obj.addProperty("allowInsecure", node.isAllowInsecure());
        obj.addProperty("credential", node.getCredential());
        obj.addProperty("cipher", node.getCipher());
        obj.addProperty("flow", node.getFlow());
        obj.addProperty("alterId", node.getAlterId());
        obj.addProperty("path", node.getPath());
        obj.addProperty("hostHeader", node.getHostHeader());
        obj.addProperty("serviceName", node.getServiceName());
        obj.addProperty("grpcMultiMode", node.isGrpcMultiMode());
        obj.addProperty("xhttpMode", node.getXhttpMode());
        if (node.getXhttpExtraJson() != null) {
            obj.addProperty("xhttpExtraJson", node.getXhttpExtraJson());
        }
        obj.addProperty("tcpHeaderType", node.getTcpHeaderType());
        obj.addProperty("sni", node.getSni());
        obj.add("alpn", toJsonStringArray(node.getAlpn()));
        obj.addProperty("fingerprint", node.getFingerprint());
        obj.addProperty("realityPublicKey", node.getRealityPublicKey());
        obj.addProperty("realityShortId", node.getRealityShortId());
        obj.addProperty("realitySpiderX", node.getRealitySpiderX());
        obj.addProperty("pinnedPeerCertSha256", node.getPinnedPeerCertSha256());
        obj.addProperty("obfsType", node.getObfsType());
        obj.addProperty("obfsPassword", node.getObfsPassword());
        obj.addProperty("upMbps", node.getUpMbps());
        obj.addProperty("downMbps", node.getDownMbps());
        obj.addProperty("hopPorts", node.getHopPorts());
        obj.addProperty("hopInterval", node.getHopInterval());
        obj.add("addresses", toJsonStringArray(node.getAddresses()));
        obj.addProperty("peerPublicKey", node.getPeerPublicKey());
        obj.addProperty("preSharedKey", node.getPreSharedKey());
        obj.addProperty("mtu", node.getMtu());
        JsonArray resArr = new JsonArray();
        for (Integer r : node.getReserved()) {
            resArr.add(r);
        }
        obj.add("reserved", resArr);
        return obj;
    }

    private static OutboundNode nodeFromJson(JsonObject obj) {
        try {
            OutboundNode.Protocol protocol = OutboundNode.Protocol.valueOf(optString(obj, "protocol", ""));
            OutboundNode.Transport transport = OutboundNode.Transport.valueOf(optString(obj, "transport", "TCP"));
            OutboundNode.Security security = OutboundNode.Security.valueOf(optString(obj, "security", "NONE"));

            List<Integer> reserved = new ArrayList<>();
            JsonElement resEl = obj.get("reserved");
            if (resEl != null && resEl.isJsonArray()) {
                for (JsonElement item : resEl.getAsJsonArray()) {
                    if (item.isJsonPrimitive() && item.getAsJsonPrimitive().isNumber()) {
                        reserved.add(item.getAsInt());
                    }
                }
            }

            return OutboundNode.builder()
                    .displayName(optString(obj, "displayName", ""))
                    .protocol(protocol)
                    .transport(transport)
                    .security(security)
                    .host(optString(obj, "host", ""))
                    .port(optInt(obj, "port", 0))
                    .udpCapable(optBoolean(obj, "udpCapable", true))
                    .allowInsecure(optBoolean(obj, "allowInsecure", false))
                    .credential(optString(obj, "credential", ""))
                    .cipher(optString(obj, "cipher", ""))
                    .flow(optString(obj, "flow", ""))
                    .alterId(optInt(obj, "alterId", 0))
                    .path(optString(obj, "path", ""))
                    .hostHeader(optString(obj, "hostHeader", ""))
                    .serviceName(optString(obj, "serviceName", ""))
                    .grpcMultiMode(optBoolean(obj, "grpcMultiMode", false))
                    .xhttpMode(optString(obj, "xhttpMode", ""))
                    .xhttpExtraJson(obj.has("xhttpExtraJson") && !obj.get("xhttpExtraJson").isJsonNull()
                            ? obj.get("xhttpExtraJson").getAsString()
                            : null)
                    .tcpHeaderType(optString(obj, "tcpHeaderType", ""))
                    .sni(optString(obj, "sni", ""))
                    .alpn(fromJsonStringArray(obj.get("alpn")))
                    .fingerprint(optString(obj, "fingerprint", ""))
                    .realityPublicKey(optString(obj, "realityPublicKey", ""))
                    .realityShortId(optString(obj, "realityShortId", ""))
                    .realitySpiderX(optString(obj, "realitySpiderX", ""))
                    .pinnedPeerCertSha256(optString(obj, "pinnedPeerCertSha256", ""))
                    .obfsType(optString(obj, "obfsType", ""))
                    .obfsPassword(optString(obj, "obfsPassword", ""))
                    .upMbps(optInt(obj, "upMbps", 0))
                    .downMbps(optInt(obj, "downMbps", 0))
                    .hopPorts(optString(obj, "hopPorts", ""))
                    .hopInterval(optInt(obj, "hopInterval", 0))
                    .addresses(fromJsonStringArray(obj.get("addresses")))
                    .peerPublicKey(optString(obj, "peerPublicKey", ""))
                    .preSharedKey(optString(obj, "preSharedKey", ""))
                    .mtu(optInt(obj, "mtu", 0))
                    .reserved(reserved)
                    .build();
        } catch (RuntimeException e) {
            return null;
        }
    }

    private static JsonArray toJsonStringArray(List<String> list) {
        JsonArray arr = new JsonArray();
        if (list != null) {
            for (String s : list) {
                if (s != null) {
                    arr.add(s);
                }
            }
        }
        return arr;
    }

    private static List<String> fromJsonStringArray(JsonElement el) {
        if (el == null || !el.isJsonArray()) {
            return Collections.emptyList();
        }
        List<String> out = new ArrayList<>();
        for (JsonElement item : el.getAsJsonArray()) {
            if (item != null && item.isJsonPrimitive() && item.getAsJsonPrimitive().isString()) {
                out.add(item.getAsString());
            }
        }
        return out;
    }

    private static String optString(JsonObject obj, String key, String def) {
        JsonElement el = obj.get(key);
        if (el != null && el.isJsonPrimitive() && el.getAsJsonPrimitive().isString()) {
            return el.getAsString();
        }
        return def;
    }

    private static int optInt(JsonObject obj, String key, int def) {
        JsonElement el = obj.get(key);
        if (el != null && el.isJsonPrimitive() && el.getAsJsonPrimitive().isNumber()) {
            return el.getAsInt();
        }
        return def;
    }

    private static long optLong(JsonObject obj, String key, long def) {
        JsonElement el = obj.get(key);
        if (el != null && el.isJsonPrimitive() && el.getAsJsonPrimitive().isNumber()) {
            return el.getAsLong();
        }
        return def;
    }

    private static boolean optBoolean(JsonObject obj, String key, boolean def) {
        JsonElement el = obj.get(key);
        if (el != null && el.isJsonPrimitive() && el.getAsJsonPrimitive().isBoolean()) {
            return el.getAsBoolean();
        }
        return def;
    }
}
