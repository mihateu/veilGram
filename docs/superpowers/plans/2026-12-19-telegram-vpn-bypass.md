# Telegram Android Built-in VPN Subscription Bypass Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a private, security-hardened `DrKLO/Telegram` Android client (`TMessagesProj_AppHuawei` unified GMS+HMS build) with built-in non-VPN subscription bypass (`VLESS` TCP/gRPC/WS/XHTTP/REALITY, `Hysteria2`, `Trojan`, `Shadowsocks`, `VMess`, `WireGuard`), two-stage lowest-ping node selection verified against real Telegram MTProto DCs (filtering out blocked Russian nodes), full VoIP 1-on-1 & Group Call SOCKS5 `UDP ASSOCIATE` routing, adaptive GMS/Huawei push battery lifecycle, and `Ed25519`-signed + per-client `AES-256-GCM`-encrypted remote subscription URL management (`tools/sub-admin`).

**Architecture:** 98% of new logic lives in an isolated module `:TMessagesProj_Modules:vpnbypass` split into a pure-Java 17 testable core (`TMessagesProj_Modules/vpnbypass/core`) and an Android library wrapper (`TMessagesProj_Modules/vpnbypass`), backed by a `gomobile` `Xray-core` wrapper (`go-xray`) and a standalone C++17 `VpnSocks5SocketServer` in `TMessagesProj/jni/voip/` that proxies all WebRTC calls without modifying `tgcalls` or `webrtc` git submodules. Upstream `DrKLO/Telegram` is touched at strictly 7 minimal integration hooks so rebasing onto new Telegram releases remains fast and conflict-free.

**Tech Stack:** Java 17 (`DrKLO/Telegram`), C++17 + CMake (JNI VoIP SOCKS5 TCP/UDP transport), Go 1.24 + `gomobile` (`github.com/xtls/xray-core/v25`+), BouncyCastle (`org.bouncycastle:bcprov-jdk18on:1.80` for `Ed25519`/`HKDF` across `minSdk 23..36`), `org.snakeyaml:snakeyaml-engine:2.9` (bounded YAML 1.2), `com.google.code.gson:gson:2.11.0`, Python 3 + `cryptography` (`tools/sub-admin`), Gradle 9.9, Docker & GitHub Actions CI.

**Spec:** `<workspace>/docs/superpowers/specs/2026-12-19-telegram-vpn-bypass-design.md`

## Global Constraints

- **Role Separation:** Carbon only performs architecture, planning, security/code review, and verification; all code, tests, build files, and scripts MUST be authored by Helium (`Model: "flash"`) subagents.
- **No System VPN:** Never use `android.net.VpnService`; all routing runs app-internally over `127.0.0.1` authenticated SOCKS5 (`udp: true`) and on-demand authenticated HTTP proxy (`WebView`).
- **Loopback Isolation:** Every local `Xray-core` inbound binds strictly to `127.0.0.1` on an ephemeral port (`1024..65535`) with per-session 256-bit `SecureRandom` `username` and `password` kept only in RAM (never written to `SharedPreferences` or logs).
- **Fail-Closed Policy:** Whenever `isBypassEnabled == true` and `Xray-core` is warming up, switching nodes, or has zero reachable nodes, `tgnet` points to `127.0.0.1:9`, `VpnSocks5SocketServer` blocks direct sockets and enforces `p2p_allowed = false`, and `WebView` retains `ProxyController` override. When `isBypassEnabled == false` or after `"status": "revoked"` (which wipes Keystore secrets/nodes and turns bypass OFF), the app reverts cleanly to normal Telegram routing.
- **Untrusted Subscription Hardening:** Never pass raw external YAML/JSON to `Xray-core`. Reject `allowInsecure=true` / `skip-cert-verify=true`, reject loopback/private/link-local/CGNAT server addresses, cap subscription payload at `2 * 1024 * 1024` bytes, set YAML `maxAliasesForCollections(0)`, set Xray `loglevel: "none"`, and route all private/local IPv4 & IPv6 CIDRs (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`, `100.64.0.0/10`, `::1/128`, `fc00::/7`, `fe80::/10`) to `blackhole`.
- **Cryptographic Remote Config Constants:**
  - Legacy URL canonicalization: strip whitespace and `#fragment`, take `raw_path + ("?" + raw_query if non-empty)`, strip single trailing `/` when `raw_path.length() > 1`, derive `client_secret = HKDF-SHA256(ikm = UTF8(canonical_path_and_query), salt = UTF8("tgvpn-apk-salt-v1"), info = UTF8("tgvpn-legacy-url-v1"), len = 32)`.
  - Manifest slot derivation: `slot_id = lowercase_hex(HMAC-SHA256(key = client_secret, data = UTF8("tgvpn-slot-id-v1")))[0..16]` (16 hex chars = 8 bytes); `slot_key = HKDF-SHA256(ikm = client_secret, salt = base64_decode(manifest.salt), info = UTF8("tgvpn-slot-enc-v1"), len = 32)`; slot ciphertext = `base64(nonce_12b || AES_256_GCM_encrypt(key = slot_key, nonce = nonce_12b, aad = UTF8("v" + manifest.v + "|" + slot_id), plaintext = UTF8(slot_json)))`.
  - Manifest `Ed25519` canonical signed message: UTF-8 string `"tgvpn-manifest-v1\n" + v + "\n" + iat + "\n" + exp + "\n" + salt + "\n" + sorted_mirrors_joined_by_comma + "\n" + sorted_slots_key_colon_val_joined_by_newline`.
- **Zero Submodule Edits:** Never modify files inside git submodules (`TMessagesProj/jni/tgcalls`, `TMessagesProj/jni/voip/webrtc`, `TMessagesProj/jni/td`, `TMessagesProj/jni/third_party/*`).
- **Platform & Java Target:** Android `minSdk 23`, `compileSdk 36`, `targetSdk 36`, Java 17 bytecode (`sourceCompatibility = JavaVersion.VERSION_17`, `--release 17`), default `APP_PACKAGE = org.telegram.messenger.plus` in `gradle.properties`.

## Review Focus

1. **Mixed/dirty Base64 subscription payloads (UTF-8 BOM, CRLF, missing Base64 `=` padding, mixed valid `vless://`/`hy2://` lines alongside unsupported `tuic://` or malformed lines):** Must decode without throwing, retain valid nodes, and skip unsupported/invalid entries cleanly (tested in Task 4).
2. **URL-encoded VLESS XHTTP & Reality parameters and IPv6 literal endpoints (`vless://uuid@[2001:db8::1]:443?type=xhttp&path=%2Fapi%2Fv1&extra=%7B...%7D#DE%20Node`):** Must URL-decode query values once, strip `[` `]` brackets from IPv6 host in synthesized Xray JSON `address`, and keep only whitelisted `extra` fields (`xmux`, `headers`, `scMaxEachPostBytes`, `scMinPostsIntervalMs`, `noGRPCHeaders`, `xPaddingBytes`) (tested in Task 4).
3. **100% of subscription nodes fail Phase 2 Telegram MTProto check (e.g., all nodes in sub are Russian or ISP blackout):** Must stay **Fail-Closed** (`127.0.0.1:9`) while bypass is enabled, transition to `BypassState.ERROR_NO_TELEGRAM_NODES`, and flush the 6-hour `blocked_for_tg` negative cache when the user triggers manual re-probe or network changes so recovery is immediate (tested in Task 5).
4. **Client phone clock skew (`±300s`) vs replay/rollback on `manifest.json`:** Must tolerate up to 300s clock skew on `iat` and `exp`, while strictly rejecting any `manifest.v < storedMaxVersion` even if signature and timestamps are valid (tested in Task 3).
5. **SOCKS5 `UDP ASSOCIATE` reply returning `BND.ADDR = 0.0.0.0` (or `::`) with non-zero `BND.PORT`:** `VpnSocks5Transport` MUST replace wildcard `BND.ADDR` with the SOCKS5 control socket's peer IP (`127.0.0.1`), otherwise UDP `sendto()` fails on Linux/Android (tested in Task 6).

---

## Planned File Map

- **Operator CLI & Verification (`tools/`):**
  - `tools/sub-admin/sub_admin.py` — Offline keygen, client invite/URL registration, domain rotation, single-client override, revocation, signed+encrypted `manifest.json` builder.
  - `tools/sub-admin/test_sub_admin.py` — Unit tests + deterministic `crypto_vectors.json` generator.
  - `tools/verify_project_integrity.py` — Automated security, secret-hygiene, upstream-diff budget, and submodule cleanliness audit script.
- **Pure-Java Core (`TMessagesProj_Modules/vpnbypass/core/`):**
  - `build.gradle`, `settings.gradle` — Standalone & composite Gradle Java 17 library build (`junit:4.13.2`, `gson:2.11.0`, `bcprov-jdk18on:1.80`, `snakeyaml-engine:2.9`).
  - `src/main/java/org/telegram/vpnbypass/core/util/SafeLogger.java` — Credential/URI/IP redacting logger.
  - `src/main/java/org/telegram/vpnbypass/core/security/SessionCredentials.java` — Per-session 256-bit RAM credentials and loopback endpoint descriptor.
  - `src/main/java/org/telegram/vpnbypass/core/crypto/CanonicalUrlDeriver.java` — Canonical path+query extractor and `HKDF-SHA256` key/slot deriver.
  - `src/main/java/org/telegram/vpnbypass/core/crypto/ActivationCredential.java` — Parser for `tgvpn://v1/...` and legacy `https://...` panel URLs, plus UI masked ID formatter (`#a4f9c2`).
  - `src/main/java/org/telegram/vpnbypass/core/crypto/SignedManifestVerifier.java` — `Ed25519` canonical signature verification, anti-rollback check, and `AES-256-GCM` slot decryptor.
  - `src/main/java/org/telegram/vpnbypass/core/net/DoHResolver.java` — DNS-over-HTTPS resolver (`1.1.1.1`, `8.8.8.8`, `9.9.9.9`) & proxy-first HTTP fetcher `CensorshipResistantFetcher`.
  - `src/main/java/org/telegram/vpnbypass/core/model/OutboundNode.java` — Immutable validated outbound AST (`VLESS`, `HYSTERIA2`, `TROJAN`, `SHADOWSOCKS`, `VMESS`, `WIREGUARD`).
  - `src/main/java/org/telegram/vpnbypass/core/parser/SubscriptionParser.java` — Base64, URI list, bounded Clash YAML, and Xray JSON parser.
  - `src/main/java/org/telegram/vpnbypass/core/parser/OutboundNodeValidator.java` — SSRF IP/host blocker, TLS `allowInsecure` blocker, protocol parameter validator.
  - `src/main/java/org/telegram/vpnbypass/core/xray/XrayConfigSynthesizer.java` — Hardened operational and multi-port probe Xray JSON generator.
  - `src/main/java/org/telegram/vpnbypass/core/selector/TwoStageNodeSelector.java` — Phase 1 RTT pre-filter + Phase 2 Telegram MTProto DC check + `blocked_for_tg` cache + call-safe hysteresis.
  - `src/main/java/org/telegram/vpnbypass/core/lifecycle/BypassLifecycleStateMachine.java` — Fail-Closed routing resolution, GMS 60s screen-off sleep, push wakeup, and unified GMS/Huawei `AdaptiveKeepAlive` state machine.
- **Go `Xray-core` Wrapper (`TMessagesProj_Modules/vpnbypass/go-xray/`):**
  - `go.mod`, `libxray.go` — `gomobile` bindings over `github.com/xtls/xray-core` (`GOMEMLIMIT=24MiB`, `StartXray`, `StopXray`, `FreeOSMemory`, `MeasureTcpRtt`, `CheckSocks5Udp`).
- **C++ VoIP SOCKS5 Engine (`TMessagesProj/jni/voip/`):**
  - `VpnSocks5Transport.h`, `VpnSocks5Transport.cpp` — Standalone POSIX/RFC 1928+1929 SOCKS5 `CONNECT` & `UDP ASSOCIATE` client + UDP datagram codec + Fail-Closed guard.
  - `VpnSocks5SocketServer.h`, `VpnSocks5SocketServer.cpp` — `webrtc::SocketServer` decorator bridging WebRTC TCP & UDP sockets through `VpnSocks5Transport`.
  - `tests/CMakeLists.txt`, `tests/vpn_socks5_test.cpp` — Native Linux CMake + ASan/UBSan test suite with local loopback SOCKS5 TCP+UDP Associate mock server.
- **Android Integration Module (`TMessagesProj_Modules/vpnbypass/`):**
  - `build.gradle`, `src/main/AndroidManifest.xml`, `consumer-rules.pro`
  - `src/main/java/org/telegram/vpnbypass/AndroidKeystoreVault.java`
  - `src/main/java/org/telegram/vpnbypass/LibXrayBridge.java`
  - `src/main/java/org/telegram/vpnbypass/WebViewProxyBridge.java`
  - `src/main/java/org/telegram/vpnbypass/HuaweiPowerGenieHelper.java`
  - `src/main/java/org/telegram/vpnbypass/VpnBypassController.java`
- **7 Upstream Hooks in `DrKLO/Telegram`:**
  - `settings.gradle`, `gradle.properties`, `TMessagesProj/build.gradle`
  - `TMessagesProj/src/main/java/org/telegram/messenger/ApplicationLoader.java` & `TMessagesProj_AppHuawei/src/main/java/org/telegram/messenger/HuaweiApplicationLoader.java`
  - `TMessagesProj/src/main/java/org/telegram/tgnet/ConnectionsManager.java`
  - `TMessagesProj/jni/CMakeLists.txt`, `TMessagesProj/jni/voip/org_telegram_messenger_voip_Instance.cpp`, `TMessagesProj/src/main/java/org/telegram/messenger/voip/NativeInstance.java`, `TMessagesProj/src/main/java/org/telegram/messenger/voip/VoIPService.java`, `TMessagesProj/src/main/java/org/telegram/messenger/voip/Instance.java`
  - `TMessagesProj/src/main/java/org/telegram/messenger/PushListenerController.java`
  - `TMessagesProj/src/main/java/org/telegram/ui/web/BotWebViewContainer.java`
  - `TMessagesProj/src/main/java/org/telegram/ui/ProxyListActivity.java`
- **Build, CI & Operations:**
  - `Dockerfile.build`, `.github/workflows/build-apk.yml`, `scripts/build-libxray.sh`, `scripts/build-local.sh`, `scripts/update-upstream.sh`, `docs/OPERATOR_GUIDE.md`.

---

### Task 1: Bootstrap `DrKLO/Telegram` Branch & Pure-Java Core Foundation (`SafeLogger`, `SessionCredentials`)

**Files:**
- Modify: `gradle.properties` (set `APP_PACKAGE=org.telegram.messenger.plus`)
- Modify: `.gitignore` (ignore `.superpowers/`, `build/`, `.gradle/`, `*.keystore` secrets, local `sub-admin` private state `*.secret.json`)
- Create: `TMessagesProj_Modules/vpnbypass/core/settings.gradle`
- Create: `TMessagesProj_Modules/vpnbypass/core/build.gradle`
- Create: `TMessagesProj_Modules/vpnbypass/core/src/main/java/org/telegram/vpnbypass/core/util/SafeLogger.java`
- Create: `TMessagesProj_Modules/vpnbypass/core/src/main/java/org/telegram/vpnbypass/core/security/SessionCredentials.java`
- Test: `TMessagesProj_Modules/vpnbypass/core/src/test/java/org/telegram/vpnbypass/core/FoundationSecurityTest.java`

**Interfaces:**
- Consumes: `https://github.com/DrKLO/Telegram.git` (`master` shallow checkout)
- Produces:
  - `SafeLogger.redact(String message) -> String` (replaces `vless://\S+`, `hy2://\S+`, `hysteria2://\S+`, `trojan://\S+`, `ss://\S+`, `vmess://\S+`, `wireguard://\S+`, `tgvpn://\S+`, `https?://[^\s"']+/sub/\S+`, UUIDs, 32+ hex/base64 secrets, and non-loopback IPv4/IPv6 addresses with `[REDACTED]`, while keeping `127.0.0.1` visible)
  - `SessionCredentials.generate(int socksPort, int httpPort) -> SessionCredentials` (`getHost()` always `"127.0.0.1"`, `getSocksPort()`, `getHttpPort()`, `getUsername()` 32 hex chars, `getPassword()` 64 hex chars from `SecureRandom`, `toString()` masks `password` as `"***"`; throws `IllegalArgumentException` if ports outside `1024..65535` or equal when `httpPort != 0`)

- [ ] **Step 1: Clone `DrKLO/Telegram` (`--depth=1`) into `<workspace>` preserving `docs/superpowers/` and checkout branch `feat/vpn-subscription-bypass`**

Run safe temp-clone/move so existing `docs/superpowers/` is preserved untouched, checkout `git checkout -b feat/vpn-subscription-bypass`, and set `APP_PACKAGE=org.telegram.messenger.plus` in `gradle.properties`.

- [ ] **Step 2: Scaffold `TMessagesProj_Modules/vpnbypass/core` Gradle project and write failing `FoundationSecurityTest`**

Configure `TMessagesProj_Modules/vpnbypass/core/build.gradle` with `plugins { id 'java-library' }`, `options.release = 17`, dependencies `com.google.code.gson:gson:2.11.0`, `org.bouncycastle:bcprov-jdk18on:1.80`, `org.snakeyaml:snakeyaml-engine:2.9`, and `testImplementation 'junit:junit:4.13.2'`. Write tests in `FoundationSecurityTest`:
  - `redact_stripsProxyUrisTokensUuidsAndExternalIps_keepsLoopback()`
  - `sessionCredentials_generates256BitRandomAuth_masksToString_rejectsInvalidPorts()`

- [ ] **Step 3: Run test to verify it fails**

Run: `gradle -p TMessagesProj_Modules/vpnbypass/core test --info`
Expected: FAIL (compilation error: `SafeLogger` and `SessionCredentials` do not exist yet)

- [ ] **Step 4: Implement `SafeLogger` and `SessionCredentials`**

Implement `SafeLogger.redact(String)` and `SessionCredentials` using `java.security.SecureRandom`.

- [ ] **Step 5: Run test to verify it passes**

Run: `gradle -p TMessagesProj_Modules/vpnbypass/core test`
Expected: PASS (0 failures, pristine output)

- [ ] **Step 6: Commit**

```bash
git add .gitignore gradle.properties docs/superpowers/ TMessagesProj_Modules/vpnbypass/core/
git commit -m "feat(vpnbypass): bootstrap DrKLO branch and vpnbypass-core security foundation"
```

---

### Task 2: Operator Offline CLI (`tools/sub-admin`) & Cryptographic Test Vectors

**Files:**
- Create: `tools/sub-admin/sub_admin.py`
- Create: `tools/sub-admin/test_sub_admin.py`
- Create: `TMessagesProj_Modules/vpnbypass/core/src/test/resources/crypto_vectors.json`

**Interfaces:**
- Consumes: Global Constraints cryptographic specification (`Ed25519`, `HKDF-SHA256`, `HMAC-SHA256`, `AES-256-GCM`)
- Produces:
  - Python module & CLI `tools/sub-admin/sub_admin.py` with functions & subcommands:
    - `canonicalize_legacy_url(url: str) -> str`
    - `derive_legacy_client_secret(url: str) -> bytes`
    - `derive_slot_id(client_secret: bytes) -> str`
    - `derive_slot_key(client_secret: bytes, manifest_salt: bytes) -> bytes`
    - `encode_invite_link(client_secret: bytes, sub_url: str, mirrors: list[str]) -> str` (`tgvpn://v1/<base64url_nopad_json>` with keys `k` base64url, `u` string, `m` list)
    - `build_signed_manifest(privkey_bytes: bytes, version: int, iat: int, exp: int, salt: bytes, mirrors: list[str], clients: list[dict]) -> dict`
    - CLI commands: `keygen`, `issue`, `import-url`, `rotate-domain`, `set-url`, `revoke`, `build-manifest`
  - Deterministic vector fixture `TMessagesProj_Modules/vpnbypass/core/src/test/resources/crypto_vectors.json` containing fixed Ed25519 keypair, an issued `tgvpn://v1/...` client, a legacy URL client (`https://Panel.Old.com:8443/sub/AbCd_123/?flag=xray#MyVPN` -> `/sub/AbCd_123?flag=xray`), a revoked client, and a complete signed `manifest.json` (`v=15`).

- [ ] **Step 1: Write failing tests in `tools/sub-admin/test_sub_admin.py`**

Cover:
  - `test_canonicalize_legacy_url_marzban_remnawave_v2board_3xui()`
  - `test_issue_invite_and_build_signed_manifest_contains_zero_plaintext_domains_or_tokens()`
  - `test_rotate_domain_updates_all_active_clients_and_increments_version()`
  - `test_revoke_client_marks_revoked_slot_and_tampered_signature_fails()`
  - `test_cli_end_to_end_workflow_in_tempdir()`

- [ ] **Step 2: Run test to verify it fails**

Run: `python3 -m unittest discover -s tools/sub-admin -p "test_*.py" -v`
Expected: FAIL (`ModuleNotFoundError: No module named 'sub_admin'`)

- [ ] **Step 3: Implement `tools/sub-admin/sub_admin.py` and generate `crypto_vectors.json`**

Use `cryptography.hazmat.primitives` (`Ed25519PrivateKey`, `HKDF`, `HMAC`, `AESGCM`, `hashes.SHA256`) matching the exact Global Constraints strings verbatim. Include a `--dump-test-vectors` helper invoked once to write `TMessagesProj_Modules/vpnbypass/core/src/test/resources/crypto_vectors.json`.

- [ ] **Step 4: Run tests and verify `crypto_vectors.json` contains zero plaintext `sub_urls`**

Run: `python3 -m unittest discover -s tools/sub-admin -p "test_*.py" -v`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add tools/sub-admin/ TMessagesProj_Modules/vpnbypass/core/src/test/resources/crypto_vectors.json
git commit -m "feat(sub-admin): add Ed25519+AES-256-GCM remote manifest CLI and test vectors"
```

---

### Task 3: Client Activation, `Ed25519` + `AES-256-GCM` Manifest Verifier & DoH Fetcher

**Files:**
- Create: `TMessagesProj_Modules/vpnbypass/core/src/main/java/org/telegram/vpnbypass/core/crypto/CanonicalUrlDeriver.java`
- Create: `TMessagesProj_Modules/vpnbypass/core/src/main/java/org/telegram/vpnbypass/core/crypto/ActivationCredential.java`
- Create: `TMessagesProj_Modules/vpnbypass/core/src/main/java/org/telegram/vpnbypass/core/crypto/SignedManifestVerifier.java`
- Create: `TMessagesProj_Modules/vpnbypass/core/src/main/java/org/telegram/vpnbypass/core/net/DoHResolver.java`
- Create: `TMessagesProj_Modules/vpnbypass/core/src/main/java/org/telegram/vpnbypass/core/net/CensorshipResistantFetcher.java`
- Test: `TMessagesProj_Modules/vpnbypass/core/src/test/java/org/telegram/vpnbypass/core/crypto/SignedManifestVerifierTest.java`
- Test: `TMessagesProj_Modules/vpnbypass/core/src/test/java/org/telegram/vpnbypass/core/net/CensorshipResistantFetcherTest.java`

**Interfaces:**
- Consumes: `crypto_vectors.json` (Task 2), `SafeLogger` & `SessionCredentials` (Task 1)
- Produces:
  - `CanonicalUrlDeriver.canonicalizePathAndQuery(String url) -> String`
  - `CanonicalUrlDeriver.deriveLegacySecret(String url) -> byte[]` (32 bytes)
  - `CanonicalUrlDeriver.deriveSlotId(byte[] clientSecret) -> String` (16 hex chars)
  - `CanonicalUrlDeriver.deriveSlotKey(byte[] clientSecret, byte[] manifestSalt) -> byte[]` (32 bytes)
  - `ActivationCredential.parse(String rawInput) -> ActivationCredential` (`getClientSecret()`, `getInitialSubUrls()`, `getBootstrapMirrors()`, `getMaskedDisplayId()` formatted `"#" + slotId.substring(0, 6)`)
  - `SignedManifestVerifier.verifyAndDecryptSlot(String manifestJson, byte[] operatorEd25519PubKey32, byte[] clientSecret, long lastSeenVersion, long nowEpochSec) -> ManifestSlotResult` (`getVersion()`, `getStatus()` enum `ACTIVE | REVOKED | NOT_FOUND`, `getSubUrls()`, `getMirrors()`, `getRefreshSec()`; throws `ManifestSecurityException` on bad signature, `v < lastSeenVersion` rollback, `nowEpochSec > exp + 300`, `iat > nowEpochSec + 300`, or GCM tag mismatch)
  - `CensorshipResistantFetcher.fetchBytes(List<String> urls, @Nullable SessionCredentials activeLocalProxy, int maxBytes) -> byte[]` (tries via `activeLocalProxy` SOCKS5 `127.0.0.1` first if present, falls back to direct HTTPS with `DoHResolver` IP resolution + SNI-preserving `SSLSocketFactory` across mirror list, enforces `maxBytes <= 2 * 1024 * 1024`)

- [ ] **Step 1: Write failing tests in `SignedManifestVerifierTest` and `CensorshipResistantFetcherTest`**

Include:
  - Cross-language vector verification loading `/crypto_vectors.json` for `tgvpn://v1/...` client, legacy URL client, and revoked client!
  - Tampered signature, tampered AAD/version, rollback `v = 14 < lastSeenVersion = 15`, expired manifest, and `+240s` clock skew leeway (`Review Focus #4`).
  - `CensorshipResistantFetcherTest` using local `HttpServer`/loopback sockets verifying proxy-first attempt -> mirror failover -> payload > 2 MB rejection.

- [ ] **Step 2: Run tests to verify they fail**

Run: `gradle -p TMessagesProj_Modules/vpnbypass/core test`
Expected: FAIL (classes missing)

- [ ] **Step 3: Implement `CanonicalUrlDeriver`, `ActivationCredential`, `SignedManifestVerifier`, `DoHResolver`, and `CensorshipResistantFetcher`**

Use `org.bouncycastle.crypto.signers.Ed25519Signer`, `org.bouncycastle.crypto.generators.HKDFBytesGenerator`, `HMac(new SHA256Digest())`, and `javax.crypto.Cipher.getInstance("AES/GCM/NoPadding")` so the implementation runs identically on OpenJDK and Android API 23..36.

- [ ] **Step 4: Run tests to verify 100% pass**

Run: `gradle -p TMessagesProj_Modules/vpnbypass/core test`
Expected: PASS (all cross-language Python->Java vectors and security edge cases green)

- [ ] **Step 5: Commit**

```bash
git add TMessagesProj_Modules/vpnbypass/core/
git commit -m "feat(vpnbypass-core): add Ed25519+AES-GCM manifest verifier, credential parser, and DoH fetcher"
```

---

### Task 4: Strict Subscription Parser, Validator & Hardened `Xray-core` Config Synthesizer

**Files:**
- Create: `TMessagesProj_Modules/vpnbypass/core/src/main/java/org/telegram/vpnbypass/core/model/OutboundNode.java`
- Create: `TMessagesProj_Modules/vpnbypass/core/src/main/java/org/telegram/vpnbypass/core/parser/OutboundNodeValidator.java`
- Create: `TMessagesProj_Modules/vpnbypass/core/src/main/java/org/telegram/vpnbypass/core/parser/SubscriptionParser.java`
- Create: `TMessagesProj_Modules/vpnbypass/core/src/main/java/org/telegram/vpnbypass/core/xray/XrayConfigSynthesizer.java`
- Test: `TMessagesProj_Modules/vpnbypass/core/src/test/java/org/telegram/vpnbypass/core/parser/SubscriptionParserTest.java`
- Test: `TMessagesProj_Modules/vpnbypass/core/src/test/java/org/telegram/vpnbypass/core/xray/XrayConfigSynthesizerTest.java`

**Interfaces:**
- Consumes: `SessionCredentials` (Task 1), `SafeLogger` (Task 1)
- Produces:
  - `OutboundNode` (`getId()` deterministic SHA-256 hash of protocol+host+port+credential, `getDisplayName()`, `getProtocol()` enum `VLESS | HYSTERIA2 | TROJAN | SHADOWSOCKS | VMESS | WIREGUARD`, `getHost()`, `getPort()`, `isUdpCapable()`, typed transport/security fields)
  - `SubscriptionParser.parse(byte[] rawPayload) -> List<OutboundNode>` (auto-detects UTF-8 BOM, unpadded/URL-safe Base64, URI lists, Clash YAML `proxies:`, and Xray JSON `outbounds`; filters through `OutboundNodeValidator`)
  - `XrayConfigSynthesizer.synthesizeOperationalConfig(OutboundNode node, SessionCredentials creds, boolean enableHttpInbound) -> String`
  - `XrayConfigSynthesizer.synthesizeMultiProbeConfig(List<OutboundNode> candidates, List<Integer> localPorts, SessionCredentials creds) -> String`

- [ ] **Step 1: Write failing tests in `SubscriptionParserTest` and `XrayConfigSynthesizerTest`**

Cover:
  - `VLESS` over `tcp` (Reality + `xtls-rprx-vision`), `grpc`, `ws`, `xhttp` (`mode=packet-up`, URL-encoded `path=%2Fapi%2Fv1` & `extra` JSON with `xmux` and stripped unknown keys, IPv6 `[2001:db8::1]:443` — `Review Focus #2`), `httpupgrade`.
  - `Hysteria2` (`hy2://` and `hysteria2://` with `obfs=salamander`, `obfs-password`, `upmbps`, `downmbps`, `mport`).
  - `Trojan`, `Shadowsocks` (SIP002 & `2022-blake3-aes-128-gcm`), `VMess` JSON-base64, `WireGuard`.
  - Dirty Base64 with UTF-8 BOM, CRLF, missing `=` padding, and unsupported `tuic://` lines (`Review Focus #1`).
  - Clash YAML valid `proxies:` parsing AND rejection of YAML alias bomb (`maxAliasesForCollections(0)`), rejection of `allowInsecure=1` / `skip-cert-verify: true`, and rejection of SSRF hosts (`127.0.0.1`, `localhost`, `192.168.1.1`, `10.0.0.5`, `169.254.169.254`, `100.64.0.1`, `[::1]`, `[fe80::1]`).
  - Synthesized Xray JSON verification: `log.loglevel == "none"`, `socks-in` bound to `"127.0.0.1"` with `udp == true` and `auth == "password"`, `http-in` included only when `enableHttpInbound == true`, private CIDRs routed to `"blackhole"`, Xray `hysteria` (`version: 2`, `hysteriaSettings`) and `xhttpSettings` properly structured.

- [ ] **Step 2: Run tests to verify they fail**

Run: `gradle -p TMessagesProj_Modules/vpnbypass/core test`
Expected: FAIL

- [ ] **Step 3: Implement `OutboundNode`, `OutboundNodeValidator`, `SubscriptionParser`, and `XrayConfigSynthesizer`**

Use `org.snakeyaml.engine.v2.api.Load` with `LoadSettings.builder().setMaxAliasesForCollections(0).setAllowRecursiveKeys(false).setCodePointLimit(2 * 1024 * 1024).build()` and `com.google.gson.Gson`.

- [ ] **Step 4: Run tests to verify 100% pass**

Run: `gradle -p TMessagesProj_Modules/vpnbypass/core test`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add TMessagesProj_Modules/vpnbypass/core/
git commit -m "feat(vpnbypass-core): add strict multi-protocol subscription parser and hardened Xray synthesizer"
```

---

### Task 5: Two-Stage Telegram DC Node Selector & Power/Fail-Closed Lifecycle State Machine

**Files:**
- Create: `TMessagesProj_Modules/vpnbypass/core/src/main/java/org/telegram/vpnbypass/core/selector/TwoStageNodeSelector.java`
- Create: `TMessagesProj_Modules/vpnbypass/core/src/main/java/org/telegram/vpnbypass/core/lifecycle/BypassLifecycleStateMachine.java`
- Test: `TMessagesProj_Modules/vpnbypass/core/src/test/java/org/telegram/vpnbypass/core/selector/TwoStageNodeSelectorTest.java`
- Test: `TMessagesProj_Modules/vpnbypass/core/src/test/java/org/telegram/vpnbypass/core/lifecycle/BypassLifecycleStateMachineTest.java`

**Interfaces:**
- Consumes: `OutboundNode`, `SessionCredentials` (Tasks 1, 4)
- Produces:
  - `TwoStageNodeSelector`:
    - Interfaces `TcpRttProber` (`long measureRttMs(OutboundNode node, int timeoutMs)`), `TelegramTunnelChecker` (`TunnelCheckResult checkCandidate(int localSocksPort, SessionCredentials creds, int timeoutMs)` returning `long mtprotoRttMs` where `-1` = blocked/failed and `boolean udpRelayOk`), and `MultiProbeRunner`
    - `SelectionOutcome selectBestNode(List<OutboundNode> nodes, String networkKey, @Nullable OutboundNode currentActiveNode, @Nullable Long currentActiveRttMs, boolean isCallActive, long nowMs)`
    - `clearNegativeCache()` (invoked on manual retry / network change)
  - `BypassLifecycleStateMachine`:
    - States: `DISABLED`, `WARMING_UP`, `ACTIVE_TUNNEL`, `SLEEPING_CLOUD_PUSH`, `ACTIVE_KEEPALIVE`, `ERROR_NO_TELEGRAM_NODES`, `REVOKED`
    - `RoutingDirective getRoutingDirective()` -> `DIRECT` (only in `DISABLED` or `REVOKED`), `FAIL_CLOSED_DISCARD` (`127.0.0.1:9` in `WARMING_UP`, `SLEEPING_CLOUD_PUSH`, `ERROR_NO_TELEGRAM_NODES`), or `LOCAL_SOCKS5` (`127.0.0.1:<socksPort>` with `SessionCredentials` in `ACTIVE_TUNNEL` and `ACTIVE_KEEPALIVE`)
    - Event handlers: `onEnableChanged(boolean)`, `onTunnelStarted(SessionCredentials, OutboundNode, long rttMs)`, `onAllNodesFailedTelegramCheck()`, `onSubscriptionRevoked()`, `onAppForegroundChanged(boolean foreground, boolean screenOn, long nowMs)`, `onCallCountChanged(int activeCalls)`, `onActiveTransfersChanged(int count)`, `onPushStatusUpdated(boolean cloudPushHealthy, String rawStatus)`, `onIdleTimerFired(long nowMs)`, `onPushWakeupReceived()`

- [ ] **Step 1: Write failing tests in `TwoStageNodeSelectorTest` and `BypassLifecycleStateMachineTest`**

Cover:
  - **Russian server filtering:** Subscription with 2 Moscow nodes (`rtt=6ms`, `mtprotoRtt=-1` blocked) + 1 Frankfurt node (`rtt=48ms`, `mtprotoRtt=62ms`, `udp=true`) + 1 Amsterdam node (`rtt=55ms`, `mtprotoRtt=70ms`, `udp=false`) -> selects Frankfurt, caches Moscow nodes in `blocked_for_tg` for 6h (`21_600_000 ms`) on that `networkKey`.
  - **UDP priority within 20 ms margin:** Node A (`mtproto=65ms, udp=false`) vs Node B (`mtproto=78ms, udp=true`) -> picks Node B (`78 - 65 <= 20`) for VoIP reliability.
  - **Hysteresis & Active Call Freeze:** Does not switch away from current node unless candidate improves by `> 25%` AND `> 40 ms`; never switches while `isCallActive == true` unless current node is dead (`currentActiveRttMs == null || currentActiveRttMs < 0`).
  - **All nodes fail Telegram check (`Review Focus #3`):** Transitions to `ERROR_NO_TELEGRAM_NODES`, keeps `FAIL_CLOSED_DISCARD` (`127.0.0.1:9`), and `clearNegativeCache()` allows immediate recovery on retry.
  - **Power & Huawei/GMS Fallback:** With `cloudPushHealthy=true`, 60s of background+screenOff with `0` calls and `0` transfers transitions to `SLEEPING_CLOUD_PUSH` (stopping Xray) and wakes on `onPushWakeupReceived()`; when `rawStatus` is `"__HUAWEI_FAILED__"` or `"__FIREBASE_FAILED__"`, transitions to `ACTIVE_KEEPALIVE` (never sleeping Xray on screen-off and flagging `shouldRunNotificationsService() == true`).
  - **Revocation:** `onSubscriptionRevoked()` triggers vault wipe flag, transitions to `REVOKED`, disables bypass, and returns `RoutingDirective.DIRECT`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `gradle -p TMessagesProj_Modules/vpnbypass/core test`
Expected: FAIL

- [ ] **Step 3: Implement `TwoStageNodeSelector` and `BypassLifecycleStateMachine`**

Keep both classes pure, deterministic, and thread-safe (`synchronized` state transitions, injectable clock / executors).

- [ ] **Step 4: Run tests to verify 100% pass**

Run: `gradle -p TMessagesProj_Modules/vpnbypass/core test`
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add TMessagesProj_Modules/vpnbypass/core/
git commit -m "feat(vpnbypass-core): add two-stage Telegram DC node selector and fail-closed power state machine"
```

---

### Task 6: Go `libxray` Wrapper & C++17 VoIP RFC 1928 SOCKS5 (`CONNECT` + `UDP ASSOCIATE`) Engine

**Files:**
- Create: `TMessagesProj_Modules/vpnbypass/go-xray/go.mod`
- Create: `TMessagesProj_Modules/vpnbypass/go-xray/libxray.go`
- Create: `TMessagesProj/jni/voip/VpnSocks5Transport.h`
- Create: `TMessagesProj/jni/voip/VpnSocks5Transport.cpp`
- Create: `TMessagesProj/jni/voip/VpnSocks5SocketServer.h`
- Create: `TMessagesProj/jni/voip/VpnSocks5SocketServer.cpp`
- Create: `TMessagesProj/jni/voip/tests/CMakeLists.txt`
- Create: `TMessagesProj/jni/voip/tests/vpn_socks5_test.cpp`

**Interfaces:**
- Consumes: Hardened Xray JSON schema (Task 4), `SessionCredentials` (`127.0.0.1`, `socksPort`, `username`, `password`)
- Produces:
  - Go package `libxray` (`gomobile bind -target=android -androidapi 23`):
    - `InitRuntime(memoryLimitMiB int64)` (`debug.SetMemoryLimit`)
    - `StartInstance(instanceId string, configJson string) error`
    - `StopInstance(instanceId string) error`
    - `StopAll()`
    - `FreeMemory()` (`runtime.GC(); debug.FreeOSMemory()`)
    - `MeasureTcpRtt(host string, port int, timeoutMs int) int64`
    - `VerifySocks5UdpAssociate(port int, user string, pass string, timeoutMs int) bool`
  - C++ namespace `tgvpn`:
    - `struct Socks5Config { bool bypassEnabled; bool failClosed; std::string host; uint16_t port; std::string username; std::string password; };`
    - `VpnSocks5Transport::SetGlobalConfig(const Socks5Config& cfg)` / `GetGlobalConfig()` (atomic/mutex protected)
    - `VpnSocks5Transport::HandshakeTcpConnect(int sockFd, const std::string& targetIp, uint16_t targetPort, const Socks5Config& cfg, int timeoutMs) -> bool`
    - `VpnSocks5Transport::OpenUdpAssociateSession(const Socks5Config& cfg, int timeoutMs, UdpAssociateSession& outSession) -> bool` (maintains control TCP fd + local UDP fd, **replaces wildcard `0.0.0.0`/`::` `BND.ADDR` with `cfg.host` `127.0.0.1`** per `Review Focus #5`)
    - `VpnSocks5Transport::WrapUdpDatagram(const std::string& dstIp, uint16_t dstPort, const uint8_t* payload, size_t len, std::vector<uint8_t>& outPacket) -> bool`
    - `VpnSocks5Transport::UnwrapUdpDatagram(const uint8_t* packet, size_t len, std::string& outSrcIp, uint16_t& outSrcPort, const uint8_t*& outPayload, size_t& outPayloadLen) -> bool`
    - `VpnSocks5SocketServer` implementing `webrtc::SocketServer` (`telegram-m159` API: `rtc_base/socket_server.h`, `rtc_base/socket.h` using `SubscribeReadEvent`/`SubscribeWriteEvent`/`SubscribeConnectEvent`/`SubscribeCloseEvent` and `RecvFrom(webrtc::ReceiveBuffer&)`) + factory `tgvpn::InstallProxiedStaticThreads()` which assigns `tgcalls::StaticThreads::getThreads()` with a `tgcalls::Threads` implementation whose network `webrtc::Thread` is constructed via `std::make_unique<webrtc::Thread>(std::make_unique<VpnSocks5SocketServer>(webrtc::SocketServer::CreateDefault()))`

- [ ] **Step 1: Write failing native C++ test suite `TMessagesProj/jni/voip/tests/vpn_socks5_test.cpp` & `CMakeLists.txt`**

Build with `-fsanitize=address,undefined -Wall -Wextra -Werror`. Include an in-process POSIX loopback mock SOCKS5 server testing:
  - RFC 1929 `USERNAME/PASSWORD` auth success & bad-password failure;
  - SOCKS5 `CONNECT` (`0x01`) bidirectional TCP payload relay (IPv4 & IPv6 targets);
  - SOCKS5 `UDP ASSOCIATE` (`0x03`) where mock server returns `BND.ADDR = 0.0.0.0` + `BND.PORT = <ephemeral_udp_port>` (`Review Focus #5`), verifying client rewrites relay destination to `127.0.0.1:<ephemeral_udp_port>` and echoes RTP-like UDP packets cleanly;
  - Fail-Closed rejection when `bypassEnabled == true && (failClosed == true || port == 0)`.

- [ ] **Step 2: Run CMake build to verify it fails before implementation**

Run: `cmake -S TMessagesProj/jni/voip/tests -B /tmp/vpn_socks5_build && cmake --build /tmp/vpn_socks5_build`
Expected: FAIL (`VpnSocks5Transport.cpp` missing)

- [ ] **Step 3: Implement `VpnSocks5Transport.{h,cpp}`, `VpnSocks5SocketServer.{h,cpp}`, and `go-xray/{go.mod,libxray.go}`**

Ensure `VpnSocks5Transport` has zero WebRTC header coupling so it compiles standalone in host tests AND inside `TMessagesProj/jni/CMakeLists.txt`, while `VpnSocks5SocketServer.{h,cpp}` wraps `webrtc::SocketServer` / `webrtc::Socket` (`Connect`, `Send`, `SendTo`, `Recv`, `RecvFrom`, `Close`, async readiness callbacks) cleanly.

- [ ] **Step 4: Compile and run C++ ASan/UBSan tests**

Run: `cmake -S TMessagesProj/jni/voip/tests -B /tmp/vpn_socks5_build && cmake --build /tmp/vpn_socks5_build && ctest --test-dir /tmp/vpn_socks5_build --output-on-failure -V`
Expected: PASS (all tests pass with 0 ASan/UBSan errors or leaks)

- [ ] **Step 5: Commit**

```bash
git add TMessagesProj_Modules/vpnbypass/go-xray/ TMessagesProj/jni/voip/VpnSocks5Transport.h TMessagesProj/jni/voip/VpnSocks5Transport.cpp TMessagesProj/jni/voip/VpnSocks5SocketServer.h TMessagesProj/jni/voip/VpnSocks5SocketServer.cpp TMessagesProj/jni/voip/tests/
git commit -m "feat(voip,xray): add RFC1928 SOCKS5 TCP/UDP-Associate C++ engine and Go libxray wrapper"
```

---

### Task 7: Android `:TMessagesProj_Modules:vpnbypass` Integration & 7 Surgical Upstream Hooks

**Files:**
- Create: `TMessagesProj_Modules/vpnbypass/build.gradle`
- Create: `TMessagesProj_Modules/vpnbypass/src/main/AndroidManifest.xml`
- Create: `TMessagesProj_Modules/vpnbypass/consumer-rules.pro`
- Create: `TMessagesProj_Modules/vpnbypass/src/main/java/org/telegram/vpnbypass/VpnBypassBuildConfig.java`
- Create: `TMessagesProj_Modules/vpnbypass/src/main/java/org/telegram/vpnbypass/AndroidKeystoreVault.java`
- Create: `TMessagesProj_Modules/vpnbypass/src/main/java/org/telegram/vpnbypass/LibXrayBridge.java`
- Create: `TMessagesProj_Modules/vpnbypass/src/main/java/org/telegram/vpnbypass/WebViewProxyBridge.java`
- Create: `TMessagesProj_Modules/vpnbypass/src/main/java/org/telegram/vpnbypass/HuaweiPowerGenieHelper.java`
- Create: `TMessagesProj_Modules/vpnbypass/src/main/java/org/telegram/vpnbypass/VpnBypassController.java`
- Modify: `settings.gradle` (include `:TMessagesProj_Modules:vpnbypass:core` and `:TMessagesProj_Modules:vpnbypass`)
- Modify: `TMessagesProj/build.gradle` (depend on `project(':TMessagesProj_Modules:vpnbypass')`)
- Modify: `TMessagesProj/src/main/java/org/telegram/messenger/ApplicationLoader.java`
- Modify: `TMessagesProj_AppHuawei/src/main/java/org/telegram/messenger/HuaweiApplicationLoader.java`
- Modify: `TMessagesProj/src/main/java/org/telegram/tgnet/ConnectionsManager.java`
- Modify: `TMessagesProj/jni/CMakeLists.txt`
- Modify: `TMessagesProj/jni/voip/org_telegram_messenger_voip_Instance.cpp`
- Modify: `TMessagesProj/src/main/java/org/telegram/messenger/voip/NativeInstance.java`
- Modify: `TMessagesProj/src/main/java/org/telegram/messenger/voip/VoIPService.java`
- Modify: `TMessagesProj/src/main/java/org/telegram/messenger/voip/Instance.java`
- Modify: `TMessagesProj/src/main/java/org/telegram/messenger/PushListenerController.java`
- Modify: `TMessagesProj/src/main/java/org/telegram/ui/web/BotWebViewContainer.java`
- Modify: `TMessagesProj/src/main/java/org/telegram/ui/ProxyListActivity.java`

**Interfaces:**
- Consumes: `:vpnbypass:core` (Tasks 1–5), `libxray` contract & `VpnSocks5SocketServer` (Task 6)
- Produces:
  - `VpnBypassController` public static/singleton facade:
    - `init(Context appContext, MtprotoProxyBridge tgBridge)`
    - `isBypassEnabled() -> boolean`
    - `setBypassEnabled(boolean enabled)`
    - `hasActiveSubscription() -> boolean`
    - `activateCredential(String rawInput, ActivationCallback cb)`
    - `refreshSubscriptionAndManifest(boolean manualUserTrigger)`
    - `reselectBestNode()`
    - `getCurrentRoutingDirective() -> BypassLifecycleStateMachine.RoutingDirective`
    - `ensureReadyForPush(long timeoutMs) -> boolean`
    - `onPushRegistrationStatus(boolean healthy, String rawStatus)`
    - `acquireActiveCallLock()` / `releaseActiveCallLock()`
    - `acquireWebViewProxy()` / `releaseWebViewProxy()`
    - `handleWebViewHttpAuth(String host, WebViewAuthProceeder proceeder) -> boolean`
    - `getUiSnapshot() -> UiSnapshot` (`enabled`, `maskedId`, `statusText`, `activeNodeTitle`, `pingMs`, `isChecking`, `needsBatteryExemption`)

- [ ] **Step 1: Create `:TMessagesProj_Modules:vpnbypass` Android classes (`AndroidKeystoreVault`, `LibXrayBridge`, `WebViewProxyBridge`, `HuaweiPowerGenieHelper`, `VpnBypassBuildConfig`, `VpnBypassController`)**

Ensure:
  - `AndroidKeystoreVault` encrypts serialized state with a hardware-backed `AndroidKeyStore` `AES/GCM/NoPadding` 256-bit key (`KeyProperties.PURPOSE_ENCRYPT | PURPOSE_DECRYPT`, 12-byte IV prefixed to ciphertext) and supports `wipeAll()` on revocation.
  - `LibXrayBridge` invokes `libxray.Libxray` (`gomobile` package) via reflection so compilation succeeds both before and after `libxray.aar` is dropped into `TMessagesProj_Modules/vpnbypass/libs/`.
  - `VpnBypassController` immediately syncs routing changes to both `ConnectionsManager` (`native_setProxySettings`) and VoIP (`NativeInstance.nativeSetVpnBypassProxy(...)`), and starts `NotificationsService` (`pushService = true`) automatically when `BypassLifecycleStateMachine` enters `ACTIVE_KEEPALIVE`.

- [ ] **Step 2: Apply the 7 minimal surgical hooks in `DrKLO/Telegram`**

1. `settings.gradle` & `TMessagesProj/build.gradle`: wire `:TMessagesProj_Modules:vpnbypass:core` and `:TMessagesProj_Modules:vpnbypass` (plus `fileTree(dir: 'libs', include: ['*.aar'])` in `vpnbypass/build.gradle`).
2. `ApplicationLoader.java` & `HuaweiApplicationLoader.java`: initialize `VpnBypassController` in `postInitApplication()`, hook `ForegroundDetector` screen/foreground callbacks, and report push provider availability.
3. `ConnectionsManager.java`: when `VpnBypassController.isBypassEnabled()` is true, override `native_setProxySettings` with `127.0.0.1:<socksPort>` + RAM `username`/`password` (or `127.0.0.1:9` in Fail-Closed state) without writing ephemeral credentials to `mainconfig` `SharedPreferences`; expose `checkCandidateSocksProxy`.
4. `TMessagesProj/jni/CMakeLists.txt`, `org_telegram_messenger_voip_Instance.cpp`, `NativeInstance.java`, `VoIPService.java`, `Instance.java`: compile `VpnSocks5Transport.cpp` + `VpnSocks5SocketServer.cpp`, call `tgvpn::InstallProxiedStaticThreads()` inside `initWebRTC(env)` before any call thread is used, add `NativeInstance.setVpnBypassProxy(...)`, hold call lock + force `p2p_allowed = false` during calls when bypass is enabled, and redact `password` in `Instance.Proxy.toString()`.
5. `PushListenerController.java`: call `VpnBypassController.ensureReadyForPush(1500)` at top of `processRemoteMessage(...)` and notify `VpnBypassController.onPushRegistrationStatus(...)` on token success / `__HUAWEI_FAILED__` / `__FIREBASE_FAILED__`.
6. `BotWebViewContainer.java`: call `VpnBypassController.acquireWebViewProxy()` on WebView setup, `releaseWebViewProxy()` in `destroyWebView()`, and handle `onReceivedHttpAuthRequest` for `127.0.0.1` via `VpnBypassController.handleWebViewHttpAuth(...)`.
7. `ProxyListActivity.java`: render native Telegram cells at top of list (`HeaderCell` "Обход блокировок по подписке", `TextCheckCell` enable toggle, `TextSettingsCell` masked subscription key / paste dialog with **zero copy/export buttons**, status & MTProto ping info, "Перевыбрать лучший сервер" & "Обновить подписку", and optional Huawei/Doze battery exemption row when `needsBatteryExemption` is true).

- [ ] **Step 3: Verify core & C++ tests still pass and verify Java syntax/imports across all new & modified files**

Run:
  - `gradle -p TMessagesProj_Modules/vpnbypass/core test`
  - `ctest --test-dir /tmp/vpn_socks5_build --output-on-failure`
  - `git status --short` (confirm zero submodule modifications)
Expected: PASS

- [ ] **Step 4: Commit**

```bash
git add settings.gradle TMessagesProj/ TMessagesProj_AppHuawei/ TMessagesProj_Modules/vpnbypass/
git commit -m "feat(telegram): integrate vpnbypass Android module and 7 surgical Telegram hooks"
```

---

### Task 8: Reproducible Build/CI Pipeline, Upstream Rebase Script, Operator Guide & Full Security Audit

**Files:**
- Create: `Dockerfile.build`
- Create: `.github/workflows/build-apk.yml`
- Create: `scripts/build-libxray.sh`
- Create: `scripts/build-local.sh`
- Create: `scripts/update-upstream.sh`
- Create: `docs/OPERATOR_GUIDE.md`
- Create: `tools/verify_project_integrity.py`

**Interfaces:**
- Consumes: Entire repository state from Tasks 1–7
- Produces:
  - `Dockerfile.build` & `.github/workflows/build-apk.yml` compiling `libxray.aar` (`arm64-v8a`, `armeabi-v7a`, `x86_64`) + `:TMessagesProj_AppHuawei:assembleAfatRelease` (`app-huawei.apk` unified GMS+HMS APK)
  - `scripts/update-upstream.sh` (fetches `https://github.com/DrKLO/Telegram.git`, rebases `feat/vpn-subscription-bypass`, syncs submodules cleanly, and runs `tools/verify_project_integrity.py`)
  - `tools/verify_project_integrity.py` automated verification gate checking:
    1. All Gradle `:vpnbypass:core` JUnit tests pass;
    2. All Python `tools/sub-admin` unit tests pass;
    3. All C++ ASan/UBSan `vpn_socks5_test` tests pass;
    4. Zero modified/dirty git submodules;
    5. Upstream diff outside `TMessagesProj_Modules/vpnbypass/`, `TMessagesProj/jni/voip/VpnSocks5*`, `TMessagesProj/jni/voip/tests/`, `tools/`, `scripts/`, `docs/`, `.github/`, `Dockerfile.build` is strictly limited to the approved hook files;
    6. Security invariants hold in code (`Instance.Proxy.toString()` contains no raw `password` concatenation, no `android.net.VpnService` usage anywhere in `:vpnbypass`, no `0.0.0.0` inbound binds in `XrayConfigSynthesizer`, no private Ed25519 keys committed).

- [ ] **Step 1: Write `tools/verify_project_integrity.py` first and run it to see missing build/doc files fail**

Run: `python3 tools/verify_project_integrity.py`
Expected: FAIL (missing `Dockerfile.build`, `.github/workflows/build-apk.yml`, `scripts/*`, `docs/OPERATOR_GUIDE.md`)

- [ ] **Step 2: Create `Dockerfile.build`, `.github/workflows/build-apk.yml`, `scripts/build-libxray.sh`, `scripts/build-local.sh`, `scripts/update-upstream.sh`, and `docs/OPERATOR_GUIDE.md`**

Make scripts executable (`chmod +x scripts/*.sh`) and document operator workflows in clear Russian in `docs/OPERATOR_GUIDE.md` (1. `sub-admin keygen` & baking `OPERATOR_ED25519_PUBKEY_HEX` + mirror URLs; 2. Issuing `tgvpn://v1/...` or importing panel URLs; 3. Remote domain rotation & client revocation; 4. Configuring `APP_ID`/`APP_HASH` & `google-services.json` and building APK via GitHub Actions or Docker; 5. Updating client when new Telegram Android releases come out via `./scripts/update-upstream.sh`).

- [ ] **Step 3: Run `python3 tools/verify_project_integrity.py` end-to-end**

Run: `python3 tools/verify_project_integrity.py`
Expected: PASS (exit code 0, all Java, Python, C++ ASan/UBSan, upstream-isolation, and security checks green)

- [ ] **Step 4: Commit**

```bash
git add Dockerfile.build .github/ scripts/ docs/OPERATOR_GUIDE.md tools/verify_project_integrity.py
git commit -m "build(ci,security): add reproducible APK pipeline, upstream updater, operator guide, and security verifier"
```
