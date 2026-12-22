# Operator Guide: Built-in VPN Bypass and Subscription Management

🌐 **English:** OPERATOR_GUIDE.md · **Русский:** [OPERATOR_GUIDE_RU.md](OPERATOR_GUIDE_RU.md)

This document covers the full operational lifecycle of **veilGram**—a fork of the Telegram Android client (`APP_PACKAGE=io.github.mihateu.veilgram`) with an embedded, isolated Xray core (no `VpnService`, no interception of other apps' traffic): from generating operator keys and onboarding users to remotely rotating a blocked panel domain, building the unified GMS+HMS APK, and rebasing onto new upstream `DrKLO/Telegram` releases.

---

## 1. Security Architecture in Brief

- **Local-only loop:** Xray-core (`libxray.aar`) runs inside the app process, binds strictly to `127.0.0.1` with randomized single-use per-session credentials, and routes only Telegram's own traffic (MTProto, WebRTC/tgvoip calls, and the built-in WebView).
- **Zero-fallback (fail-closed):** Whenever bypass is enabled and no healthy node is available, all Telegram traffic is routed to `127.0.0.1:9` (discard)—making direct IP leaks impossible.
- **Cryptographic manifest (`manifest.json`):**
  - The entire manifest is signed by the operator's offline **Ed25519** private key. The public key (`VPN_OPERATOR_PUBKEY_HEX`) and mirror list (`VPN_MANIFEST_MIRRORS`) are embedded into the APK at build time.
  - Each user gets an anonymous `slot_id` (HMAC-SHA256) encrypted with an individual **AES-256-GCM** key derived via `HKDF-SHA256` from the client secret and the manifest salt.
  - Hosting mirrors (GitHub Gist/Pages, Cloudflare R2/Workers, S3, or any HTTPS/CDN endpoint) never see subscription URLs or user identities.

---

## 2. Initial Setup and Operator Key Generation

The operator CLI requires Python 3.10+ and the `cryptography` package:

```bash
python3 -m pip install cryptography
```

### 2.1. Initialize State and Ed25519 Keys (`init`)

Run on a trusted offline machine (or the operator's local workstation):

```bash
python3 tools/sub-admin/sub_admin.py init \
  --state sub-admin.secret.json \
  --mirror https://cdn1.example.com/manifest.json \
  --mirror https://cdn2.example.com/manifest.json
```

- Creates `sub-admin.secret.json` with `0600` permissions (ignored by `*.secret.json` in `.gitignore`) and prints the **64-character hex Ed25519 public key** (`VPN_OPERATOR_PUBKEY_HEX`) to stdout.
- **Critical:** Back up `sub-admin.secret.json` securely and **never commit it to Git**. Losing the private key means you will no longer be able to sign manifest updates for already distributed APKs.
- Pass `--force` to overwrite an existing state file (only during full re-initialization before distributing any APKs).

### 2.2. Passing the Public Key and Mirrors to the APK Build

Parameters are passed to Gradle, Docker, or CI without manually editing Java files:

- `VPN_OPERATOR_PUBKEY_HEX` — the 64 hex characters printed by `init`.
- `VPN_MANIFEST_MIRRORS` — comma-separated list of `manifest.json` mirror URLs, for example:
  `https://cdn1.example.com/manifest.json,https://cdn2.example.com/manifest.json`.

`TMessagesProj_Modules/vpnbypass/build.gradle` automatically injects these values into `BuildConfig` (`VpnBypassBuildConfig.OPERATOR_ED25519_PUBKEY_HEX` and `VpnBypassBuildConfig.DEFAULT_MANIFEST_MIRRORS`) from Gradle properties (`-PVPN_OPERATOR_PUBKEY_HEX=...`) or environment variables.

---

## 3. Onboarding Users (Two Workflows)

In the veilGram client, the user opens:
**Settings → Data and Storage → Proxy Settings → Censorship Bypass (VPN Subscription)**
and taps **Key / Subscription URL** (or goes straight to input by enabling the **Built-in Censorship Bypass** toggle).

### Option A: Personal `tgvpn://v1/...` Invite Key (`issue`)

Recommended for new users: bundles a cryptographic `client_secret`, initial subscription URL, and built-in manifest mirrors.

```bash
python3 tools/sub-admin/sub_admin.py issue \
  --state sub-admin.secret.json \
  --client alice \
  --sub-url "https://panel.example.com/sub/AliceSecretToken" \
  --backup-url "https://backup-panel.example.com/sub/AliceSecretToken"
```

Command output:
- `#<6_char_slot_id>` — short slot identifier (shown identically in the client UI as `Active (#xxxxxx)`).
- `tgvpn://v1/...` — the invite string to send to the user.

### Option B: Standard Panel Subscription URL (`import-url`)

Compatible with **3x-ui / Marzban / Remnawave / PasarGuard / Hiddify / V2Board**: users can paste their familiar `https://...` subscription URL directly into the app without re-issuing links.

To ensure a user who connected a standard `https://...` URL still receives remote updates if the panel domain gets blocked, register their URL in `sub-admin.secret.json`:

```bash
python3 tools/sub-admin/sub_admin.py import-url \
  --state sub-admin.secret.json \
  --client bob \
  --sub-url "https://panel.example.com:8443/sub/BobToken123?flag=xray#MyVPN" \
  --backup-url "https://backup-panel.example.com:8443/sub/BobToken123?flag=xray"
```

> The client derives a deterministic `client_secret` from the canonical path and query (`raw_path + ?raw_query`, stripping scheme, host, port, trailing `/`, and `#fragment`). Even if the old `panel.example.com` domain is already blocked, the app locates its encrypted slot in `manifest.json` from the mirrors and switches to the new domain.

---

## 4. Publishing the Manifest, Rotating Domains, and Revoking Access

After any change to the client list or their URLs, rebuild the signed `manifest.json` and upload it to all mirrors listed in `VPN_MANIFEST_MIRRORS`.

### 4.1. Build and Publish `manifest.json` (`build-manifest`)

```bash
python3 tools/sub-admin/sub_admin.py build-manifest \
  --state sub-admin.secret.json \
  --out manifest.json \
  --ttl-days 30
```

- Every build automatically increments the monotonic version number `v` (protecting against rollback attacks using an older manifest) and generates a fresh 16-byte salt.
- Upload the generated `manifest.json` to your HTTPS/CDN mirrors (e.g., GitHub Pages, Cloudflare Worker/R2, or Nginx behind a CDN). Both subscription responses and manifests are capped at 2 MiB in the client.

### 4.2. Bulk Rotation of a Blocked Domain in One Command (`rotate-domain`)

If `old-panel.example.com` is blocked by ISPs, migrate all active clients to `new-panel.example.com` (preserving paths, tokens, and ports, or replacing `host:port` as a whole):

```bash
python3 tools/sub-admin/sub_admin.py rotate-domain \
  --state sub-admin.secret.json \
  --from-host old-panel.example.com \
  --to-host new-panel.example.com

python3 tools/sub-admin/sub_admin.py build-manifest \
  --state sub-admin.secret.json \
  --out manifest.json \
  --ttl-days 30
```

Once `manifest.json` is uploaded, clients automatically pick up the new URL during scheduled refreshes (or immediately when tapping **Check for Subscription Update**).

### 4.3. Single-Client URL Replacement (`set-url`)

```bash
python3 tools/sub-admin/sub_admin.py set-url \
  --state sub-admin.secret.json \
  --client alice \
  --sub-url "https://eu2.example.com/sub/NewAliceToken"

python3 tools/sub-admin/sub_admin.py build-manifest \
  --state sub-admin.secret.json \
  --out manifest.json \
  --ttl-days 30
```

### 4.4. Immediate Access Revocation (`revoke`)

```bash
python3 tools/sub-admin/sub_admin.py revoke \
  --state sub-admin.secret.json \
  --client bob

python3 tools/sub-admin/sub_admin.py build-manifest \
  --state sub-admin.secret.json \
  --out manifest.json \
  --ttl-days 30
```

When a client receives a manifest with `revoked` status, it wipes the stored key/subscription from Android Keystore and reverts routing back to `DIRECT`.

---

## 5. Configuring Telegram API, APK Signing, and Push Notifications (GMS + HMS)

A single universal APK is built from `:TMessagesProj_AppHuawei` (`afatRelease`, ABIs: `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`), which selects Firebase Cloud Messaging (GMS) or Huawei Push Kit (HMS) automatically at runtime.

1. **`APP_ID` and `APP_HASH` (`local.secrets.env` + native C++ obfuscation without editing `BuildVars.java`):**
   Register your own application at <https://my.telegram.org>, write `TELEGRAM_APP_ID` and `TELEGRAM_APP_HASH` to `local.secrets.env` in the repository root (`chmod 600 local.secrets.env`), and generate the native header with `python3 tools/gen_native_credentials.py` (invoked automatically by `scripts/build-local.sh`, `Dockerfile.build`, and CI). The script writes XOR/rotated-obfuscated credentials into `TMessagesProj/jni/voip/VpnApiCredentialsGenerated.h` (excluded via `.gitignore` and `.dockerignore`), leaving tracked `BuildVars.java` untouched. For GitHub Actions, configure the `TELEGRAM_APP_ID` and `TELEGRAM_APP_HASH` repository secrets.
2. **APK signing key (`RELEASE_KEYSTORE_PATH`, fallback `TMessagesProj/config/release.keystore`):**
   Generate a permanent release keystore outside the tracked repository (losing this keystore makes in-place APK upgrades impossible without uninstalling first):
   ```bash
   keytool -genkeypair -v \
     -keystore /path/to/private-release.keystore \
     -alias my-release-key \
     -keyalg RSA -keysize 2048 -validity 10000
   ```
   Point `RELEASE_KEYSTORE_PATH` to your keystore and provide passwords/alias via `RELEASE_STORE_PASSWORD`, `RELEASE_KEY_ALIAS`, and `RELEASE_KEY_PASSWORD` (or GitHub Actions secrets `RELEASE_KEYSTORE_B64`, `RELEASE_STORE_PASSWORD`, `RELEASE_KEY_ALIAS`, `RELEASE_KEY_PASSWORD`). Note that `*.keystore` is excluded by `.gitignore` and `.dockerignore`.
3. **Firebase (`TMessagesProj_AppHuawei/google-services.json`) and Huawei (`TMessagesProj_AppHuawei/agconnect-services.json`):**
   - For FCM push notifications to work with your `APP_PACKAGE` (default `io.github.mihateu.veilgram`) and signing certificate SHA-256, replace `google-services.json` with the file from Firebase Console (`GOOGLE_SERVICES_JSON_B64` in CI).
   - For HMS push notifications on Huawei devices without GMS, update `agconnect-services.json` from AppGallery Connect (`AGCONNECT_SERVICES_JSON_B64`).
4. **Custom-signature fallback and Huawei/Honor (EMUI / HarmonyOS) behavior:**
   - When cloud push is unavailable (e.g., on a custom-signed fork without its own Firebase/AGC project, Telegram returns `__FIREBASE_FAILED__` or `__HUAWEI_FAILED__`), `VpnBypassController` automatically transitions background state to **`ACTIVE_KEEPALIVE`** (`NotificationsService` maintains a lightweight MTProto channel over the proxy so messages continue arriving).
   - On Huawei/Honor devices or when push registration fails, the **Censorship Bypass (VPN Subscription)** screen shows an **Allow background notifications** item (`HuaweiPowerGenieHelper`) that opens system auto-launch / battery optimization exemption settings.

---

## 6. Building the Unified APK

### 6.1. Using Docker (Recommended for Reproducibility)

`Dockerfile.build` includes Go 1.26, `gomobile`, JDK 17, Gradle 9.9.2, Android SDK 36, NDK `27.2.12479018`, and CMake `3.22.1`.

```bash
export VPN_OPERATOR_PUBKEY_HEX="<64_hex_from_sub_admin_init>"
export VPN_MANIFEST_MIRRORS="https://cdn1.example.com/manifest.json,https://cdn2.example.com/manifest.json"
# Optional (passed securely via BuildKit --secret mounts):
export TELEGRAM_APP_ID="12345678"
export TELEGRAM_APP_HASH="0123456789abcdef0123456789abcdef"
export RELEASE_KEYSTORE_PATH="/path/to/private-release.keystore"
export RELEASE_STORE_PASSWORD="..."
export RELEASE_KEY_ALIAS="..."
export RELEASE_KEY_PASSWORD="..."

./scripts/build-local.sh --docker
```

The built APK is exported directly to `build-out/` via BuildKit `--target export --output type=local,dest=build-out`.

### 6.2. Locally (Without Docker)

Ensure JDK 17, Go 1.26+, Android SDK 36, and NDK `27.2.12479018` (`ANDROID_HOME` set) are installed:

```bash
export VPN_OPERATOR_PUBKEY_HEX="<64_hex_from_sub_admin_init>"
export VPN_MANIFEST_MIRRORS="https://cdn1.example.com/manifest.json,https://cdn2.example.com/manifest.json"

./scripts/build-local.sh
```

The script first builds `TMessagesProj_Modules/vpnbypass/libs/libxray.aar` (`arm64`, `arm`, `386`, `amd64`) using `scripts/build-libxray.sh`, then runs `:TMessagesProj_AppHuawei:assembleAfatRelease`.

### 6.3. Using GitHub Actions (`.github/workflows/build-apk.yml`)

1. In repository settings (**Settings → Secrets and variables → Actions**), configure:
   - Required for production subscriptions: `VPN_OPERATOR_PUBKEY_HEX`, `VPN_MANIFEST_MIRRORS`.
   - For production signing and push (optional—the build falls back if omitted):
     `RELEASE_KEYSTORE_B64` (`base64 -w0 TMessagesProj/config/release.keystore`), `RELEASE_STORE_PASSWORD`, `RELEASE_KEY_ALIAS`, `RELEASE_KEY_PASSWORD`, `GOOGLE_SERVICES_JSON_B64`, `AGCONNECT_SERVICES_JSON_B64`, `TELEGRAM_APP_ID`, `TELEGRAM_APP_HASH`.
2. Trigger the **Build Unified VPN-Bypass APK** workflow manually (`workflow_dispatch`) or by pushing to `feat/vpn-subscription-bypass` / a `v*` tag.
3. The workflow runs `python3 tools/verify_project_integrity.py` first (Java + Python + C++ ASan/UBSan tests, upstream isolation, and security checks), then builds and uploads the `telegram-vpnbypass-afat-release-apk` artifact.

---

## 7. Updating to Newer `DrKLO/Telegram` Releases

All VPN subsystem changes are isolated in `TMessagesProj_Modules/vpnbypass/`, native `VpnSocks5*` files, `tools/`, `scripts/`, `docs/`, `.github/`, and 17 minimal upstream integration hooks.

To update to the latest `DrKLO/Telegram`:

```bash
./scripts/update-upstream.sh
```

The script automatically:
1. Verifies that the git working tree is clean.
2. Adds the `upstream` remote (`https://github.com/DrKLO/Telegram.git`) if not already configured and fetches `upstream/master` (handling shallow clones properly).
3. Runs `git rebase upstream/master`.
4. Updates submodules (`git submodule sync --recursive && git submodule update --init --recursive`).
5. Runs the full `python3 tools/verify_project_integrity.py` audit (all test suites and static security checks).

If a rebase conflict occurs in one of the 17 hook files, resolve it manually, run `git rebase --continue`, and re-verify the project with:

```bash
python3 tools/verify_project_integrity.py
```
