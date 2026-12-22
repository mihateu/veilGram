<img src="docs/assets/veilgram-icon.png" width="96" alt="veilGram" />

# veilGram

🌐 **English:** README.md · **Русский:** [README_RU.md](README_RU.md)

**veilGram** is an unofficial Android client for Telegram based on [`DrKLO/Telegram`](https://github.com/DrKLO/Telegram) (`13.4.6`) with built-in censorship bypass powered by `Xray-core`—without using Android's system `VpnService`.

Simply paste your regular VPN subscription link directly into the app, and Telegram (chats, media, voice/video calls, and Mini Apps) works independently of any system VPN without affecting traffic from other apps on your device.

`Package: io.github.mihateu.veilgram` · `Base: DrKLO/Telegram 13.4.6` · `Core: Xray-core` · `Android 6.0+` · `GMS + Huawei HMS` · `No VpnService`

---

## Table of Contents

- [Key Features](#key-features)
- [Quick Start (Connect a Subscription)](#quick-start-connect-a-subscription)
- [Building Your Own APK](#building-your-own-apk)
- [Remote Subscription Management (For Operators)](#remote-subscription-management-for-operators)
- [Security and Privacy](#security-and-privacy)
- [Development, Testing, and Upstream Sync](#development-testing-and-upstream-sync)
- [License and Telegram API Requirements](#license-and-telegram-api-requirements)

---

## Key Features

- **Isolated operation without `VpnService`:** Only Telegram's own traffic (MTProto, media, calls, and the built-in WebView / Mini Apps) is tunneled. No Android system VPN is created—other apps continue running directly or through your primary VPN without conflicts.
- **Broad protocol and subscription format support:**
  - Protocols: `VLESS` (`TCP`/Vision, `gRPC`, `WebSocket`, `XHTTP`, `TLS`, `REALITY`), `Hysteria2` (`udpHop`, `salamander`), `Trojan`, `VMess`, `Shadowsocks`, `WireGuard`.
  - Formats: URI lists, Base64 (including non-standard/unpadded Base64), Clash / Mihomo YAML, Sing-box JSON, Xray JSON.
- **Smart automatic server selection:** When refreshing a subscription, the client first measures latency to each server and then performs an actual MTProto connectivity check against Telegram data centers—nodes blocked on Telegram's side are automatically filtered out.
- **Resilience to failures and server rotation:**
  - Background subscription auto-refresh (every 6 hours by default) and automatic re-fetch if all cached nodes fail.
  - A built-in watchdog monitors MTProto reachability and seamlessly fails over to a backup server on drops while avoiding interrupting active calls.
- **Calls and Mini Apps over proxy:** 1-on-1 and group VoIP calls route through a local SOCKS5 tunnel with `UDP ASSOCIATE` support (direct P2P is disabled while bypass is active), and the built-in WebView and Mini Apps route through a local authenticated HTTP proxy.
- **Battery efficiency and Push Notifications (unified GMS + HMS APK):**
  - One universal APK for both Google Play Services (FCM) and Huawei (HMS Push Kit) devices.
  - When cloud push works, the tunnel shuts down while sleeping (zero background battery drain) and wakes up on incoming push events.
  - If cloud push is unavailable (for example, on a custom-signed build without its own Firebase/AGC project), the client automatically enables a lightweight background keepalive to deliver notifications.
- **Serverless remote subscription management:** Optionally, operators can publish a static `manifest.json` signed with an offline `Ed25519` key containing per-user slots encrypted with individual `AES-256-GCM` keys. This lets you rotate a blocked panel domain or revoke access without rebuilding the APK.

---

## Quick Start (Connect a Subscription)

You can connect a subscription either before signing in or inside an already configured app:

1. **On the login screen:** Tap the **shield icon** in the top-right corner.
2. **In a signed-in app:** Open **Settings → Data and Storage → Proxy Settings → Censorship Bypass (VPN Subscription)**.
3. Paste your subscription link and enable the bypass:
   - a standard `https://...` URL (compatible with **3x-ui**, **Marzban**, **Remnawave**, **PasarGuard**, **Hiddify**, and **V2Board** panels);
   - or a personal `tgvpn://v1/...` invite key.

---

## Building Your Own APK

> **Required before building:** Obtain your own `api_id` and `api_hash` at <https://my.telegram.org>. Without your own API credentials, Telegram servers will reject login attempts with `API_ID_PUBLISHED_FLOOD`.

All three methods below build a single universal release APK (`:TMessagesProj_AppHuawei:assembleAfatRelease`, `APP_PACKAGE=io.github.mihateu.veilgram`) covering 4 ABIs (`arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64`) with both GMS and HMS support.

### Method 1 — GitHub Actions (Recommended, No Android SDK Required)

1. Fork this repository and open **Settings → Secrets and variables → Actions** (*Repository secrets*).
2. Add the required secrets:
   - **Required for Telegram login:**
     - `TELEGRAM_APP_ID` — your numeric `api_id` from <https://my.telegram.org>
     - `TELEGRAM_APP_HASH` — your `api_hash` from <https://my.telegram.org>
   - **For a consistent release APK signature (recommended for in-place updates over an installed APK):**
     - `RELEASE_KEYSTORE_B64` — single-line Base64 contents of your keystore (`base64 -w0 path/to/release.keystore`)
     - `RELEASE_STORE_PASSWORD` — keystore password
     - `RELEASE_KEY_ALIAS` — key alias
     - `RELEASE_KEY_PASSWORD` — key password
   - **Optional (for remote manifest updates and custom FCM/HMS push):**
     - `VPN_OPERATOR_PUBKEY_HEX` — 64-character hex `Ed25519` public key (from `sub_admin.py init`)
     - `VPN_MANIFEST_MIRRORS` — comma-separated HTTPS URLs of `manifest.json` mirrors
     - `GOOGLE_SERVICES_JSON_B64` — your `google-services.json` encoded as Base64 (`base64 -w0`)
     - `AGCONNECT_SERVICES_JSON_B64` — your `agconnect-services.json` encoded as Base64 (`base64 -w0`)
3. Open the **Actions** tab and run the **Build Unified VPN-Bypass APK** workflow (`workflow_dispatch`; also triggered on pushes to `main` / `feat/vpn-subscription-bypass` and `v*` tags).
4. Once the build finishes, download the **`telegram-vpnbypass-afat-release-apk`** artifact.

### Method 2 — Docker

Uses [`Dockerfile.build`](Dockerfile.build) (JDK 17, Go 1.26, `gomobile`, Gradle 9.9.2, Android SDK 36, NDK `27.2.12479018`, CMake `3.22.1`) and [`scripts/build-local.sh`](scripts/build-local.sh):

```bash
export TELEGRAM_APP_ID="12345678"
export TELEGRAM_APP_HASH="0123456789abcdef0123456789abcdef"

# For production signing, point RELEASE_KEYSTORE_PATH to a private keystore outside the repo (or TMessagesProj/config/release.keystore) and set:
# export RELEASE_KEYSTORE_PATH="/path/to/private-release.keystore"
# export RELEASE_STORE_PASSWORD="..."
# export RELEASE_KEY_ALIAS="..."
# export RELEASE_KEY_PASSWORD="..."

# Optional for remote manifest support:
# export VPN_OPERATOR_PUBKEY_HEX="<64_hex_Ed25519_pubkey>"
# export VPN_MANIFEST_MIRRORS="https://cdn1.example.com/manifest.json,https://cdn2.example.com/manifest.json"

./scripts/build-local.sh --docker
```

The built APK is exported to `build-out/` via Docker BuildKit (`--target export`), and secrets (`TELEGRAM_APP_ID`, `TELEGRAM_APP_HASH`, keystore credentials, and `RELEASE_KEYSTORE_PATH`) are passed via BuildKit `--secret` mounts so they are not baked into image layers or `docker history`.

### Method 3 — Local Build

**Prerequisites:**
- **JDK 17**
- **Go 1.26+** (`scripts/build-libxray.sh` automatically installs `gomobile` / `gobind` if missing from `PATH`)
- **Android SDK 36** (`ANDROID_HOME` or `ANDROID_SDK_ROOT`)
- **Android NDK `27.2.12479018`** and **CMake `3.22.1`**
- **`nasm`** (required when compiling native dependencies)
- **Python 3.10+** with `cryptography` (`python3 -m pip install cryptography`)

**Steps:**

1. Clone the repository with submodules:
   ```bash
   git clone --recursive <repository_URL>
   cd veilGram
   ```
2. Create `local.secrets.env` in the repository root and restrict its permissions:
   ```bash
   cat <<'EOF' > local.secrets.env
   TELEGRAM_APP_ID=12345678
   TELEGRAM_APP_HASH=0123456789abcdef0123456789abcdef
   EOF
   chmod 600 local.secrets.env
   ```
3. Run the build (set production signing and remote manifest environment variables if needed):
   ```bash
   ./scripts/build-local.sh
   ```

The script builds `TMessagesProj_Modules/vpnbypass/libs/libxray.aar`, generates the obfuscated native header containing the API credentials, runs `:TMessagesProj_AppHuawei:assembleAfatRelease`, and copies the resulting APK to `build-out/`.

---

## Remote Subscription Management (For Operators)

This optional feature is designed for administrators and VPN operators distributing their own build to users: without running a backend server or rebuilding the APK, you can **rotate a blocked panel domain**, **issue personal access keys**, and **revoke subscriptions**.

The [`tools/sub-admin/sub_admin.py`](tools/sub-admin/sub_admin.py) CLI works completely offline (requires Python 3.10+ and `cryptography`):

1. **Initialize operator keys (`init`):**
   ```bash
   python3 tools/sub-admin/sub_admin.py init \
     --state sub-admin.secret.json \
     --mirror https://cdn1.example.com/manifest.json \
     --mirror https://cdn2.example.com/manifest.json
   ```
   Creates `sub-admin.secret.json` (`0600`) and prints the 64-character hex public key (`VPN_OPERATOR_PUBKEY_HEX`) to embed into the APK at build time.
2. **Issue a personal `tgvpn://v1/...` key (`issue`):**
   ```bash
   python3 tools/sub-admin/sub_admin.py issue \
     --state sub-admin.secret.json \
     --client alice \
     --sub-url "https://panel.example.com/sub/AliceSecretToken" \
     --backup-url "https://backup-panel.example.com/sub/AliceSecretToken"
   ```
3. **Import an existing panel URL (`import-url`)** — the user simply pastes their regular `https://...` URL (3x-ui, Marzban, Remnawave, PasarGuard, Hiddify, V2Board):
   ```bash
   python3 tools/sub-admin/sub_admin.py import-url \
     --state sub-admin.secret.json \
     --client bob \
     --sub-url "https://panel.example.com:8443/sub/BobToken123?flag=xray#MyVPN" \
     --backup-url "https://backup-panel.example.com:8443/sub/BobToken123?flag=xray"
   ```
4. **Build and publish the signed `manifest.json` (`build-manifest`):**
   ```bash
   python3 tools/sub-admin/sub_admin.py build-manifest \
     --state sub-admin.secret.json \
     --out manifest.json \
     --ttl-days 30
   ```
   Upload `manifest.json` to all configured mirrors:
   - **GitHub Pages / GitHub Gist (raw URL)** — fast static HTTPS hosting;
   - **Cloudflare R2 / Workers** — edge-cached JSON delivery;
   - **Amazon S3 / S3-compatible storage + CDN**;
   - **Nginx / Caddy behind a CDN** — static serving with `Content-Type: application/json`.
5. **Day-to-day management after APK distribution** (rebuild and re-upload `manifest.json` after each change):
   - Bulk panel domain rotation (`rotate-domain`):
     ```bash
     python3 tools/sub-admin/sub_admin.py rotate-domain \
       --state sub-admin.secret.json \
       --from-host old-panel.example.com \
       --to-host new-panel.example.com
     ```
   - Single-client URL update (`set-url`):
     ```bash
     python3 tools/sub-admin/sub_admin.py set-url \
       --state sub-admin.secret.json \
       --client alice \
       --sub-url "https://eu2.example.com/sub/NewAliceToken"
     ```
   - Access revocation (`revoke`):
     ```bash
     python3 tools/sub-admin/sub_admin.py revoke \
       --state sub-admin.secret.json \
       --client bob
     ```

See [`docs/OPERATOR_GUIDE.md`](docs/OPERATOR_GUIDE.md) for the complete operator handbook.

---

## Security and Privacy

- **No `VpnService` or cross-app traffic interception:** The bypass runs strictly inside the application process.
- **Fail-closed routing:** When the bypass is enabled and no healthy node is available (warmup, failover, all nodes down, or sleep), Telegram traffic is routed to the discard port `127.0.0.1:9` and direct VoIP sockets are blocked—preventing real IP leaks over `DIRECT`.
- **Loopback-only `Xray-core` with ephemeral RAM credentials:** Local SOCKS5 and HTTP inbounds bind strictly to `127.0.0.1` on random ports with single-use, per-session 256-bit usernames and passwords held only in memory.
- **Local encryption:** Subscription URLs, secrets, and manifest rollback-protection state are stored in a binary store encrypted via `AndroidKeyStore` (`AES-256-GCM`).
- **SSRF and network leak protection:**
  - `Xray-core` routing forces all private, loopback, link-local, and CGNAT CIDRs (IPv4 and IPv6) into `blackhole`.
  - The built-in DoH resolver and HTTP subscription fetcher block private/reserved IP addresses, HTTPS-to-HTTP downgrades, and redirects to internal addresses, while enforcing response size limits (`2 MiB`) and YAML alias limits.
  - The `allowInsecure` / `skip-cert-verify` flag is supported for compatibility with `Hysteria2` and `TLS` subscriptions (and is always ignored for `REALITY`).
- **`APP_ID` and `APP_HASH` obfuscation:** [`tools/gen_native_credentials.py`](tools/gen_native_credentials.py) encodes Telegram API credentials into the generated `VpnApiCredentialsGenerated.h` header using XOR masks and bit rotation instead of storing them in plaintext in `BuildVars.java`.
- **Log redaction:** `SafeLogger` masks proxy URIs, tokens, UUIDs, passwords, and IP addresses; `Xray-core` runs with `"loglevel": "none"`.
- **Repository hygiene:** Secret and local files (`local.secrets.env`, `*.secret.json`, `manifest.json`, `TMessagesProj/jni/voip/VpnApiCredentialsGenerated.h`) are excluded via [`.gitignore`](.gitignore) and [`.dockerignore`](.dockerignore). The repository only contains the standard upstream test `TMessagesProj/config/release.keystore` and template push configs—replace them with your own before a public release.

---

## Development, Testing, and Upstream Sync

### Project Layout

- [`TMessagesProj_Modules/vpnbypass/`](TMessagesProj_Modules/vpnbypass) — main Android and Java module for the bypass subsystem (subscription parser, `Xray-core` wrapper, node selector, lifecycle controller, UI, and `go-xray` wrapper).
- [`TMessagesProj/jni/voip/`](TMessagesProj/jni/voip) (`VpnSocks5*`, `tests/`) — native C++ SOCKS5 transport (`CONNECT` / `UDP ASSOCIATE`) for VoIP calls and ASan/UBSan unit tests.
- [`tools/`](tools) — native API credential generator, operator CLI (`tools/sub-admin/`), and unified project integrity verifier.
- [`scripts/`](scripts) — build scripts for `libxray.aar`, local/Docker APK builds, and upstream synchronization.
- [`docs/`](docs) — operator guide and project documentation.

### Integrity Verification and Tests

Run the unified verifier before committing or after merging upstream updates:

```bash
python3 -B tools/verify_project_integrity.py
```

It runs 6 check suites:
1. Java unit tests (`:TMessagesProj_Modules:vpnbypass:core`).
2. Python unit tests (`tools/sub-admin` and `tools/test_gen_native_credentials.py`).
3. Native C++ `vpn_socks5_test` suite under ASan/UBSan.
4. Git submodule integrity (`tgcalls`, `webrtc`, and `td` submodules untouched).
5. Upstream diff isolation budget (only isolated directories and approved integration hooks).
6. Security invariants, zero committed secrets, Android API 23 compatibility, and required build/doc artifacts.

### Syncing with Upstream `DrKLO/Telegram`

```bash
./scripts/update-upstream.sh
```

The script fetches `upstream/master`, runs `git rebase`, syncs submodules, and runs `verify_project_integrity.py`.

---

## License and Telegram API Requirements

- This project (`veilGram`) is an unofficial Telegram client based on [`DrKLO/Telegram`](https://github.com/DrKLO/Telegram) and is licensed under **GNU GPLv2** (see [`LICENSE`](LICENSE)). If you distribute modified builds, you must publish the source code of your changes.
- This client uses its own name (**`veilGram`**), package ID (**`APP_PACKAGE=io.github.mihateu.veilgram`**), and custom icon; if you build and publish your own fork, choose a distinct name, `APP_PACKAGE`, and icon.
- When building your own release, you must obtain your own `api_id` and `api_hash` from <https://my.telegram.org> and comply with the [Telegram MTProto Security Guidelines](https://core.telegram.org/mtproto/security_guidelines).
