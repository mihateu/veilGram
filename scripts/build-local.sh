#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${REPO_ROOT}/build-out"
KEYSTORE_PATH="${REPO_ROOT}/TMessagesProj/config/release.keystore"

USE_DOCKER=false
for arg in "$@"; do
    case "${arg}" in
        --docker)
            USE_DOCKER=true
            ;;
        -h|--help)
            cat <<'EOF'
Usage: scripts/build-local.sh [--docker]

Builds libxray.aar (4 Android ABIs) and the unified GMS+HMS APK (:TMessagesProj_AppHuawei:assembleAfatRelease).

Environment variables (optional):
  VPN_OPERATOR_PUBKEY_HEX   64-char Ed25519 operator public key hex
  VPN_MANIFEST_MIRRORS      Comma-separated manifest mirror HTTPS URLs
  TELEGRAM_APP_ID           Custom Telegram API APP_ID (for Docker builds)
  TELEGRAM_APP_HASH         Custom Telegram API APP_HASH (for Docker builds)
  RELEASE_STORE_PASSWORD    Keystore password (defaults to gradle.properties)
  RELEASE_KEY_ALIAS         Key alias (defaults to gradle.properties)
  RELEASE_KEY_PASSWORD      Key password (defaults to gradle.properties)
EOF
            exit 0
            ;;
        *)
            echo "Unknown option: ${arg}" >&2
            exit 2
            ;;
    esac
done

mkdir -p "${OUT_DIR}"

if [ "${USE_DOCKER}" = true ]; then
    if ! command -v docker >/dev/null 2>&1; then
        echo "Error: 'docker' is required for --docker mode." >&2
        exit 1
    fi
    IMAGE_TAG="telegram-vpnbypass-build:local"
    echo "[build-local] Building Docker image ${IMAGE_TAG}..."
    docker build \
        -f "${REPO_ROOT}/Dockerfile.build" \
        --build-arg "VPN_OPERATOR_PUBKEY_HEX=${VPN_OPERATOR_PUBKEY_HEX:-0000000000000000000000000000000000000000000000000000000000000000}" \
        --build-arg "VPN_MANIFEST_MIRRORS=${VPN_MANIFEST_MIRRORS:-}" \
        --build-arg "TELEGRAM_APP_ID=${TELEGRAM_APP_ID:-}" \
        --build-arg "TELEGRAM_APP_HASH=${TELEGRAM_APP_HASH:-}" \
        --build-arg "RELEASE_STORE_PASSWORD=${RELEASE_STORE_PASSWORD:-android}" \
        --build-arg "RELEASE_KEY_ALIAS=${RELEASE_KEY_ALIAS:-androidkey}" \
        --build-arg "RELEASE_KEY_PASSWORD=${RELEASE_KEY_PASSWORD:-android}" \
        -t "${IMAGE_TAG}" \
        "${REPO_ROOT}"

    echo "[build-local] Exporting APK(s) to ${OUT_DIR}..."
    docker run --rm -v "${OUT_DIR}:/out" "${IMAGE_TAG}"
    ls -lh "${OUT_DIR}"/*.apk
    exit 0
fi

"${SCRIPT_DIR}/build-libxray.sh"

if [ ! -f "${KEYSTORE_PATH}" ]; then
    echo "WARNING: ${KEYSTORE_PATH} not found; generating a temporary local signing keystore." >&2
    echo "WARNING: Do NOT ship APKs signed with an ephemeral keystore — use a persistent release keystore in production!" >&2
    mkdir -p "$(dirname "${KEYSTORE_PATH}")"
    keytool -genkeypair -v \
        -keystore "${KEYSTORE_PATH}" \
        -storepass "${RELEASE_STORE_PASSWORD:-android}" \
        -keypass "${RELEASE_KEY_PASSWORD:-android}" \
        -alias "${RELEASE_KEY_ALIAS:-androidkey}" \
        -keyalg RSA \
        -keysize 2048 \
        -validity 10000 \
        -dname "CN=TelegramVPNBypass,O=Operator,C=US"
fi

GRADLE_ARGS=(
    "--no-daemon"
    "--parallel"
    ":TMessagesProj_AppHuawei:assembleAfatRelease"
)

if [ -n "${VPN_OPERATOR_PUBKEY_HEX:-}" ]; then
    GRADLE_ARGS+=("-PVPN_OPERATOR_PUBKEY_HEX=${VPN_OPERATOR_PUBKEY_HEX}")
fi
if [ -n "${VPN_MANIFEST_MIRRORS:-}" ]; then
    GRADLE_ARGS+=("-PVPN_MANIFEST_MIRRORS=${VPN_MANIFEST_MIRRORS}")
fi
if [ -n "${RELEASE_STORE_PASSWORD:-}" ]; then
    GRADLE_ARGS+=("-PRELEASE_STORE_PASSWORD=${RELEASE_STORE_PASSWORD}")
fi
if [ -n "${RELEASE_KEY_ALIAS:-}" ]; then
    GRADLE_ARGS+=("-PRELEASE_KEY_ALIAS=${RELEASE_KEY_ALIAS}")
fi
if [ -n "${RELEASE_KEY_PASSWORD:-}" ]; then
    GRADLE_ARGS+=("-PRELEASE_KEY_PASSWORD=${RELEASE_KEY_PASSWORD}")
fi

pushd "${REPO_ROOT}" >/dev/null
python3 "${REPO_ROOT}/tools/gen_native_credentials.py"
./gradlew "${GRADLE_ARGS[@]}" --stacktrace
popd >/dev/null

APK_FOUND=0
while IFS= read -r -d '' apk; do
    cp -f "${apk}" "${OUT_DIR}/"
    APK_FOUND=1
done < <(find "${REPO_ROOT}/TMessagesProj_AppHuawei/build/outputs/apk" -type f -name "*.apk" -print0)

if [ "${APK_FOUND}" -eq 0 ]; then
    echo "Error: no APK produced under TMessagesProj_AppHuawei/build/outputs/apk" >&2
    exit 1
fi

echo "[build-local] Build complete. APK(s) in ${OUT_DIR}:"
for apk in "${OUT_DIR}"/*.apk; do
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${apk}"
    else
        shasum -a 256 "${apk}"
    fi
done
