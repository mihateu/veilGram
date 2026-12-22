#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
OUT_DIR="${REPO_ROOT}/build-out"
KEYSTORE_PATH="${RELEASE_KEYSTORE_PATH:-${REPO_ROOT}/TMessagesProj/config/release.keystore}"
DRKLO_DUMMY_KEYSTORE_SHA256="ba3af4e036610bba45715b16c3fbf1efddfbd5731c5f5eb0bfbeea18996d3e9c"

compute_sha256() {
    local target="$1"
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "${target}" | awk '{print $1}'
    else
        shasum -a 256 "${target}" | awk '{print $1}'
    fi
}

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
  RELEASE_KEYSTORE_PATH     Path to release signing keystore (defaults to TMessagesProj/config/release.keystore)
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
    SECRETS_TMP_DIR="$(mktemp -d)"
    chmod 700 "${SECRETS_TMP_DIR}"
    trap 'rm -rf "${SECRETS_TMP_DIR}"' EXIT

    DOCKER_SECRET_ARGS=()
    if [ -n "${TELEGRAM_APP_ID:-}" ] || [ -n "${TELEGRAM_APP_HASH:-}" ]; then
        {
            if [ -n "${TELEGRAM_APP_ID:-}" ]; then printf 'TELEGRAM_APP_ID=%q\n' "${TELEGRAM_APP_ID}"; fi
            if [ -n "${TELEGRAM_APP_HASH:-}" ]; then printf 'TELEGRAM_APP_HASH=%q\n' "${TELEGRAM_APP_HASH}"; fi
        } > "${SECRETS_TMP_DIR}/telegram_secrets"
        chmod 600 "${SECRETS_TMP_DIR}/telegram_secrets"
        DOCKER_SECRET_ARGS+=(--secret "id=telegram_secrets,src=${SECRETS_TMP_DIR}/telegram_secrets")
    elif [ -f "${REPO_ROOT}/local.secrets.env" ]; then
        DOCKER_SECRET_ARGS+=(--secret "id=telegram_secrets,src=${REPO_ROOT}/local.secrets.env")
    fi

    if [ -n "${RELEASE_STORE_PASSWORD:-}" ] || [ -n "${RELEASE_KEY_ALIAS:-}" ] || [ -n "${RELEASE_KEY_PASSWORD:-}" ]; then
        {
            if [ -n "${RELEASE_STORE_PASSWORD:-}" ]; then printf 'RELEASE_STORE_PASSWORD=%q\n' "${RELEASE_STORE_PASSWORD}"; fi
            if [ -n "${RELEASE_KEY_ALIAS:-}" ]; then printf 'RELEASE_KEY_ALIAS=%q\n' "${RELEASE_KEY_ALIAS}"; fi
            if [ -n "${RELEASE_KEY_PASSWORD:-}" ]; then printf 'RELEASE_KEY_PASSWORD=%q\n' "${RELEASE_KEY_PASSWORD}"; fi
        } > "${SECRETS_TMP_DIR}/keystore_env"
        chmod 600 "${SECRETS_TMP_DIR}/keystore_env"
        DOCKER_SECRET_ARGS+=(--secret "id=keystore_env,src=${SECRETS_TMP_DIR}/keystore_env")
    fi

    if [ -f "${KEYSTORE_PATH}" ]; then
        KS_SHA="$(compute_sha256 "${KEYSTORE_PATH}")"
        if [ "${KS_SHA}" = "${DRKLO_DUMMY_KEYSTORE_SHA256}" ]; then
            echo "WARNING: ${KEYSTORE_PATH} is the public DrKLO dummy keystore! Use RELEASE_KEYSTORE_PATH with your own keystore for production." >&2
        fi
        DOCKER_SECRET_ARGS+=(--secret "id=release_keystore,src=${KEYSTORE_PATH}")
    fi

    echo "[build-local] Building Docker APK via BuildKit and exporting to ${OUT_DIR}..."
    DOCKER_BUILDKIT=1 docker build \
        -f "${REPO_ROOT}/Dockerfile.build" \
        --build-arg "VPN_OPERATOR_PUBKEY_HEX=${VPN_OPERATOR_PUBKEY_HEX:-0000000000000000000000000000000000000000000000000000000000000000}" \
        --build-arg "VPN_MANIFEST_MIRRORS=${VPN_MANIFEST_MIRRORS:-}" \
        "${DOCKER_SECRET_ARGS[@]}" \
        --target export \
        --output "type=local,dest=${OUT_DIR}" \
        "${REPO_ROOT}"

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
else
    KS_SHA="$(compute_sha256 "${KEYSTORE_PATH}")"
    if [ "${KS_SHA}" = "${DRKLO_DUMMY_KEYSTORE_SHA256}" ]; then
        echo "WARNING: ${KEYSTORE_PATH} matches the public DrKLO dummy keystore! Set RELEASE_KEYSTORE_PATH to a private keystore before shipping." >&2
    fi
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
if [ -n "${RELEASE_KEYSTORE_PATH:-}" ]; then
    export ORG_GRADLE_PROJECT_RELEASE_KEYSTORE_PATH="${RELEASE_KEYSTORE_PATH}"
fi
if [ -n "${RELEASE_STORE_PASSWORD:-}" ]; then
    export ORG_GRADLE_PROJECT_RELEASE_STORE_PASSWORD="${RELEASE_STORE_PASSWORD}"
fi
if [ -n "${RELEASE_KEY_ALIAS:-}" ]; then
    export ORG_GRADLE_PROJECT_RELEASE_KEY_ALIAS="${RELEASE_KEY_ALIAS}"
fi
if [ -n "${RELEASE_KEY_PASSWORD:-}" ]; then
    export ORG_GRADLE_PROJECT_RELEASE_KEY_PASSWORD="${RELEASE_KEY_PASSWORD}"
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
