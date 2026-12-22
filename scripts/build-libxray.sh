#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
GO_XRAY_DIR="${REPO_ROOT}/TMessagesProj_Modules/vpnbypass/go-xray"
OUT_DIR="${REPO_ROOT}/TMessagesProj_Modules/vpnbypass/libs"
OUT_AAR="${OUT_DIR}/libxray.aar"

if ! command -v go >/dev/null 2>&1; then
    echo "Error: 'go' is not installed or not on PATH (Go 1.26+ required)." >&2
    exit 1
fi

GO_VER_RAW="$(go version | awk '{print $3}')"
GO_VER="${GO_VER_RAW#go}"
GO_MAJOR="$(echo "${GO_VER}" | cut -d. -f1)"
GO_MINOR="$(echo "${GO_VER}" | cut -d. -f2 | sed 's/[^0-9].*//')"
if [ "${GO_MAJOR}" -lt 1 ] || { [ "${GO_MAJOR}" -eq 1 ] && [ "${GO_MINOR}" -lt 26 ]; }; then
    echo "Error: Go 1.26+ required (found ${GO_VER_RAW})." >&2
    exit 1
fi

if [ -z "${ANDROID_HOME:-}" ] && [ -n "${ANDROID_SDK_ROOT:-}" ]; then
    export ANDROID_HOME="${ANDROID_SDK_ROOT}"
fi
if [ -z "${ANDROID_HOME:-}" ]; then
    echo "Error: ANDROID_HOME (or ANDROID_SDK_ROOT) must be set." >&2
    exit 1
fi

if [ -z "${ANDROID_NDK_HOME:-}" ]; then
    if [ -d "${ANDROID_HOME}/ndk/27.2.12479018" ]; then
        export ANDROID_NDK_HOME="${ANDROID_HOME}/ndk/27.2.12479018"
    elif [ -d "${ANDROID_HOME}/ndk" ]; then
        LATEST_NDK="$(ls -1 "${ANDROID_HOME}/ndk" | sort -V | tail -n 1 || true)"
        if [ -n "${LATEST_NDK}" ]; then
            export ANDROID_NDK_HOME="${ANDROID_HOME}/ndk/${LATEST_NDK}"
        fi
    fi
fi

if [ -z "${ANDROID_NDK_HOME:-}" ] || [ ! -d "${ANDROID_NDK_HOME}" ]; then
    echo "Error: ANDROID_NDK_HOME is not set or does not exist (${ANDROID_NDK_HOME:-unset})." >&2
    exit 1
fi

export CGO_ENABLED=1
GOPATH_BIN="$(go env GOPATH)/bin"
export PATH="${GOPATH_BIN}:${PATH}"

GOMOBILE_VERSION="v0.0.0-20261210021432-8278c22f72ca"

if ! command -v gomobile >/dev/null 2>&1; then
    echo "[build-libxray] Installing golang.org/x/mobile/cmd/gomobile@${GOMOBILE_VERSION}..."
    go install "golang.org/x/mobile/cmd/gomobile@${GOMOBILE_VERSION}"
fi
if ! command -v gobind >/dev/null 2>&1; then
    echo "[build-libxray] Installing golang.org/x/mobile/cmd/gobind@${GOMOBILE_VERSION}..."
    go install "golang.org/x/mobile/cmd/gobind@${GOMOBILE_VERSION}"
fi

echo "[build-libxray] Using Go ${GO_VER_RAW}, NDK ${ANDROID_NDK_HOME}"
gomobile init

mkdir -p "${OUT_DIR}"
pushd "${GO_XRAY_DIR}" >/dev/null
go mod download
if ! grep -q "golang.org/x/mobile/bind" go.mod 2>/dev/null; then
    go get "golang.org/x/mobile/bind@${GOMOBILE_VERSION}"
fi
gomobile bind -v \
    -target=android/arm64,android/arm,android/386,android/amd64 \
    -androidapi 23 \
    -trimpath \
    -ldflags="-s -w" \
    -o "${OUT_AAR}" \
    .
popd >/dev/null

if [ ! -f "${OUT_AAR}" ]; then
    echo "Error: expected output AAR not created: ${OUT_AAR}" >&2
    exit 1
fi

SIZE_BYTES="$(wc -c < "${OUT_AAR}" | tr -d ' ')"
if command -v sha256sum >/dev/null 2>&1; then
    SHA256="$(sha256sum "${OUT_AAR}" | awk '{print $1}')"
else
    SHA256="$(shasum -a 256 "${OUT_AAR}" | awk '{print $1}')"
fi

echo "[build-libxray] Built ${OUT_AAR} (${SIZE_BYTES} bytes, sha256=${SHA256})"
