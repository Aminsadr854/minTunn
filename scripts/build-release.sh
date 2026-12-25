#!/usr/bin/env bash
# Builds the release assets into dist/: static linux/amd64, linux/arm64 and linux/arm (armv7) binaries,
# the kernel helper, the systemd units, lightweight per-arch + universal offline bundles,
# and SHA256SUMS, which install.sh verifies.
# GitHub Actions runs this when a v* tag is pushed and attaches dist/* to the release.
# Usage: scripts/build-release.sh [version]
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
VERSION="${1:-$(sed -n 's/^var Version = "\(.*\)"/\1/p' pkg/version/version.go)}"
VERSION="${VERSION#v}"
if [[ ! "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][A-Za-z0-9][A-Za-z0-9.-]*)?$ ]]; then
    printf 'Invalid release version: %s\n' "${VERSION}" >&2
    exit 2
fi
LDFLAGS="-s -w -X mintunn/pkg/version.Version=${VERSION}"

STAGE_DIR=""
cleanup_stage() {
    if [[ -n "${STAGE_DIR:-}" ]]; then
        rm -rf -- "${STAGE_DIR}"
        STAGE_DIR=""
    fi
}
trap cleanup_stage EXIT

rm -rf dist
mkdir -p dist
# Asset name, then GOARCH and GOARM.
for target in "amd64 amd64 -" "arm64 arm64 -" "armv7 arm 7"; do
    read -r name goarch goarm <<< "${target}"
    [[ "${goarm}" == "-" ]] && goarm=""
    CGO_ENABLED=0 GOOS=linux GOARCH="${goarch}" GOARM="${goarm}" go build -trimpath -ldflags="${LDFLAGS}" -o "dist/mintunn-linux-${name}" ./cmd/mintunn
    CGO_ENABLED=0 GOOS=linux GOARCH="${goarch}" GOARM="${goarm}" go build -trimpath -ldflags="${LDFLAGS}" -o "dist/mintunn-engine-linux-${name}" ./cmd/mintunn-engine
done
cp scripts/mintunn-kernel.sh scripts/mintunn-watchdog.sh systemd/*.service systemd/*.timer pkg/localproxy/mintunn-proxy.service install.sh dist/
(cd dist && sha256sum mintunn-linux-* mintunn-engine-linux-* mintunn-kernel.sh mintunn-watchdog.sh ./*.service ./*.timer install.sh | sed 's#  \./#  #' > SHA256SUMS)

pack_zip() {
    local stage_dir="$1" out_zip="$2"
    if command -v zip >/dev/null 2>&1; then
        (cd "${stage_dir}" && zip -9 -rq "${out_zip}" mintunn-offline)
    else
        python3 - "${stage_dir}" "${out_zip}" <<'PYTHON'
import os
import stat
import sys
import zipfile

stage, out_zip = sys.argv[1], sys.argv[2]
root = os.path.join(stage, "mintunn-offline")
with zipfile.ZipFile(out_zip, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for name in sorted(os.listdir(root)):
        full = os.path.join(root, name)
        st = os.stat(full)
        zi = zipfile.ZipInfo(f"mintunn-offline/{name}")
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = (stat.S_IMODE(st.st_mode) & 0xFFFF) << 16
        with open(full, "rb") as fh:
            zf.writestr(zi, fh.read())
PYTHON
    fi
}

make_offline_bundle() {
    local label="$1" zip_name="$2" tgz_name="$3"
    shift 3
    local stage bundle_dir
    stage="$(mktemp -d)"
    STAGE_DIR="${stage}"
    bundle_dir="${stage}/mintunn-offline"
    mkdir -p "${bundle_dir}"
    cp dist/mintunn-kernel.sh dist/mintunn-watchdog.sh dist/*.service dist/*.timer dist/install.sh LICENSE NOTICE "${bundle_dir}/"
    local a
    for a in "$@"; do
        cp "dist/mintunn-linux-${a}" "dist/mintunn-engine-linux-${a}" "${bundle_dir}/"
    done
    chmod 0755 "${bundle_dir}"/mintunn-linux-* "${bundle_dir}"/mintunn-engine-linux-* "${bundle_dir}/mintunn-kernel.sh" "${bundle_dir}/mintunn-watchdog.sh" "${bundle_dir}/install.sh"
    chmod 0644 "${bundle_dir}"/*.service "${bundle_dir}"/*.timer
    cat > "${bundle_dir}/OFFLINE.txt" <<EOF
minTunn v${VERSION} — Offline Bundle (${label})

Install or update (no GitHub / internet access required):
  sudo bash mintunn-offline/install.sh

Install and immediately connect a tunnel from a setup link:
  sudo bash mintunn-offline/install.sh --apply-link 'mintunn://...'

The built-in proxy is configured from Manage > Built-in Proxy on the exit server.
Upgrade both peers before reconnecting a WS/WSS tunnel with Stream encryption enabled.
EOF
    (cd "${bundle_dir}" && sha256sum mintunn-linux-* mintunn-engine-linux-* mintunn-kernel.sh mintunn-watchdog.sh ./*.service ./*.timer install.sh OFFLINE.txt LICENSE NOTICE | sed 's#  \./#  #' > SHA256SUMS)
    pack_zip "${stage}" "${PWD}/dist/${zip_name}"
    if [[ -n "${tgz_name}" ]]; then
        tar -C "${stage}" -czf "${PWD}/dist/${tgz_name}" mintunn-offline
    fi
    cleanup_stage
}

# Lightweight per-architecture offline bundles.
make_offline_bundle "linux/amd64" "mintunn-offline-amd64.zip" "mintunn-offline-amd64.tar.gz" amd64
make_offline_bundle "linux/arm64" "mintunn-offline-arm64.zip" "" arm64
make_offline_bundle "linux/armv7" "mintunn-offline-armv7.zip" "" armv7
# Universal all-architecture bundle for mixed/unknown CPUs.
make_offline_bundle "linux/amd64, linux/arm64, linux/armv7" "mintunn-offline.zip" "mintunn-offline.tar.gz" amd64 arm64 armv7

(cd dist && sha256sum mintunn-offline-*.zip mintunn-offline-*.tar.gz mintunn-offline.zip mintunn-offline.tar.gz >> SHA256SUMS)
cat dist/SHA256SUMS
