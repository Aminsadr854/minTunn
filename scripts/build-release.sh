#!/usr/bin/env bash
# Builds the clean release assets into dist/:
#   - mintunn-linux-amd64.tar.gz
#   - mintunn-linux-arm64.tar.gz
#   - mintunn-linux-armv7.tar.gz
#   - install.sh
#   - SHA256SUMS
# Each archive is self-contained (binaries, kernel/watchdog helpers, systemd units,
# install.sh, LICENSE, NOTICE, and inner SHA256SUMS) and works for both online
# install.sh downloads and offline installations.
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
cp install.sh dist/install.sh
chmod 0755 dist/install.sh

build_arch_bundle() {
    local name="$1" goarch="$2" goarm="$3"
    local stage bundle_dir
    stage="$(mktemp -d)"
    STAGE_DIR="${stage}"
    bundle_dir="${stage}/mintunn"
    mkdir -p "${bundle_dir}"

    CGO_ENABLED=0 GOOS=linux GOARCH="${goarch}" GOARM="${goarm}" \
        go build -trimpath -ldflags="${LDFLAGS}" -o "${bundle_dir}/mintunn-linux-${name}" ./cmd/mintunn
    CGO_ENABLED=0 GOOS=linux GOARCH="${goarch}" GOARM="${goarm}" \
        go build -trimpath -ldflags="${LDFLAGS}" -o "${bundle_dir}/mintunn-engine-linux-${name}" ./cmd/mintunn-engine

    cp scripts/mintunn-kernel.sh scripts/mintunn-watchdog.sh \
        systemd/*.service systemd/*.timer \
        pkg/localproxy/mintunn-proxy.service \
        install.sh LICENSE NOTICE "${bundle_dir}/"

    chmod 0755 \
        "${bundle_dir}/mintunn-linux-${name}" \
        "${bundle_dir}/mintunn-engine-linux-${name}" \
        "${bundle_dir}/mintunn-kernel.sh" \
        "${bundle_dir}/mintunn-watchdog.sh" \
        "${bundle_dir}/install.sh"
    chmod 0644 "${bundle_dir}"/*.service "${bundle_dir}"/*.timer

    cat > "${bundle_dir}/OFFLINE.txt" <<EOF
minTunn v${VERSION} (linux/${name})

Install or update (online or offline):
  sudo bash mintunn/install.sh

Install and immediately connect a tunnel from a setup link:
  sudo bash mintunn/install.sh --apply-link 'mintunn://...'
EOF

    (
        cd "${bundle_dir}"
        sha256sum \
            "mintunn-linux-${name}" \
            "mintunn-engine-linux-${name}" \
            mintunn-kernel.sh \
            mintunn-watchdog.sh \
            ./*.service \
            ./*.timer \
            install.sh \
            OFFLINE.txt \
            LICENSE \
            NOTICE \
            | sed 's#  \./#  #' > SHA256SUMS
    )

    COPYFILE_DISABLE=1 tar -C "${stage}" -czf "${PWD}/dist/mintunn-linux-${name}.tar.gz" mintunn
    cleanup_stage
}

for target in "amd64 amd64 -" "arm64 arm64 -" "armv7 arm 7"; do
    read -r name goarch goarm <<< "${target}"
    [[ "${goarm}" == "-" ]] && goarm=""
    build_arch_bundle "${name}" "${goarch}" "${goarm}"
done

(
    cd dist
    sha256sum \
        mintunn-linux-amd64.tar.gz \
        mintunn-linux-arm64.tar.gz \
        mintunn-linux-armv7.tar.gz \
        install.sh > SHA256SUMS
)
cat dist/SHA256SUMS
