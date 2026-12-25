#!/usr/bin/env bash
# minTunn installer.
#
#   sudo bash -c "$(curl -sL https://raw.githubusercontent.com/Aminsadr854/minTunn/main/install.sh)"
#
# A trailing version also works with bash -c (where it becomes $0):
#   sudo bash -c "$(curl -sL https://raw.githubusercontent.com/Aminsadr854/minTunn/main/install.sh)" v2.2.0
# To install and immediately apply a setup link on a peer server:
#   sudo bash -c "$(curl -sL https://raw.githubusercontent.com/Aminsadr854/minTunn/main/install.sh)" -- --apply-link 'mintunn://...'
# Offline installation (no GitHub / internet access required):
#   sudo bash mintunn-offline/install.sh
#   sudo bash install.sh --offline mintunn-offline.zip
# Downloads the latest stable GitHub Release by default and verifies SHA256SUMS.
# Explicit arguments override MINTUNN_VERSION; source mode uses MINTUNN_LOCAL=1.
# When run from an extracted offline bundle, offline mode is enabled automatically.
set -euo pipefail

REPO="${MINTUNN_REPO:-Aminsadr854/minTunn}"
GO_VERSION="${MINTUNN_GO_VERSION:-}"
[[ "$REPO" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || { echo "invalid repository" >&2; exit 1; }

die() { echo -e "\033[1;31m✗ error:\033[0m $*" >&2; exit 1; }
if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    C_RST='\033[0m'; C_BOLD='\033[1m'; C_CYAN='\033[96m'; C_GREEN='\033[92m'; C_YELLOW='\033[93m'; C_GRAY='\033[90m'
else
    C_RST=''; C_BOLD=''; C_CYAN=''; C_GREEN=''; C_YELLOW=''; C_GRAY=''
fi
step() { printf '%b▸%b %b%s%b\n' "${C_CYAN}" "${C_RST}" "${C_BOLD}" "$*" "${C_RST}"; }
ok()   { printf '%b✓%b %s\n' "${C_GREEN}" "${C_RST}" "$*"; }
warn() { printf '%b!%b %s\n' "${C_YELLOW}" "${C_RST}" "$*" >&2; }

install_stage=preflight
failed_service=-
installer_exit() {
    local rc="$1" disk_version
    if ((rc != 0)); then
        disk_version="$(/usr/local/bin/mintunn version 2>/dev/null | awk '$1 == "mintunn" {print $2; exit}')" || disk_version=""
        printf 'MINTUNN_FAILURE %s %s %s\n' "$install_stage" "${disk_version:-unknown}" "$failed_service" >&2
    fi
    if [[ -n "${WORK:-}" ]]; then rm -rf -- "$WORK"; fi
}
WORK=""
trap 'installer_exit "$?"' EXIT

# bash -c SCRIPT VERSION puts VERSION in $0, whereas bash install.sh VERSION
# and bash -c SCRIPT -- VERSION put it in $1. Never treat a file path as a tag.
resolve_installer_version() {
    local launch_name="$1" source_path="$2"
    shift 2
    local positional=()
    APPLY_LINK="${MINTUNN_APPLY_LINK:-}"
    OFFLINE_PATH="${MINTUNN_OFFLINE:-}"
    if [[ -z "$source_path" && "$launch_name" == "--apply-link" ]]; then
        [[ "$#" -ge 1 && -n "$1" ]] || die "--apply-link requires a mintunn:// setup link"
        APPLY_LINK="$1"
        shift
    elif [[ -z "$source_path" && "$launch_name" == --apply-link=* ]]; then
        APPLY_LINK="${launch_name#--apply-link=}"
        [[ -n "$APPLY_LINK" ]] || die "--apply-link requires a mintunn:// setup link"
    elif [[ -z "$source_path" && "$launch_name" == "--offline" ]]; then
        [[ "$#" -ge 1 && -n "$1" ]] || die "--offline requires a bundle path (.zip, .tar.gz, or directory)"
        OFFLINE_PATH="$1"
        shift
    elif [[ -z "$source_path" && "$launch_name" == --offline=* ]]; then
        OFFLINE_PATH="${launch_name#--offline=}"
        [[ -n "$OFFLINE_PATH" ]] || die "--offline requires a bundle path (.zip, .tar.gz, or directory)"
    fi
    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            --apply-link)
                [[ "$#" -ge 2 && -n "$2" ]] || die "--apply-link requires a mintunn:// setup link"
                APPLY_LINK="$2"
                shift 2
                ;;
            --apply-link=*)
                APPLY_LINK="${1#--apply-link=}"
                [[ -n "$APPLY_LINK" ]] || die "--apply-link requires a mintunn:// setup link"
                shift
                ;;
            --offline)
                [[ "$#" -ge 2 && -n "$2" ]] || die "--offline requires a bundle path (.zip, .tar.gz, or directory)"
                OFFLINE_PATH="$2"
                shift 2
                ;;
            --offline=*)
                OFFLINE_PATH="${1#--offline=}"
                [[ -n "$OFFLINE_PATH" ]] || die "--offline requires a bundle path (.zip, .tar.gz, or directory)"
                shift
                ;;
            *)
                positional+=("$1")
                shift
                ;;
        esac
    done
    [[ "${#positional[@]}" -le 1 ]] || die "expected at most one version argument"
    VERSION="${MINTUNN_VERSION:-latest}"
    if [[ "${#positional[@]}" -eq 1 ]]; then
        VERSION="${positional[0]}"
    elif [[ -z "$source_path" && ( "$launch_name" == latest || "$launch_name" =~ ^v?[0-9] ) ]]; then
        VERSION="$launch_name"
    fi
    [[ "$VERSION" == latest || "$VERSION" =~ ^v?[0-9][A-Za-z0-9_.-]*$ ]] || die "invalid version"
    if [[ "$VERSION" != latest && "$VERSION" != v* ]]; then
        VERSION="v${VERSION}"
    fi
    if [[ "$APPLY_LINK" == "-" ]]; then
        IFS= read -r APPLY_LINK || APPLY_LINK=""
        APPLY_LINK="${APPLY_LINK%$'\r'}"
        APPLY_LINK="${APPLY_LINK#"${APPLY_LINK%%[![:space:]]*}"}"
        APPLY_LINK="${APPLY_LINK%"${APPLY_LINK##*[![:space:]]}"}"
        [[ -n "$APPLY_LINK" ]] || die "--apply-link - received an empty setup link on stdin"
    fi
    if [[ -n "$APPLY_LINK" ]]; then
        [[ "${#APPLY_LINK}" -le 8192 && "$APPLY_LINK" =~ ^mintunn://[A-Za-z0-9_-]+$ ]] || die "invalid setup link"
    fi
}
resolve_installer_version "$0" "${BASH_SOURCE[0]:-}" "$@"

[[ "${EUID:-$(id -u)}" -eq 0 ]] || die "run as root: sudo bash -c \"\$(curl -sL https://raw.githubusercontent.com/${REPO}/main/install.sh)\""
command -v systemctl >/dev/null 2>&1 || die "systemd is required"

# ARCH names the release assets; GO_TARGET is for building from source, where
# Go calls 32-bit ARM GOARCH=arm.
GO_TARGET=()
case "$(uname -m)" in
    x86_64|amd64)  ARCH="amd64" ;;
    aarch64|arm64) ARCH="arm64" ;;
    armv7l|armv7|armv8l|armhf) ARCH="armv7"; GO_TARGET=(GOARCH=arm GOARM=7) ;;
    *) die "unsupported architecture $(uname -m) (amd64, arm64 and armv7 only)" ;;
esac

# Auto-detect an extracted offline bundle when install.sh is launched directly from it.
script="${BASH_SOURCE[0]:-}"
OFFLINE_SRC="${OFFLINE_PATH:-}"
if [[ -z "${OFFLINE_SRC}" && "${MINTUNN_LOCAL:-0}" != "1" && -n "${script}" && -f "${script}" ]]; then
    script_dir="$(cd "$(dirname "${script}")" && pwd)"
    if [[ -f "${script_dir}/SHA256SUMS" && -f "${script_dir}/mintunn-linux-${ARCH}" && -f "${script_dir}/mintunn-engine-linux-${ARCH}" && -f "${script_dir}/mintunn-kernel.sh" ]]; then
        OFFLINE_SRC="${script_dir}"
    fi
fi

# Serialize package installation and binary/unit replacement across invocations.
if command -v flock >/dev/null 2>&1; then
    exec 9>/run/mintunn-install.lock
    flock -w 120 9 || die "another installation is running"
elif [[ -z "${OFFLINE_SRC}" ]]; then
    die "install util-linux (flock) first"
fi

if [[ -n "${OFFLINE_SRC}" ]]; then
    command -v sha256sum >/dev/null 2>&1 || command -v shasum >/dev/null 2>&1 || command -v openssl >/dev/null 2>&1 \
        || die "sha256sum, shasum, or openssl is required to verify the offline bundle"
    command -v ip >/dev/null 2>&1 || warn "iproute2 (ip) is not installed — Layer-4 tunnels work; install iproute2 for Layer-3/L2 tunnels"
    command -v iptables >/dev/null 2>&1 || warn "iptables is not installed — Layer-4 tunnels work; install iptables for L3 NAT/port-forwarding"
else
    missing=()
    command -v ip >/dev/null 2>&1        || missing+=(iproute2)
    command -v iptables >/dev/null 2>&1  || missing+=(iptables)
    command -v curl >/dev/null 2>&1      || missing+=(curl)
    command -v sha256sum >/dev/null 2>&1 || missing+=(coreutils)
    if [[ "${MINTUNN_LOCAL:-0}" == "1" ]] && ! command -v go >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1; then
        missing+=(python3)
    fi
    if [[ "${#missing[@]}" -gt 0 ]]; then
        command -v apt-get >/dev/null 2>&1 || die "please install: ${missing[*]}"
        echo "Installing ${missing[*]}..."
        apt-get update -qq && apt-get install -y -qq "${missing[@]}"
    fi
fi

ASSETS=(
    "mintunn-linux-${ARCH}"
    "mintunn-engine-linux-${ARCH}"
    "mintunn-kernel.sh"
    "mintunn@.service"
    "mintunn-engine@.service"
    "mintunn-panel.service"
    "mintunn-agent.service"
)

# fetch_release downloads the release archive (or legacy loose assets) and SHA256SUMS
# into WORK and stops before installing anything if a file is missing from SHA256SUMS
# or its hash differs.
fetch_release() {
    local base a line expected actual archive=""
    local gh_token="${MINTUNN_TOKEN:-${GITHUB_TOKEN:-}}"
    local curl_auth=()
    if [[ -n "$gh_token" ]]; then
        curl_auth=(-H "Authorization: Bearer ${gh_token}")
    fi
    if [[ "${VERSION}" == "latest" ]]; then
        # GitHub /releases/latest excludes draft and pre-release entries.
        # Resolve it once so every asset belongs to the same stable tag.
        local resolved
        resolved="$(curl -fsSL --retry 3 --connect-timeout 15 --max-time 60 ${curl_auth[@]+"${curl_auth[@]}"} -o /dev/null -w '%{url_effective}' "https://github.com/${REPO}/releases/latest")"
        VERSION="${resolved##*/}"
        [[ "$VERSION" =~ ^v[0-9][A-Za-z0-9_.-]*$ ]] || die "cannot resolve release tag"
        base="https://github.com/${REPO}/releases/download/${VERSION}"
    else
        [[ "${VERSION}" == v* ]] || VERSION="v${VERSION}"
        base="https://github.com/${REPO}/releases/download/${VERSION}"
    fi
    echo "Downloading minTunn (${VERSION}) from github.com/${REPO}..."
    curl -fsSL --retry 3 --connect-timeout 15 --max-time 300 ${curl_auth[@]+"${curl_auth[@]}"} "${base}/SHA256SUMS" -o "${WORK}/SHA256SUMS" \
        || die "download failed: ${base}/SHA256SUMS"

    if [[ -n "${ARCH:-}" ]]; then
        local cand_archive="mintunn-linux-${ARCH}.tar.gz"
        if awk -v name="$cand_archive" '$2 == name { found = 1 } END { exit !found }' "${WORK}/SHA256SUMS"; then
            archive="$cand_archive"
        fi
    fi

    if [[ -n "$archive" ]]; then
        curl -fsSL --retry 3 --connect-timeout 15 --max-time 300 ${curl_auth[@]+"${curl_auth[@]}"} "${base}/${archive}" -o "${WORK}/${archive}" \
            || die "download failed: ${base}/${archive}"
        echo "Verifying SHA-256..."
        line="$(awk -v name="$archive" '$2 == name && length($1) == 64 && $1 !~ /[^0-9a-fA-F]/ {print}' "${WORK}/SHA256SUMS")"
        [[ "$(printf '%s\n' "$line" | wc -l)" -eq 1 ]] || die "duplicate checksum for ${archive}"
        [[ -n "${line}" ]] || die "${archive} is not listed in SHA256SUMS. Nothing was installed."
        expected="${line%% *}"
        if command -v sha256sum >/dev/null 2>&1; then
            actual="$(sha256sum "${WORK}/${archive}" | awk '{print $1}' | tr 'A-F' 'a-f')"
        elif command -v shasum >/dev/null 2>&1; then
            actual="$(shasum -a 256 "${WORK}/${archive}" | awk '{print $1}' | tr 'A-F' 'a-f')"
        elif command -v openssl >/dev/null 2>&1; then
            actual="$(openssl dgst -sha256 "${WORK}/${archive}" | awk '{print $NF}' | tr 'A-F' 'a-f')"
        else
            die "no SHA-256 tool available"
        fi
        [[ -n "$actual" && "$actual" == "$(printf '%s' "$expected" | tr 'A-F' 'a-f')" ]] \
            || die "checksum mismatch for ${archive}: the download is corrupt or was modified. Nothing was installed."
        use_offline "${WORK}/${archive}"
        return 0
    fi

    if awk '$2 == "mintunn-proxy.service" { found = 1 } END { exit !found }' "${WORK}/SHA256SUMS"; then
        ASSETS+=(mintunn-proxy.service)
    fi
    for a in "${ASSETS[@]}"; do
        curl -fsSL --retry 3 --connect-timeout 15 --max-time 300 ${curl_auth[@]+"${curl_auth[@]}"} "${base}/${a}" -o "${WORK}/${a}" \
            || die "download failed: ${base}/${a}"
    done

    echo "Verifying SHA-256..."
    for a in "${ASSETS[@]}"; do
        line="$(awk -v name="$a" '$2 == name && length($1) == 64 && $1 !~ /[^0-9a-fA-F]/ {print}' "${WORK}/SHA256SUMS")"
        [[ "$(printf '%s\n' "$line" | wc -l)" -eq 1 ]] || die "duplicate checksum for ${a}"
        [[ -n "${line}" ]] || die "${a} is not listed in SHA256SUMS. Nothing was installed."
        expected="${line%% *}"
        if command -v sha256sum >/dev/null 2>&1; then
            actual="$(sha256sum "${WORK}/${a}" | awk '{print $1}' | tr 'A-F' 'a-f')"
        elif command -v shasum >/dev/null 2>&1; then
            actual="$(shasum -a 256 "${WORK}/${a}" | awk '{print $1}' | tr 'A-F' 'a-f')"
        elif command -v openssl >/dev/null 2>&1; then
            actual="$(openssl dgst -sha256 "${WORK}/${a}" | awk '{print $NF}' | tr 'A-F' 'a-f')"
        else
            die "no SHA-256 tool available"
        fi
        [[ -n "$actual" && "$actual" == "$(printf '%s' "$expected" | tr 'A-F' 'a-f')" ]] \
            || die "checksum mismatch for ${a}: the download is corrupt or was modified. Nothing was installed."
    done
    echo "All ${#ASSETS[@]} files verified."
}

# Go publishes archive hashes in its download JSON, not per-archive .sha256 files.
bootstrap_go() {
    local metadata_url='https://go.dev/dl/?mode=json' selection archive digest dl_arch="$ARCH"
    # Go ships one 32-bit ARM archive, for armv6l, which runs on armv7.
    [[ "$ARCH" == "armv7" ]] && dl_arch="armv6l"
    if [[ -n "$GO_VERSION" ]]; then
        [[ "$GO_VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || die "invalid Go version"
        metadata_url+='&include=all'
    fi
    curl -fsSL --retry 3 --connect-timeout 15 --max-time 120 "$metadata_url" -o "${WORK}/go-releases.json"
    selection="$(python3 - "${WORK}/go-releases.json" "$GO_VERSION" "$dl_arch" <<'PYTHON'
import json
import re
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as stream:
        releases = json.load(stream)
    requested, arch = sys.argv[2:]
    for release in releases:
        version = release["version"]
        if requested:
            if version != "go" + requested:
                continue
        elif not release.get("stable"):
            continue
        if not re.fullmatch(r"go[0-9]+\.[0-9]+\.[0-9]+", version):
            continue
        filename = f"{version}.linux-{arch}.tar.gz"
        for asset in release["files"]:
            if asset.get("filename") != filename or asset.get("kind") != "archive":
                continue
            digest = asset.get("sha256", "")
            if not re.fullmatch(r"[0-9a-f]{64}", digest):
                raise ValueError("invalid Go SHA-256 in download metadata")
            print(version[2:], digest)
            sys.exit(0)
    raise ValueError("requested Linux Go archive not found in download metadata")
except (OSError, ValueError, TypeError, KeyError) as error:
    print(f"Go download metadata: {error}", file=sys.stderr)
    sys.exit(1)
PYTHON
)" || die "cannot select a verified Go archive"
    read -r GO_VERSION digest <<< "$selection"
    archive="go${GO_VERSION}.linux-${dl_arch}.tar.gz"
    echo "Go not found; downloading Go ${GO_VERSION}..."
    curl -fsSL --retry 3 --connect-timeout 15 --max-time 300 "https://go.dev/dl/${archive}" -o "${WORK}/go.tgz"
    local go_actual=""
    if command -v sha256sum >/dev/null 2>&1; then
        go_actual="$(sha256sum "${WORK}/go.tgz" | awk '{print $1}' | tr 'A-F' 'a-f')"
    elif command -v shasum >/dev/null 2>&1; then
        go_actual="$(shasum -a 256 "${WORK}/go.tgz" | awk '{print $1}' | tr 'A-F' 'a-f')"
    else
        go_actual="$(openssl dgst -sha256 "${WORK}/go.tgz" | awk '{print $NF}' | tr 'A-F' 'a-f')"
    fi
    [[ -n "$go_actual" && "$go_actual" == "$(printf '%s' "$digest" | tr 'A-F' 'a-f')" ]] || die "Go checksum mismatch"
    tar -C "$WORK" -xzf "${WORK}/go.tgz"
    export PATH="${WORK}/go/bin:${PATH}"
}

# use_checkout lays out a local source tree like a release, building binaries if needed.
use_checkout() {
    local src="$1"
    echo "Installing from ${src}..."
    if ! command -v go >/dev/null 2>&1; then
        bootstrap_go
    fi
    echo "Building from source..."
    (cd "${src}" && mkdir -p bin \
        && env CGO_ENABLED=0 ${GO_TARGET[@]+"${GO_TARGET[@]}"} go build -trimpath -ldflags="-s -w" -o "bin/mintunn-linux-${ARCH}" ./cmd/mintunn \
        && env CGO_ENABLED=0 ${GO_TARGET[@]+"${GO_TARGET[@]}"} go build -trimpath -ldflags="-s -w" -o "bin/mintunn-engine-linux-${ARCH}" ./cmd/mintunn-engine)
    cp "${src}/bin/mintunn-linux-${ARCH}" "${src}/bin/mintunn-engine-linux-${ARCH}" "${src}/scripts/mintunn-kernel.sh" "${src}"/systemd/*.service "${WORK}/"
    if [[ -f "${src}/pkg/localproxy/mintunn-proxy.service" ]]; then
        cp "${src}/pkg/localproxy/mintunn-proxy.service" "${WORK}/"
    fi
}

verify_sha256_file() {
    local expected="$1" file="$2" actual=""
    if command -v sha256sum >/dev/null 2>&1; then
        actual="$(sha256sum "$file" | awk '{print $1}')"
    elif command -v shasum >/dev/null 2>&1; then
        actual="$(shasum -a 256 "$file" | awk '{print $1}')"
    elif command -v openssl >/dev/null 2>&1; then
        actual="$(openssl dgst -sha256 "$file" | awk '{print $NF}')"
    else
        die "no SHA-256 tool available (sha256sum, shasum, or openssl)"
    fi
    actual="$(printf '%s' "$actual" | tr 'A-F' 'a-f')"
    expected="$(printf '%s' "$expected" | tr 'A-F' 'a-f')"
    [[ -n "$actual" && "$actual" == "$expected" ]]
}

validate_zip_archive() {
    local src="$1"
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$src" <<'PYTHON' || die "unsafe entry in zip archive: ${src}"
import stat
import sys
import zipfile

with zipfile.ZipFile(sys.argv[1], "r") as zf:
    for info in zf.infolist():
        name = info.filename
        if not name or name.startswith("/") or "\\" in name:
            sys.exit(1)
        parts = name.split("/")
        if any(p == ".." for p in parts):
            sys.exit(1)
        mode = (info.external_attr >> 16) & 0xFFFF
        ftype = stat.S_IFMT(mode)
        if ftype != 0 and ftype not in (stat.S_IFREG, stat.S_IFDIR):
            sys.exit(1)
PYTHON
    elif command -v unzip >/dev/null 2>&1; then
        local entry mode
        while IFS= read -r entry; do
            [[ -z "$entry" ]] && continue
            if [[ "$entry" == /* || "$entry" == *\\* || "$entry" == ".." || "$entry" == ../* || "$entry" == */.. || "$entry" == */../* ]]; then
                die "unsafe path in zip archive: ${entry}"
            fi
        done < <(unzip -Z -1 "$src" || die "failed to inspect ${src}")
        while IFS= read -r mode _; do
            case "$mode" in
                l*|b*|c*|p*) die "unsafe file type in zip archive: ${src}" ;;
            esac
        done < <(unzip -Z -l "$src" 2>/dev/null || true)
    elif command -v bsdtar >/dev/null 2>&1; then
        local line mode path
        while IFS= read -r line; do
            [[ -z "$line" ]] && continue
            mode="${line%% *}"
            case "$mode" in
                -*|d*) ;;
                *) die "unsafe file type in zip archive: ${src}" ;;
            esac
            path="${line##* }"
            if [[ "$path" == /* || "$path" == *\\* || "$path" == ".." || "$path" == ../* || "$path" == */.. || "$path" == */../* ]]; then
                die "unsafe path in zip archive: ${path}"
            fi
        done < <(bsdtar -tvf "$src" || die "failed to inspect ${src}")
    else
        die "python3, unzip, or bsdtar is required to safely validate zip archives"
    fi
}

validate_tar_archive() {
    local src="$1"
    if command -v python3 >/dev/null 2>&1; then
        python3 - "$src" <<'PYTHON' || die "unsafe entry in tar archive: ${src}"
import sys
import tarfile

with tarfile.open(sys.argv[1], "r:*") as tf:
    for member in tf.getmembers():
        name = member.name
        if not name or name.startswith("/") or "\\" in name:
            sys.exit(1)
        if any(p == ".." for p in name.split("/")):
            sys.exit(1)
        if not (member.isfile() or member.isdir()):
            sys.exit(1)
PYTHON
    else
        local flag="-tvf" line mode path
        case "$src" in
            *.gz|*.tgz|*.GZ|*.TGZ) flag="-tzvf" ;;
        esac
        while IFS= read -r line; do
            [[ -z "$line" ]] && continue
            mode="${line%% *}"
            case "$mode" in
                -*|d*) ;;
                *) die "unsafe file type in tar archive: ${src}" ;;
            esac
        done < <(tar "${flag}" "$src" || die "failed to inspect ${src}")
        local lflag="-tf"
        case "$src" in
            *.gz|*.tgz|*.GZ|*.TGZ) lflag="-tzf" ;;
        esac
        while IFS= read -r path; do
            [[ -z "$path" ]] && continue
            if [[ "$path" == /* || "$path" == *\\* || "$path" == ".." || "$path" == ../* || "$path" == */.. || "$path" == */../* ]]; then
                die "unsafe path in tar archive: ${path}"
            fi
        done < <(tar "${lflag}" "$src" || die "failed to inspect ${src}")
    fi
}

# use_offline installs verified release assets from a local directory, .zip, or .tar.gz
# without making any network or package-manager calls.
use_offline() {
    local src="$1" bundle_dir="" extract_dir a line expected
    if [[ -d "$src" ]]; then
        if [[ -f "${src}/SHA256SUMS" ]]; then
            bundle_dir="$src"
        elif [[ -f "${src}/mintunn/SHA256SUMS" ]]; then
            bundle_dir="${src}/mintunn"
        elif [[ -f "${src}/mintunn-offline/SHA256SUMS" ]]; then
            bundle_dir="${src}/mintunn-offline"
        else
            die "invalid offline directory: SHA256SUMS not found in ${src}"
        fi
    elif [[ -f "$src" ]]; then
        extract_dir="${WORK}/offline-extract"
        mkdir -p "${extract_dir}"
        step "Extracting offline bundle (${src})..."
        case "$src" in
            *.zip|*.ZIP)
                validate_zip_archive "$src"
                if command -v unzip >/dev/null 2>&1; then
                    unzip -qo "$src" -d "${extract_dir}" || die "failed to extract ${src}"
                elif command -v python3 >/dev/null 2>&1; then
                    python3 -m zipfile -e "$src" "${extract_dir}" || die "failed to extract ${src}"
                elif command -v bsdtar >/dev/null 2>&1; then
                    bsdtar -xf "$src" -C "${extract_dir}" || die "failed to extract ${src}"
                else
                    die "no zip extractor found (install unzip or python3, or use mintunn-offline.tar.gz)"
                fi
                ;;
            *.tar.gz|*.tgz|*.TAR.GZ|*.TGZ)
                validate_tar_archive "$src"
                tar --no-same-owner -xzf "$src" -C "${extract_dir}" || die "failed to extract ${src}"
                ;;
            *.tar|*.TAR)
                validate_tar_archive "$src"
                tar --no-same-owner -xf "$src" -C "${extract_dir}" || die "failed to extract ${src}"
                ;;
            *)
                die "unsupported offline archive: ${src} (expected .zip, .tar.gz, or directory)"
                ;;
        esac
        if [[ -f "${extract_dir}/SHA256SUMS" ]]; then
            bundle_dir="${extract_dir}"
        elif [[ -f "${extract_dir}/mintunn/SHA256SUMS" ]]; then
            bundle_dir="${extract_dir}/mintunn"
        elif [[ -f "${extract_dir}/mintunn-offline/SHA256SUMS" ]]; then
            bundle_dir="${extract_dir}/mintunn-offline"
        else
            local cand
            for cand in "${extract_dir}"/*; do
                if [[ -d "$cand" && -f "${cand}/SHA256SUMS" ]]; then
                    bundle_dir="$cand"
                    break
                fi
            done
        fi
        [[ -n "${bundle_dir}" ]] || die "invalid offline archive: SHA256SUMS not found inside ${src}"
    else
        die "offline bundle not found: ${src}"
    fi

    step "Installing minTunn offline (linux/${ARCH})..."
    tr -d '\r' < "${bundle_dir}/SHA256SUMS" > "${WORK}/SHA256SUMS"
    if [[ -f "${bundle_dir}/mintunn-proxy.service" ]] ||
        awk '$2 == "mintunn-proxy.service" { found = 1 } END { exit !found }' "${WORK}/SHA256SUMS"; then
        ASSETS+=(mintunn-proxy.service)
    fi
    for a in "${ASSETS[@]}"; do
        [[ -f "${bundle_dir}/${a}" ]] || die "missing ${a} in bundle (this server is linux/${ARCH}; use mintunn-linux-${ARCH}.tar.gz)"
        cp "${bundle_dir}/${a}" "${WORK}/${a}"
    done

    install_stage=verify-assets
    step "Verifying SHA-256..."
    for a in "${ASSETS[@]}"; do
        line="$(awk -v name="$a" '$2 == name && length($1) == 64 && $1 !~ /[^0-9a-fA-F]/ {print}' "${WORK}/SHA256SUMS")"
        [[ -n "${line}" ]] || die "${a} is not listed in SHA256SUMS. Nothing was installed."
        [[ "$(printf '%s\n' "$line" | wc -l)" -eq 1 ]] || die "duplicate checksum for ${a}"
        expected="${line%% *}"
        verify_sha256_file "${expected}" "${WORK}/${a}" \
            || die "checksum mismatch for ${a}: the offline bundle is corrupt or was modified. Nothing was installed."
    done
    ok "Offline bundle verified (${#ASSETS[@]} files for linux/${ARCH})."
}

WORK="$(mktemp -d)"
install_stage=prepare-assets

if [[ -n "${OFFLINE_SRC:-}" ]]; then
    use_offline "${OFFLINE_SRC}"
elif [[ "${MINTUNN_LOCAL:-0}" == "1" && -n "${script}" && -f "${script}" && -f "$(dirname "${script}")/scripts/mintunn-kernel.sh" ]]; then
    use_checkout "$(cd "$(dirname "${script}")" && pwd)"
else
    fetch_release
fi

install_stage=install-files
# Rename on the same filesystem: running executables remain intact until restart.
atomic_binary() {
    local staged
    staged="$(mktemp "$(dirname "$2")/.mintunn-install.XXXXXX")"
    if ! install -m "${3:-0755}" "$1" "$staged" || ! mv -f "$staged" "$2"; then
        rm -f "$staged"
        die "cannot install $2"
    fi
}
atomic_binary "${WORK}/mintunn-linux-${ARCH}" /usr/local/bin/mintunn
atomic_binary "${WORK}/mintunn-engine-linux-${ARCH}" /usr/local/bin/mintunn-engine
ln -sf /usr/local/bin/mintunn /usr/local/bin/min-tunn
install -d -m 0755 /usr/local/lib/mintunn
sed 's/\r$//' "${WORK}/mintunn-kernel.sh" > "${WORK}/kernel-normalized"
atomic_binary "${WORK}/kernel-normalized" /usr/local/lib/mintunn/mintunn-kernel
units=(mintunn@.service mintunn-engine@.service mintunn-panel.service mintunn-agent.service)
if [[ -f "${WORK}/mintunn-proxy.service" ]]; then
    units+=(mintunn-proxy.service)
fi
for unit in "${units[@]}"; do
    sed 's/\r$//' "${WORK}/${unit}" > "${WORK}/unit-normalized"
    atomic_binary "${WORK}/unit-normalized" "/etc/systemd/system/${unit}" 0644
done
install -d -m 0700 /etc/mintunn /etc/mintunn/tunnels
if command -v restorecon >/dev/null 2>&1; then
    restorecon -RF /usr/local/bin/mintunn /usr/local/bin/mintunn-engine /usr/local/bin/min-tunn /usr/local/lib/mintunn /etc/systemd/system/mintunn*.service 2>/dev/null || true
fi
install_stage=reload-systemd
systemctl daemon-reload

# Pick up the new engine and panel binaries on update.
install_stage=list-engines
engines="$(systemctl list-units --all --type=service --plain --no-legend 'mintunn-engine@*.service')"
install_stage=restart-service
while read -r engine _; do
    [[ "$engine" == mintunn-engine@*.service ]] || continue
    failed_service="$engine"
    systemctl try-restart "$engine" || die "files installed, but engine restart failed; inspect journalctl -u $engine"
done <<< "$engines"
failed_service=mintunn-panel.service
systemctl try-restart "$failed_service" || die "files installed, but panel restart failed; inspect journalctl -u $failed_service"
if [[ -f /etc/systemd/system/mintunn-proxy.service ]]; then
    failed_service=mintunn-proxy.service
    systemctl try-restart "$failed_service" || die "files installed, but proxy restart failed; inspect journalctl -u $failed_service"
fi
failed_service=mintunn-agent.service
install_stage=enable-service
systemctl enable "$failed_service" >/dev/null 2>&1 || die "cannot enable $failed_service"
install_stage=restart-service
systemctl restart "$failed_service" || die "files installed, but agent did not start; inspect journalctl -u $failed_service"
failed_service=-
install_stage=read-version

echo
INSTALLED_VER="$(/usr/local/bin/mintunn version | awk '$1 == "mintunn" {print $2; exit}')"
ok "minTunn ${INSTALLED_VER} installed."

apply_setup_link() {
    [[ -n "${APPLY_LINK:-}" ]] || return 0
    step "Connecting tunnel from setup link..."
    /usr/local/bin/mintunn apply-link "$APPLY_LINK" || die "minTunn installed, but applying the setup link failed"
}
install_stage=apply-setup-link
apply_setup_link

if [[ -z "${APPLY_LINK:-}" ]]; then
    printf '%bRun:%b sudo mintunn\n' "${C_GRAY}" "${C_RST}"
fi

# Only open the interactive menu in a terminal. Never leave the installation lock
# or temporary release files attached to the menu's long-running process.
launch_menu() {
    [[ -z "${APPLY_LINK:-}" && "${MINTUNN_NO_MENU:-0}" != 1 && -t 0 && -t 1 ]] || return 0
    if command -v flock >/dev/null 2>&1; then
        flock -u 9 2>/dev/null || true
    fi
    exec 9>&- 2>/dev/null || true
    rm -rf -- "$WORK"
    trap - EXIT
    exec /usr/local/bin/mintunn
}
launch_menu
