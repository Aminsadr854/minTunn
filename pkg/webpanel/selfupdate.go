package webpanel

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"

	"mintunn/pkg/version"
)

// One-click update: the panel starts the installer in a transient systemd unit
// of its own, so the installer survives the restart of the panel it replaces,
// and the panel reads its log back while it runs.

const (
	defaultGitHubRepo = "Aminsadr854/minTunn"
	updateUnit        = "mintunn-update"
	// The last line the update writes: updateOK and the new version, or
	// updateFailed.
	updateOK          = "== updated:"
	updateFailed      = "== update failed"
	updateLogMaxBytes = 16 << 10
)

// updateLog is where the installer's output goes; a variable for tests.
var updateLog = "/var/log/mintunn-update.log"

var repoSlug = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)

func validRepoSlug(slug string) bool {
	if !repoSlug.MatchString(slug) {
		return false
	}
	owner, name, ok := strings.Cut(slug, "/")
	if !ok || owner == "" || name == "" {
		return false
	}
	for _, seg := range []string{owner, name} {
		if seg == "." || seg == ".." || strings.Contains(seg, "..") {
			return false
		}
	}
	return true
}

func parseRepoSlug(raw string) (string, bool) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return defaultGitHubRepo, true
	}
	s = strings.TrimPrefix(s, "https://github.com/")
	s = strings.TrimPrefix(s, "http://github.com/")
	s = strings.TrimPrefix(s, "github.com/")
	s = strings.TrimRight(s, "/")
	s = strings.TrimSuffix(s, ".git")
	if !validRepoSlug(s) {
		return "", false
	}
	return s, true
}

// updateScript resolves the latest GitHub release tag for slug, downloads
// install.sh and SHA256SUMS from that pinned release, verifies install.sh's
// SHA-256 checksum before executing it, and writes everything to updateLog.
func updateScript(slug string) string {
	latestEndpoint := "https://github.com/" + slug + "/releases/latest"
	tagPrefix := "https://github.com/" + slug + "/releases/tag/"
	downloadBase := "https://github.com/" + slug + "/releases/download/"
	return fmt.Sprintf(`exec >%q 2>&1
echo "Updating minTunn %s from %s"
d=
stage=prepare-installer
finish_update() {
  rc=$?
  if test -n "$d"; then rm -rf -- "$d"; fi
  if test "$rc" -ne 0; then
    if ! grep -q "^MINTUNN_FAILURE " %q; then
      disk=$(/usr/local/bin/mintunn version 2>/dev/null | awk '$1 == "mintunn" {print $2; exit}')
      echo "MINTUNN_FAILURE $stage ${disk:-unknown} -"
    fi
    echo "%s (exit $rc)"
  fi
}
trap finish_update EXIT
d=$(mktemp -d "${TMPDIR:-/tmp}/mintunn-update.XXXXXX") || exit $?
stage=resolve-release
latest_url=$(curl -fsSL --proto =https --tlsv1.2 --connect-timeout 15 --max-time 60 --retry 2 -o /dev/null -w '%%{url_effective}' %q) || exit $?
case "$latest_url" in
  %q*)
    tag=${latest_url#%q}
    tag=${tag%%\?*}
    tag=${tag%%#*}
    tag=${tag%%/}
    ;;
  *)
    echo "could not resolve latest release tag from $latest_url"
    exit 1
    ;;
esac
if ! printf '%%s' "$tag" | grep -Eq '^[A-Za-z0-9._+-]+$' || test "$tag" = "." || test "$tag" = ".." || printf '%%s' "$tag" | grep -q '\.\.'; then
  echo "invalid release tag: $tag"
  exit 1
fi
stage=download-installer
base="%s$tag"
if curl -fsSL --proto =https --tlsv1.2 --connect-timeout 15 --max-time 60 --retry 2 "$base/install.sh" -o "$d/install.sh" \
  && curl -fsSL --proto =https --tlsv1.2 --connect-timeout 15 --max-time 60 --retry 2 "$base/SHA256SUMS" -o "$d/SHA256SUMS" \
  && test -s "$d/install.sh" && test -s "$d/SHA256SUMS"; then
  stage=verify-installer
  expected=$(tr -d '\r' < "$d/SHA256SUMS" | awk '$2 == "install.sh" && length($1) == 64 && $1 !~ /[^0-9a-fA-F]/ {print tolower($1); exit}')
  if test -z "$expected"; then
    echo "install.sh is missing from SHA256SUMS"
    exit 1
  fi
  if command -v sha256sum >/dev/null 2>&1; then
    actual=$(sha256sum "$d/install.sh" | awk '{print tolower($1)}')
  elif command -v shasum >/dev/null 2>&1; then
    actual=$(shasum -a 256 "$d/install.sh" | awk '{print tolower($1)}')
  else
    echo "sha256sum or shasum is required to verify install.sh"
    exit 1
  fi
  if test "$actual" != "$expected"; then
    echo "install.sh SHA-256 verification failed"
    exit 1
  fi
  stage=run-installer
  if MINTUNN_REPO=%q MINTUNN_VERSION="$tag" MINTUNN_NO_MENU=1 bash "$d/install.sh"; then
    echo "%s $(/usr/local/bin/mintunn version 2>/dev/null | awk '$1 == "mintunn" {print $2; exit}')"
    exit 0
  else rc=$?; fi
else rc=$?; fi
exit "$rc"
`, updateLog, version.Version, slug, updateLog, updateFailed, latestEndpoint, tagPrefix, tagPrefix, downloadBase, slug, updateOK)
}

// updateRunning reports whether the update unit is still at work.
var updateRunning = func() bool {
	out, _ := exec.Command("systemctl", "is-active", updateUnit+".service").Output()
	s := strings.TrimSpace(string(out))
	return s == "active" || s == "activating"
}

// startUpdate launches the update unit. --collect drops the unit once it
// ends, so the next update can reuse the name; the result stays in the log.
var startUpdate = func(slug string) error {
	_ = exec.Command("systemctl", "reset-failed", updateUnit+".service").Run()
	cmd := exec.Command("systemd-run", "--unit="+updateUnit, "--collect", "--quiet",
		"--property=Type=oneshot", "--property=TimeoutStartSec=15min", "/bin/bash", "-c", updateScript(slug))
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("systemd-run: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

type selfUpdateStatus struct {
	Running       bool   `json:"running"`
	Done          bool   `json:"done"`
	OK            bool   `json:"ok"`
	Log           string `json:"log"`
	Stage         string `json:"stage,omitempty"`
	DiskVersion   string `json:"disk_version,omitempty"`
	FailedService string `json:"failed_service,omitempty"`
}

func readFileTail(path string, maxBytes int64) []byte {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || info.Size() <= 0 {
		return nil
	}
	offset := info.Size() - maxBytes
	if offset < 0 {
		offset = 0
	}
	if offset > 0 {
		if _, err := f.Seek(offset, io.SeekStart); err != nil {
			return nil
		}
	}
	b, err := io.ReadAll(io.LimitReader(f, maxBytes))
	if err != nil {
		return nil
	}
	return b
}

// readUpdateStatus is the state of the last update, from its unit and log.
func readUpdateStatus() selfUpdateStatus {
	b := readFileTail(updateLog, updateLogMaxBytes)
	st := selfUpdateStatus{Running: updateRunning(), Log: string(b)}
	if !st.Running {
		last := string(bytes.TrimSpace(b))
		if i := strings.LastIndexByte(last, '\n'); i >= 0 {
			last = last[i+1:]
		}
		st.OK = strings.HasPrefix(last, updateOK)
		st.Done = st.OK || strings.HasPrefix(last, updateFailed)
		if st.Done && !st.OK {
			for _, line := range strings.Split(st.Log, "\n") {
				f := strings.Fields(line)
				if len(f) == 4 && f[0] == "MINTUNN_FAILURE" {
					st.Stage, st.DiskVersion = f[1], f[2]
					if f[3] != "-" {
						st.FailedService = f[3]
					}
				}
			}
		}
	}
	return st
}

func (s *Server) handleSelfUpdate(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		writeJSON(w, http.StatusOK, readUpdateStatus())
		return
	}
	rawRepo := ""
	if st, err := s.store(); err == nil {
		rawRepo = st.GitHubRepo
	}
	slug, ok := parseRepoSlug(rawRepo)
	if !ok {
		writeError(w, http.StatusBadRequest, errors.New("the GitHub repository in the settings is not owner/name"))
		return
	}
	s.updateMu.Lock()
	defer s.updateMu.Unlock()
	if updateRunning() {
		writeJSON(w, http.StatusConflict, map[string]string{"error": "an update is already running"})
		return
	}
	_ = os.WriteFile(updateLog, nil, 0o600)
	if err := startUpdate(slug); err != nil {
		writeError(w, http.StatusInternalServerError, err)
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"started": true, "from": version.Version})
}
