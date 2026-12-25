// Package version holds the release version, overridable at build time with
// -ldflags "-X mintunn/pkg/version.Version=1.0.0".
package version

var Version = "1.0.0"

// Telegram is an optional project channel URL shown in the CLI and panel when non-empty.
const Telegram = ""
