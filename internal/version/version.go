// Package version holds the project semver.
// Version is the only copy of that number. cmd/build uses it for the
// Debian package, the man page, and the binaries it compiles.
// Replace it for one build with -ldflags:
//
//	-X github.com/majestrate/procmon/internal/version.Version=<semver>
package version

// Version is the project semver. The default is the release version.
// CI sets a dev version such as 0.3.0-dev.g<git hash> with -ldflags -X.
var Version = "0.4.2"
