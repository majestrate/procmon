// Package version holds the project semver.
// Version is the only copy of that number. cmd/version prints it.
// cmd/build uses it for the Debian package and the man page.
package version

// Version is the project semver, without a Debian revision.
const Version = "0.1.2"
