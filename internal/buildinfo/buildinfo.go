// Package buildinfo exposes compile-time metadata shared across the server.
package buildinfo

// The following variables are overridden via ldflags during release builds.
// Defaults cover local development builds.
var (
	// Version is the semantic version or git describe output of the binary.
	Version = "v7.2.50"

	// Commit is the git commit SHA baked into the binary.
	Commit = "7d9db7b29fe6"

	// BuildDate records when the binary was built in UTC.
	BuildDate = "2026-07-05T07:31:47Z"
)
