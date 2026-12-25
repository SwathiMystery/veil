// Package version carries the build identity injected through ldflags:
//
//	-X github.com/SwathiMystery/veil/internal/version.Version=v1.2.3
//	-X github.com/SwathiMystery/veil/internal/version.Commit=abcdef0
package version

import "runtime"

// Version is the release tag or "dev" for an untagged build.
var Version = "dev"

// Commit is the short git commit the binary was built from, when known.
var Commit = ""

// String returns the version followed by the commit and Go runtime, for
// "veil version" and the /v1/auth/session payload.
func String() string {
	s := Version
	if Commit != "" {
		s += " (" + Commit + ")"
	}
	return s + " " + runtime.Version()
}
