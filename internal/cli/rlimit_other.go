//go:build !unix

package cli

import "log/slog"

// limitCoreDumps is a no-op where RLIMIT_CORE does not exist.
func limitCoreDumps(log *slog.Logger) {}
