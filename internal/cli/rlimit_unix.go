//go:build unix

package cli

import (
	"log/slog"
	"syscall"
)

// limitCoreDumps sets RLIMIT_CORE to 0 so a crash cannot write vault keys to
// a core file (section 4.3). Failure is logged, not fatal.
func limitCoreDumps(log *slog.Logger) {
	if err := syscall.Setrlimit(syscall.RLIMIT_CORE, &syscall.Rlimit{Cur: 0, Max: 0}); err != nil {
		log.Debug("could not disable core dumps", "err", err)
	}
}
