#+build !windows
package tui

import "core:sys/posix"

// A piped or redirected stdin would spin getch() on EOF.
_stdin_is_terminal :: proc() -> bool {
	return bool(posix.isatty(posix.STDIN_FILENO))
}

HAS_FD_LIMIT :: true

// This machine's hard open-file limit (0 if unknown).
_hard_fd_limit :: proc() -> u64 {
	lim: posix.rlimit
	if posix.getrlimit(.NOFILE, &lim) == .OK {
		return u64(lim.rlim_max)
	}
	return 0
}
