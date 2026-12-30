package tui

import win "core:sys/windows"

// A piped or redirected stdin would spin getch() on EOF.
_stdin_is_terminal :: proc() -> bool {
	return win.GetFileType(win.GetStdHandle(win.STD_INPUT_HANDLE)) == win.FILE_TYPE_CHAR
}

// Windows has no per-process open-file limit to raise.
HAS_FD_LIMIT :: false

_hard_fd_limit :: proc() -> u64 {
	return 0
}
