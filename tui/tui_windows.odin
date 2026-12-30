package tui

// Windows has no ncurses, so there is no terminal dashboard and no setup
// wizard here: the callers refuse --tui / --wizard before reaching these.
// The formatters in format.odin and total_ram_bytes still work.

import "core:fmt"
import win "core:sys/windows"

run_with_source :: proc(info: Static_Info, fetch: Status_Fetch, ud: rawptr, local := false) -> bool {
	fmt.eprintln("The terminal dashboard is not available on Windows. Use the graphical one instead.")
	return false
}

run_wizard :: proc() -> bool {
	fmt.eprintln("The setup wizard is not available on Windows. Write forseti.conf by hand (see contrib/forseti.conf.sample).")
	return false
}

// Total physical memory in bytes, or 0 if unknown.
total_ram_bytes :: proc() -> u64 {
	status: win.MEMORYSTATUSEX
	status.dwLength = size_of(status)
	if !win.GlobalMemoryStatusEx(&status) {
		return 0
	}
	return u64(status.ullTotalPhys)
}
