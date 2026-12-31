package tui

import win "core:sys/windows"

// Total physical memory in bytes, or 0 if unknown.
total_ram_bytes :: proc() -> u64 {
	status: win.MEMORYSTATUSEX
	status.dwLength = size_of(status)
	if !win.GlobalMemoryStatusEx(&status) {
		return 0
	}
	return u64(status.ullTotalPhys)
}
