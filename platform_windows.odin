package main

// The Windows side of platform_posix.odin.

import ccrypto "core:crypto"
import "core:fmt"
import "core:os"
import win "core:sys/windows"

DEFAULT_DATA_DIR :: "%LOCALAPPDATA%\\Forseti"

// No fork(), and no way to move a running process's log off the console:
// --daemon and the in-process --tui are refused. (--wizard and
// `forseti-gui --tui` work.)
PLATFORM_HAS_DAEMON :: false
PLATFORM_HAS_TUI    :: false

Datadir_Lock :: enum {
	Ok,
	Cannot_Open,
	Held, // another instance has it
}

// %LOCALAPPDATA%\Forseti (Bitcoin Core uses %LOCALAPPDATA%\Bitcoin).
_default_data_dir :: proc() -> string {
	base := os.get_env("LOCALAPPDATA", context.temp_allocator)
	if base == "" {
		base = os.get_env("USERPROFILE", context.temp_allocator)
	}
	if base == "" {
		return "forseti-data"
	}
	return fmt.aprintf("%s\\Forseti", base)
}

_home_dir :: proc() -> string {
	return os.get_env("USERPROFILE", context.temp_allocator)
}

// Only --tui and --daemon redirect, and neither exists here. Use the shell:
//   forseti.exe ... > debug.log 2>&1
_redirect_stdio_to_log :: proc(data_dir: string) -> bool {
	return false
}

_daemonize :: proc(data_dir: string) -> bool {
	fmt.eprintln("Error: --daemon is not available on Windows. Start it in the background with `start /b forseti.exe ...` or run it as a service.")
	return false
}

// Single-instance guard: <datadir>\.lock opened with no sharing, so a second
// instance cannot open it. The handle is never closed — Windows releases it
// when the process ends, however it ends.
_lock_datadir :: proc(data_dir: string) -> Datadir_Lock {
	path := win.utf8_to_wstring(fmt.tprintf("%s/.lock", data_dir))
	handle := win.CreateFileW(
		path,
		win.GENERIC_READ | win.GENERIC_WRITE,
		0, // no sharing
		nil,
		win.OPEN_ALWAYS,
		win.FILE_ATTRIBUTE_NORMAL,
		nil,
	)
	if handle == win.INVALID_HANDLE_VALUE {
		if win.GetLastError() == win.ERROR_SHARING_VIOLATION {
			return .Held
		}
		return .Cannot_Open
	}
	return .Ok
}

// Windows has no mode bits: the file takes the datadir's ACL, which under
// %LOCALAPPDATA% is already limited to the owner.
_write_private_file :: proc(path: string, content: string) -> bool {
	return os.write_entire_file(path, transmute([]byte)content) == nil
}

_random_bytes :: proc(dst: []byte) -> bool {
	when ccrypto.HAS_RAND_BYTES {
		ccrypto.rand_bytes(dst)
		return true
	} else {
		return false
	}
}
