#+build !windows
package main

// Everything in main that only exists on POSIX systems (macOS, Linux).
// platform_windows.odin holds the Windows side of the same procedures.

import "core:c"
import "core:fmt"
import "core:os"
import "core:strings"
import "core:sys/posix"

// Used only when $HOME is unset.
FALLBACK_DATA_DIR :: "/tmp/forseti-data"

// --daemon needs fork(); the in-process --tui needs the log moved to a file.
PLATFORM_HAS_DAEMON :: true
PLATFORM_HAS_TUI    :: true

Datadir_Lock :: enum {
	Ok,
	Cannot_Open,
	Held, // another instance has it
}

// ~/.forseti (Bitcoin Core uses ~/.bitcoin) — the directory --wizard proposes,
// so a conf written there is picked up by a plain `forseti`.
_default_data_dir :: proc() -> string {
	home := os.get_env("HOME", context.allocator)
	if home == "" {
		return FALLBACK_DATA_DIR
	}
	return fmt.aprintf("%s/.forseti", home)
}

_home_dir :: proc() -> string {
	return os.get_env("HOME", context.temp_allocator)
}

// Redirect the stdout+stderr fds onto <datadir>/debug.log (append) at the OS
// level so every thread's console-logger output lands in the file. Returns
// false if the file could not be opened.
_redirect_stdio_to_log :: proc(data_dir: string) -> bool {
	os.make_directory(data_dir)
	path := fmt.ctprintf("%s/debug.log", data_dir)
	fd := posix.open(path, {.WRONLY, .CREAT, .APPEND}, {.IRUSR, .IWUSR, .IRGRP, .IROTH})
	if fd < 0 { return false }
	posix.dup2(fd, posix.STDOUT_FILENO)
	posix.dup2(fd, posix.STDERR_FILENO)
	if i32(fd) > 2 { posix.close(fd) }
	return true
}

// Fork into the background. Returns only in the child (true) or on failure
// (false); the parent prints where the node went and exits.
_daemonize :: proc(data_dir: string) -> bool {
	pid := posix.fork()
	if pid < 0 {
		fmt.eprintln("Error: fork() failed, cannot daemonize")
		return false
	}
	if pid > 0 {
		// Parent: report where the node went and exit immediately.
		fmt.printfln("forseti started in the background (PID %d)", pid)
		fmt.printfln("Logging to %s/debug.log", data_dir)
		fmt.printfln("Stop it with:  kill %d   (or the `stop` RPC)", pid)
		os.exit(0)
	}
	// Child: session leader, stdin → /dev/null (terminal released), then
	// stdout+stderr → debug.log by the caller.
	posix.setsid()
	if devnull := posix.open("/dev/null", {}); devnull >= 0 { // {} = O_RDONLY
		posix.dup2(devnull, posix.STDIN_FILENO)
		if i32(devnull) > 2 { posix.close(devnull) }
	}
	return true
}

// Single-instance guard (Bitcoin Core's .lock): a write lock held for the
// whole process lifetime. Deliberately never closed/unlocked — the OS
// releases it at process exit, however the process ends.
_lock_datadir :: proc(data_dir: string) -> Datadir_Lock {
	lock_path := fmt.ctprintf("%s/.lock", data_dir)
	lock_fd := posix.open(lock_path, {.RDWR, .CREAT}, {.IRUSR, .IWUSR})
	if lock_fd == -1 {
		return .Cannot_Open
	}
	lk := posix.flock {
		l_type   = .WRLCK,
		l_whence = c.short(posix.Whence.SET),
		l_start  = 0,
		l_len    = 0, // whole file
	}
	if posix.fcntl(lock_fd, .SETLK, &lk) == -1 {
		return .Held
	}
	return .Ok
}

// Write a file only its owner can read (0600), like bitcoind's .cookie. It
// was once created with the default mode (0644): any local user could read
// the RPC credential and drive the node.
_write_private_file :: proc(path: string, content: string) -> bool {
	cpath := strings.clone_to_cstring(path, context.temp_allocator)
	fd := posix.open(cpath, {.WRONLY, .CREAT, .TRUNC}, {.IRUSR, .IWUSR})
	if fd < 0 {
		return false
	}
	posix.fchmod(fd, {.IRUSR, .IWUSR}) // an existing file keeps its old mode otherwise
	n := posix.write(fd, raw_data(content), len(content))
	posix.close(fd)
	return n == len(content)
}

_random_bytes :: proc(dst: []byte) -> bool {
	handle, err := os.open("/dev/urandom")
	if err != nil {
		return false
	}
	defer os.close(handle)
	n, read_err := os.read(handle, dst)
	return read_err == nil && n == len(dst)
}
