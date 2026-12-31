#+build !windows
package btccrypto

import "core:c"

when ODIN_OS == .Darwin {
	foreign import _system_lib "system:System.framework"
} else {
	foreign import _system_lib "system:c"
}

// System random bytes (arc4random_buf: macOS, glibc 2.36+).
@(default_calling_convention = "c")
foreign _system_lib {
	arc4random_buf :: proc(buf: rawptr, nbytes: c.size_t) ---
}

_rand_bytes :: proc(buf: []u8) {
	if len(buf) > 0 {
		arc4random_buf(raw_data(buf), c.size_t(len(buf)))
	}
}
