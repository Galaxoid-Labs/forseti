package btccrypto

import ccrypto "core:crypto"

// System random bytes (BCryptGenRandom underneath).
_rand_bytes :: proc(buf: []u8) {
	if len(buf) > 0 {
		ccrypto.rand_bytes(buf)
	}
}
