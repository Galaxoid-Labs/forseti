package btccrypto

// MuHash3072 — Bitcoin Core's rolling set hash (src/crypto/muhash.cpp), used
// for `gettxoutsetinfo muhash`. A set's hash is the product, modulo the prime
// 2^3072 - 1103717, of one 3072-bit number per element; removing an element
// divides it out, so the result does not depend on order.
//
// An element becomes a number by: SHA256(element) -> ChaCha20 key (zero
// nonce, counter 0) -> 384 keystream bytes -> little-endian integer.
// The final hash is SHA256 of numerator/denominator as 384 little-endian bytes.

import "core:crypto/chacha20"
import "core:crypto/sha2"

MUHASH_LIMBS      :: 48
MUHASH_BYTES      :: 384
MUHASH_PRIME_DIFF :: 1103717

Num3072 :: [MUHASH_LIMBS]u64

MuHash :: struct {
	numerator:   Num3072,
	denominator: Num3072,
}

muhash_init :: proc(m: ^MuHash) {
	m.numerator = {}
	m.denominator = {}
	m.numerator[0] = 1
	m.denominator[0] = 1
}

// Add an element to the set.
muhash_insert :: proc(m: ^MuHash, element: []byte) {
	n := _muhash_to_num(element)
	_num3072_mul(&m.numerator, &n)
}

// Remove an element from the set.
muhash_remove :: proc(m: ^MuHash, element: []byte) {
	n := _muhash_to_num(element)
	_num3072_mul(&m.denominator, &n)
}

// The set's hash (internal byte order; Core prints it byte-reversed).
// Leaves the accumulator valid: numerator holds the quotient, denominator 1.
muhash_finalize :: proc(m: ^MuHash) -> (out: [32]byte) {
	_num3072_reduce(&m.denominator)
	inv := _num3072_inverse(&m.denominator)
	_num3072_reduce(&m.numerator)
	_num3072_mul(&m.numerator, &inv)
	m.denominator = {}
	m.denominator[0] = 1

	data := num3072_to_bytes(&m.numerator)
	ctx: sha2.Context_256
	sha2.init_256(&ctx)
	sha2.update(&ctx, data[:])
	sha2.final(&ctx, out[:])
	return
}

num3072_from_bytes :: proc(data: []byte) -> (n: Num3072) {
	assert(len(data) == MUHASH_BYTES)
	for i in 0 ..< MUHASH_LIMBS {
		v: u64
		for b in 0 ..< 8 {
			v |= u64(data[i * 8 + b]) << (uint(b) * 8)
		}
		n[i] = v
	}
	return
}

num3072_to_bytes :: proc(n: ^Num3072) -> (out: [MUHASH_BYTES]byte) {
	for i in 0 ..< MUHASH_LIMBS {
		for b in 0 ..< 8 {
			out[i * 8 + b] = byte(n[i] >> (uint(b) * 8))
		}
	}
	return
}

_muhash_to_num :: proc(element: []byte) -> Num3072 {
	key: [32]byte
	h: sha2.Context_256
	sha2.init_256(&h)
	sha2.update(&h, element)
	sha2.final(&h, key[:])

	nonce: [chacha20.IV_SIZE]byte
	stream: [MUHASH_BYTES]byte
	ctx: chacha20.Context
	chacha20.init(&ctx, key[:], nonce[:])
	chacha20.keystream_bytes(&ctx, stream[:])
	return num3072_from_bytes(stream[:])
}

// Is the value >= the modulus (2^3072 - PRIME_DIFF)?
_num3072_is_overflow :: proc(n: ^Num3072) -> bool {
	if n[0] <= max(u64) - MUHASH_PRIME_DIFF {
		return false
	}
	for i in 1 ..< MUHASH_LIMBS {
		if n[i] != max(u64) {
			return false
		}
	}
	return true
}

// Subtract the modulus once: add PRIME_DIFF and drop the carry out of the top.
_num3072_full_reduce :: proc(n: ^Num3072) {
	c := u128(MUHASH_PRIME_DIFF)
	for i in 0 ..< MUHASH_LIMBS {
		t := u128(n[i]) + c
		n[i] = u64(t)
		c = t >> 64
	}
}

_num3072_reduce :: proc(n: ^Num3072) {
	if _num3072_is_overflow(n) {
		_num3072_full_reduce(n)
	}
}

// a = a * b mod (2^3072 - PRIME_DIFF), fully reduced.
// Schoolbook product, then 2^3072 == PRIME_DIFF folds the high half down.
_num3072_mul :: proc(a: ^Num3072, b: ^Num3072) {
	prod: [2 * MUHASH_LIMBS]u64
	for i in 0 ..< MUHASH_LIMBS {
		ai := u128(a[i])
		carry: u64
		for j in 0 ..< MUHASH_LIMBS {
			t := ai * u128(b[j]) + u128(prod[i + j]) + u128(carry)
			prod[i + j] = u64(t)
			carry = u64(t >> 64)
		}
		prod[i + MUHASH_LIMBS] = carry
	}

	// r = low + high * PRIME_DIFF  (at most ~21 bits above 2^3072)
	r: Num3072
	carry: u128
	for i in 0 ..< MUHASH_LIMBS {
		t := u128(prod[MUHASH_LIMBS + i]) * MUHASH_PRIME_DIFF + u128(prod[i]) + carry
		r[i] = u64(t)
		carry = t >> 64
	}

	// Fold the small overflow down the same way.
	c := carry * MUHASH_PRIME_DIFF
	for i in 0 ..< MUHASH_LIMBS {
		if c == 0 {
			break
		}
		t := u128(r[i]) + c
		r[i] = u64(t)
		c = t >> 64
	}
	if c != 0 {
		// Wrapped past 2^3072 once more: that 2^3072 is worth PRIME_DIFF.
		_num3072_full_reduce(&r)
	}
	if _num3072_is_overflow(&r) {
		_num3072_full_reduce(&r)
	}
	a^ = r
}

// Modular inverse by Fermat: a^(p-2). (Core uses a safegcd; this is only
// needed once per finalize, ~6,000 multiplications.)
_num3072_inverse :: proc(a: ^Num3072) -> Num3072 {
	// p - 2 = 2^3072 - PRIME_DIFF - 2: every limb all-ones except the lowest.
	exp: Num3072
	for i in 0 ..< MUHASH_LIMBS {
		exp[i] = max(u64)
	}
	exp[0] = max(u64) - MUHASH_PRIME_DIFF - 1

	result: Num3072
	result[0] = 1
	base := a^
	for limb := MUHASH_LIMBS - 1; limb >= 0; limb -= 1 {
		for bit := 63; bit >= 0; bit -= 1 {
			sq := result
			_num3072_mul(&result, &sq)
			if (exp[limb] >> uint(bit)) & 1 == 1 {
				_num3072_mul(&result, &base)
			}
		}
	}
	return result
}
