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
import "base:intrinsics"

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

// Modular inverse: a line port of Core's Num3072::GetInverse, a variable-time
// safegcd (https://gcd.cr.yp.to/papers.html) on 62-bit signed limbs. About
// two orders of magnitude faster than exponentiation, which matters to the
// coinstatsindex: it finalizes one MuHash per block.

@(private = "file") SIGNED_LIMB_SIZE :: 62
@(private = "file") SIGNED_LIMBS :: 50
@(private = "file") FINAL_LIMB_POSITION :: 3072 / SIGNED_LIMB_SIZE // 49
@(private = "file") FINAL_LIMB_MODULUS_BITS :: 3072 % SIGNED_LIMB_SIZE // 34
@(private = "file") MAX_SIGNED_LIMB :: (u64(1) << SIGNED_LIMB_SIZE) - 1
// The modular inverse of (2^3072 - PRIME_DIFF) mod 2^62.
@(private = "file") MODULUS_INVERSE :: u64(0x70a1421da087d93)

@(private = "file")
Num3072_Signed :: [SIGNED_LIMBS]i64

@(private = "file")
Signed_Matrix :: struct {
	u, v, q, r: i64,
}

// neginv256[i] = -1/(2*i+1) (mod 256)
@(private = "file", rodata)
NEGINV256 := [128]u8 {
	0xFF, 0x55, 0x33, 0x49, 0xC7, 0x5D, 0x3B, 0x11, 0x0F, 0xE5, 0xC3, 0x59,
	0xD7, 0xED, 0xCB, 0x21, 0x1F, 0x75, 0x53, 0x69, 0xE7, 0x7D, 0x5B, 0x31,
	0x2F, 0x05, 0xE3, 0x79, 0xF7, 0x0D, 0xEB, 0x41, 0x3F, 0x95, 0x73, 0x89,
	0x07, 0x9D, 0x7B, 0x51, 0x4F, 0x25, 0x03, 0x99, 0x17, 0x2D, 0x0B, 0x61,
	0x5F, 0xB5, 0x93, 0xA9, 0x27, 0xBD, 0x9B, 0x71, 0x6F, 0x45, 0x23, 0xB9,
	0x37, 0x4D, 0x2B, 0x81, 0x7F, 0xD5, 0xB3, 0xC9, 0x47, 0xDD, 0xBB, 0x91,
	0x8F, 0x65, 0x43, 0xD9, 0x57, 0x6D, 0x4B, 0xA1, 0x9F, 0xF5, 0xD3, 0xE9,
	0x67, 0xFD, 0xDB, 0xB1, 0xAF, 0x85, 0x63, 0xF9, 0x77, 0x8D, 0x6B, 0xC1,
	0xBF, 0x15, 0xF3, 0x09, 0x87, 0x1D, 0xFB, 0xD1, 0xCF, 0xA5, 0x83, 0x19,
	0x97, 0xAD, 0x8B, 0xE1, 0xDF, 0x35, 0x13, 0x29, 0xA7, 0x3D, 0x1B, 0xF1,
	0xEF, 0xC5, 0xA3, 0x39, 0xB7, 0xCD, 0xAB, 0x01,
}

@(private = "file")
_signed_from_num :: proc(n: ^Num3072) -> (out: Num3072_Signed) {
	c: u128
	b: uint
	outpos := 0
	for i in 0 ..< MUHASH_LIMBS {
		c += u128(n[i]) << b
		b += 64
		for b >= SIGNED_LIMB_SIZE {
			out[outpos] = i64(u64(c) & MAX_SIGNED_LIMB)
			outpos += 1
			c >>= SIGNED_LIMB_SIZE
			b -= SIGNED_LIMB_SIZE
		}
	}
	out[SIGNED_LIMBS - 1] = i64(u64(c))
	return
}

// Input must be in range 0..modulus-1.
@(private = "file")
_signed_to_num :: proc(s: ^Num3072_Signed) -> (out: Num3072) {
	c: u128
	b: uint
	outpos := 0
	for i in 0 ..< SIGNED_LIMBS {
		c += u128(u64(s[i])) << b
		b += SIGNED_LIMB_SIZE
		if b >= 64 {
			out[outpos] = u64(c)
			outpos += 1
			c >>= 64
			b -= 64
		}
	}
	return
}

// Take a value in range 1-2*2^3072..2^3072-1, optionally negate it, reduce it
// modulo the modulus, and leave every limb in 0..2^62-1.
@(private = "file")
_signed_normalize :: proc(s: ^Num3072_Signed, negate: bool) {
	// Add the modulus if negative.
	cond_add := s[SIGNED_LIMBS - 1] >> 63
	s[0] += i64(-MUHASH_PRIME_DIFF) & cond_add
	s[FINAL_LIMB_POSITION] += (i64(1) << FINAL_LIMB_MODULUS_BITS) & cond_add
	cond_negate: i64 = negate ? -1 : 0
	for i in 0 ..< SIGNED_LIMBS {
		s[i] = (s[i] ~ cond_negate) - cond_negate
	}
	for i in 0 ..< SIGNED_LIMBS - 1 {
		s[i + 1] += s[i] >> SIGNED_LIMB_SIZE
		s[i] &= i64(MAX_SIGNED_LIMB)
	}
	// Add the modulus again if still negative.
	cond_add = s[SIGNED_LIMBS - 1] >> 63
	s[0] += i64(-MUHASH_PRIME_DIFF) & cond_add
	s[FINAL_LIMB_POSITION] += (i64(1) << FINAL_LIMB_MODULUS_BITS) & cond_add
	for i in 0 ..< SIGNED_LIMBS - 1 {
		s[i + 1] += s[i] >> SIGNED_LIMB_SIZE
		s[i] &= i64(MAX_SIGNED_LIMB)
	}
}

// The transformation matrix for 62 divsteps, from the bottom limbs of f and g.
@(private = "file")
_divstep_matrix :: proc(eta_in: i64, f_in, g_in: u64) -> (eta: i64, out: Signed_Matrix) {
	eta = eta_in
	f, g := f_in, g_in
	u, v, q, r: u64 = 1, 0, 0, 1
	i: uint = SIGNED_LIMB_SIZE
	for {
		// A sentinel bit counts zeros only up to i.
		zeros := uint(intrinsics.count_trailing_zeros(g | (max(u64) << i)))
		g >>= zeros
		u <<= zeros
		v <<= zeros
		eta -= i64(zeros)
		i -= zeros
		if i == 0 {
			break
		}
		if eta < 0 {
			eta = -eta
			tmp := f; f = g; g = -tmp
			tmp = u; u = q; q = -tmp
			tmp = v; v = r; r = -tmp
		}
		limit := uint(eta) + 1
		if limit > i {
			limit = i
		}
		m := (max(u64) >> (64 - limit)) & 255
		w := (g * u64(NEGINV256[(f >> 1) & 127])) & m
		g += f * w
		q += u * w
		r += v * w
	}
	out = {i64(u), i64(v), i64(q), i64(r)}
	return
}

// Apply t/2^62 to [d,e], modulo the modulus.
@(private = "file")
_update_de :: proc(d, e: ^Num3072_Signed, t: Signed_Matrix) {
	u, v, q, r := t.u, t.v, t.q, t.r
	sd := d[SIGNED_LIMBS - 1] >> 63
	se := e[SIGNED_LIMBS - 1] >> 63
	md := (u & sd) + (v & se)
	me := (q & sd) + (r & se)
	di, ei := d[0], e[0]
	cd := i128(u) * i128(di) + i128(v) * i128(ei)
	ce := i128(q) * i128(di) + i128(r) * i128(ei)
	md -= i64((MODULUS_INVERSE * u64(cd) + u64(md)) & MAX_SIGNED_LIMB)
	me -= i64((MODULUS_INVERSE * u64(ce) + u64(me)) & MAX_SIGNED_LIMB)
	cd -= i128(MUHASH_PRIME_DIFF) * i128(md)
	ce -= i128(MUHASH_PRIME_DIFF) * i128(me)
	cd >>= SIGNED_LIMB_SIZE
	ce >>= SIGNED_LIMB_SIZE
	for i in 1 ..< SIGNED_LIMBS - 1 {
		di = d[i]
		ei = e[i]
		cd += i128(u) * i128(di) + i128(v) * i128(ei)
		ce += i128(q) * i128(di) + i128(r) * i128(ei)
		d[i - 1] = i64(cd) & i64(MAX_SIGNED_LIMB); cd >>= SIGNED_LIMB_SIZE
		e[i - 1] = i64(ce) & i64(MAX_SIGNED_LIMB); ce >>= SIGNED_LIMB_SIZE
	}
	di = d[SIGNED_LIMBS - 1]
	ei = e[SIGNED_LIMBS - 1]
	cd += i128(u) * i128(di) + i128(v) * i128(ei)
	ce += i128(q) * i128(di) + i128(r) * i128(ei)
	cd += i128(md) << FINAL_LIMB_MODULUS_BITS
	ce += i128(me) << FINAL_LIMB_MODULUS_BITS
	d[SIGNED_LIMBS - 2] = i64(cd) & i64(MAX_SIGNED_LIMB); cd >>= SIGNED_LIMB_SIZE
	e[SIGNED_LIMBS - 2] = i64(ce) & i64(MAX_SIGNED_LIMB); ce >>= SIGNED_LIMB_SIZE
	d[SIGNED_LIMBS - 1] = i64(cd)
	e[SIGNED_LIMBS - 1] = i64(ce)
}

// Apply t/2^62 to [f,g] (exact: the matrix cancels the low 62 bits).
@(private = "file")
_update_fg :: proc(f, g: ^Num3072_Signed, t: Signed_Matrix, length: int) {
	u, v, q, r := t.u, t.v, t.q, t.r
	fi, gi := f[0], g[0]
	cf := i128(u) * i128(fi) + i128(v) * i128(gi)
	cg := i128(q) * i128(fi) + i128(r) * i128(gi)
	cf >>= SIGNED_LIMB_SIZE
	cg >>= SIGNED_LIMB_SIZE
	for i in 1 ..< length {
		fi = f[i]
		gi = g[i]
		cf += i128(u) * i128(fi) + i128(v) * i128(gi)
		cg += i128(q) * i128(fi) + i128(r) * i128(gi)
		f[i - 1] = i64(cf) & i64(MAX_SIGNED_LIMB); cf >>= SIGNED_LIMB_SIZE
		g[i - 1] = i64(cg) & i64(MAX_SIGNED_LIMB); cg >>= SIGNED_LIMB_SIZE
	}
	f[length - 1] = i64(cf)
	g[length - 1] = i64(cg)
}

// a must be fully reduced and non-zero.
_num3072_inverse :: proc(a: ^Num3072) -> Num3072 {
	d, e, f, g: Num3072_Signed
	e[0] = 1
	f[0] = -MUHASH_PRIME_DIFF
	f[FINAL_LIMB_POSITION] = i64(1) << FINAL_LIMB_MODULUS_BITS
	g = _signed_from_num(a)
	length := SIGNED_LIMBS
	eta: i64 = -1
	for {
		t: Signed_Matrix
		eta, t = _divstep_matrix(eta, u64(f[0]), u64(g[0]))
		_update_fg(&f, &g, t, length)
		_update_de(&d, &e, t)

		if g[0] == 0 {
			cond: i64
			for j in 1 ..< length {
				cond |= g[j]
			}
			if cond == 0 {
				break
			}
		}

		// Drop the top limb once it is pure sign extension in both f and g.
		fn, gn := f[length - 1], g[length - 1]
		cond := i64(length - 2) >> 63
		cond |= fn ~ (fn >> 63)
		cond |= gn ~ (gn >> 63)
		if cond == 0 {
			f[length - 2] |= i64(u64(f[length - 1]) << SIGNED_LIMB_SIZE)
			g[length - 2] |= i64(u64(g[length - 1]) << SIGNED_LIMB_SIZE)
			length -= 1
		}
	}
	// f is now 1 or -1, and d/f = d*f is the inverse.
	_signed_normalize(&d, (f[length - 1] >> 63) != 0)
	return _signed_to_num(&d)
}
