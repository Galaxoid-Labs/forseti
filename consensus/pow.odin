package consensus

import "core:math"
import crypto "../crypto"

Hash256 :: crypto.Hash256

// Decode compact nBits to 256-bit big-endian target.
bits_to_target :: proc(bits: u32) -> [32]byte {
	target: [32]byte
	exponent := int(bits >> 24)
	mantissa := bits & 0x007fffff

	// Negative flag (MSB of mantissa byte) — treat as zero
	if (bits & 0x00800000) != 0 {
		return target
	}
	if mantissa == 0 {
		return target
	}

	// The mantissa is a 3-byte big-endian number placed at byte position (exponent - 3)
	// from the end of the 32-byte big-endian array.
	// In big-endian: byte index = 32 - exponent
	if exponent <= 3 {
		// Mantissa gets right-shifted
		mantissa >>= uint(8 * (3 - exponent))
		target[31] = byte(mantissa & 0xff)
		target[30] = byte((mantissa >> 8) & 0xff)
		target[29] = byte((mantissa >> 16) & 0xff)
	} else {
		start := 32 - exponent
		if start >= 0 && start < 32 {
			target[start] = byte((mantissa >> 16) & 0xff)
		}
		if start + 1 >= 0 && start + 1 < 32 {
			target[start + 1] = byte((mantissa >> 8) & 0xff)
		}
		if start + 2 >= 0 && start + 2 < 32 {
			target[start + 2] = byte(mantissa & 0xff)
		}
	}
	return target
}

// Encode 256-bit big-endian target back to compact nBits form.
target_to_bits :: proc(target: [32]byte) -> u32 {
	// Find the first non-zero byte (MSB)
	first_nonzero := 32
	for i in 0 ..< 32 {
		if target[i] != 0 {
			first_nonzero = i
			break
		}
	}
	if first_nonzero == 32 {
		return 0
	}

	exponent := u32(32 - first_nonzero)
	mantissa: u32

	if exponent <= 2 {
		// Core GetCompact: the value's low bytes shifted up to fill the
		// 3-byte mantissa (1 → 0x01010000). This branch used to leave the
		// value unshifted (1 → 0x01000001); no Bitcoin target is this small,
		// but ASERT's floor is exactly 1.
		low: u32 = u32(target[31])
		if exponent == 2 { low |= u32(target[30]) << 8 }
		mantissa = low << (8 * (3 - exponent))
	} else {
		mantissa = u32(target[first_nonzero]) << 16
		if first_nonzero + 1 < 32 {
			mantissa |= u32(target[first_nonzero + 1]) << 8
		}
		if first_nonzero + 2 < 32 {
			mantissa |= u32(target[first_nonzero + 2])
		}
	}

	// If the high bit of mantissa is set, shift right and increase exponent
	// to avoid it being interpreted as negative
	if (mantissa & 0x00800000) != 0 {
		mantissa >>= 8
		exponent += 1
	}

	return (exponent << 24) | mantissa
}

// Check that block_hash meets the proof-of-work target encoded in bits.
check_proof_of_work :: proc(block_hash: Hash256, bits: u32, params: ^Chain_Params) -> bool {
	target := bits_to_target(bits)

	// Target must be positive
	if u256_is_zero(target) {
		return false
	}

	// Target must not exceed pow_limit
	if u256_compare(target, params.pow_limit) > 0 {
		return false
	}

	// Convert hash from internal (little-endian) to big-endian for comparison
	hash_be: [32]byte
	for i in 0 ..< 32 {
		hash_be[i] = block_hash[31 - i]
	}

	return u256_compare(hash_be, target) <= 0
}

// Compare hash (natural/internal byte order) against big-endian target.
hash_meets_target :: proc(hash: Hash256, target: [32]byte) -> bool {
	hash_be: [32]byte
	for i in 0 ..< 32 {
		hash_be[i] = hash[31 - i]
	}
	return u256_compare(hash_be, target) <= 0
}

// Calculate next work required (difficulty adjustment).
calculate_next_work_required :: proc(
	last_retarget_time: u32,
	current_time: u32,
	current_bits: u32,
	params: ^Chain_Params,
) -> u32 {
	if params.pow_no_retargeting {
		return current_bits
	}

	// Use signed arithmetic — on testnet3, timestamps can go backwards
	// due to the 20-minute min-difficulty rule (miners set future timestamps).
	actual_timespan := i64(current_time) - i64(last_retarget_time)

	// Clamp to [target_timespan/4, target_timespan*4]
	min_timespan := i64(params.target_timespan) / 4
	max_timespan := i64(params.target_timespan) * 4
	if actual_timespan < min_timespan {
		actual_timespan = min_timespan
	}
	if actual_timespan > max_timespan {
		actual_timespan = max_timespan
	}

	// new_target = old_target * actual_timespan / target_timespan
	old_target := bits_to_target(current_bits)
	new_target := _u256_multiply_ratio(old_target, u64(actual_timespan), u64(params.target_timespan))

	// Clamp to pow_limit
	if u256_compare(new_target, params.pow_limit) > 0 {
		new_target = params.pow_limit
	}

	return target_to_bits(new_target)
}

// Compute floating-point difficulty from compact nBits.
// Matches Bitcoin Core's GetDifficulty() formula.
get_difficulty :: proc(bits: u32) -> f64 {
	exponent := int(bits >> 24)
	mantissa := f64(bits & 0x007fffff)

	// Negative flag set means zero difficulty
	if (bits & 0x00800000) != 0 {
		return 0.0
	}
	if mantissa == 0 {
		return 0.0
	}

	// difficulty = 0x00ffff * 2^(8*(0x1d - 3)) / (mantissa * 2^(8*(exponent - 3)))
	// Simplifies to: 0x00ffff / mantissa * 2^(8*(0x1d - exponent))
	shift := 8 * (0x1d - exponent)
	diff := f64(0x00ffff) / mantissa * math.pow(f64(2.0), f64(shift))
	return diff
}

// Lexicographic comparison of two big-endian 256-bit values.
// Returns -1 if a < b, 0 if a == b, 1 if a > b.
u256_compare :: proc(a, b: [32]byte) -> int {
	for i in 0 ..< 32 {
		if a[i] < b[i] {
			return -1
		}
		if a[i] > b[i] {
			return 1
		}
	}
	return 0
}

u256_is_zero :: proc(a: [32]byte) -> bool {
	for i in 0 ..< 32 {
		if a[i] != 0 {
			return false
		}
	}
	return true
}

// Multiply a 256-bit big-endian value by num/den using long arithmetic.
_u256_multiply_ratio :: proc(value: [32]byte, num, den: u64) -> [32]byte {
	// Multiply: process LSB to MSB, accumulate carry
	product: [64]byte // 512-bit intermediate (big-endian, product[0] is MSB)
	carry: u64 = 0
	for i := 31; i >= 0; i -= 1 {
		val := u64(value[i]) * num + carry
		// Store in the lower half of product (offset by 32)
		product[i + 32] = byte(val & 0xff)
		carry = val >> 8
	}
	// Store remaining carry in upper bytes
	idx := 31
	for carry > 0 && idx >= 0 {
		product[idx] = byte(carry & 0xff)
		carry >>= 8
		idx -= 1
	}

	// Divide: process MSB to LSB
	result: [32]byte
	remainder: u64 = 0
	// Process all 64 bytes of product, but we only keep the last 32 bytes of quotient
	quotient: [64]byte
	for i in 0 ..< 64 {
		remainder = (remainder << 8) | u64(product[i])
		quotient[i] = byte(remainder / den)
		remainder = remainder % den
	}

	// Copy lower 32 bytes of quotient to result
	for i in 0 ..< 32 {
		result[i] = quotient[i + 32]
	}

	return result
}

// --- Chainwork (cumulative proof of work) ---
//
// work(header) = 2^256 / (target + 1), computed per Bitcoin Core's
// arith_uint256 trick: since 2^256 is not representable,
//   2^256 / (t+1)  ==  (~t / (t+1)) + 1   (all mod 2^256)
// Big-endian [32]byte, matching bits_to_target's convention.

// Add two u256 values (big-endian), wrapping.
u256_add :: proc(a, b: [32]byte) -> [32]byte {
	result: [32]byte
	carry: u16 = 0
	for i := 31; i >= 0; i -= 1 {
		sum := u16(a[i]) + u16(b[i]) + carry
		result[i] = byte(sum & 0xff)
		carry = sum >> 8
	}
	return result
}

// Divide a u256 by a u256 (big-endian), simple long division.
u256_div :: proc(num, den: [32]byte) -> [32]byte {
	result: [32]byte
	if u256_is_zero(den) {
		return result
	}
	remainder: [32]byte
	for bit in 0 ..< 256 {
		// remainder <<= 1; remainder |= next bit of num
		carry: byte = 0
		for i := 31; i >= 0; i -= 1 {
			next_carry := (remainder[i] & 0x80) >> 7
			remainder[i] = (remainder[i] << 1) | carry
			carry = next_carry
		}
		byte_idx := bit / 8
		bit_idx := uint(7 - bit % 8)
		if (num[byte_idx] >> bit_idx) & 1 == 1 {
			remainder[31] |= 1
		}
		if u256_compare(remainder, den) >= 0 {
			// remainder -= den; result bit = 1
			borrow: i16 = 0
			for i := 31; i >= 0; i -= 1 {
				diff := i16(remainder[i]) - i16(den[i]) - borrow
				if diff < 0 {
					diff += 256
					borrow = 1
				} else {
					borrow = 0
				}
				remainder[i] = byte(diff)
			}
			result[byte_idx] |= 1 << bit_idx
		}
	}
	return result
}

// Proof-of-work contributed by a header with the given nBits.
work_from_bits :: proc(bits: u32) -> [32]byte {
	target := bits_to_target(bits)
	if u256_is_zero(target) {
		return {}
	}
	// (~target) / (target + 1) + 1
	inv: [32]byte
	for i in 0 ..< 32 {
		inv[i] = ~target[i]
	}
	one: [32]byte
	one[31] = 1
	t_plus_1 := u256_add(target, one)
	q := u256_div(inv, t_plus_1)
	return u256_add(q, one)
}


// --- eCash difficulty ---

// Core's DeriveTarget: the target a compact value encodes, or ok=false if it
// is negative, zero, overflows 256 bits, or is easier than the network limit.
derive_target :: proc(bits: u32, params: ^Chain_Params) -> (target: [32]byte, ok: bool) {
	size := bits >> 24
	word := bits & 0x007fffff
	if word == 0 { return }                            // zero
	if bits & 0x00800000 != 0 { return }               // negative
	if size > 34 || (word > 0xff && size > 33) || (word > 0xffff && size > 32) { return } // overflow
	target = bits_to_target(bits)
	if u256_is_zero(target) || u256_compare(target, params.pow_limit) > 0 { return }
	return target, true
}

// Number of significant bits (Core arith_uint256::bits).
u256_bits :: proc(a: [32]byte) -> int {
	for i in 0 ..< 32 {
		if a[i] != 0 {
			b := a[i]
			n := 0
			for b != 0 { n += 1; b >>= 1 }
			return (31 - i) * 8 + n
		}
	}
	return 0
}

// A 256-bit value from big-endian hex digits (up to 64, leading zeros may be
// omitted). ok=false on a bad digit or too many digits.
u256_parse_hex :: proc "contextless" (hex: string) -> (r: [32]byte, ok: bool) {
	h := hex
	if len(h) >= 2 && h[0] == '0' && (h[1] == 'x' || h[1] == 'X') { h = h[2:] }
	if len(h) == 0 || len(h) > 64 { return {}, false }
	for i in 0 ..< len(h) {
		c := h[len(h) - 1 - i]
		v: u8
		switch c {
		case '0' ..= '9': v = c - '0'
		case 'a' ..= 'f': v = c - 'a' + 10
		case 'A' ..= 'F': v = c - 'A' + 10
		case: return {}, false
		}
		r[31 - i / 2] |= v << (uint(i % 2) * 4)
	}
	return r, true
}

// For constants (a bad one yields zero; test_minimum_chain_work_constants checks them).
u256_from_hex :: proc "contextless" (hex: string) -> [32]byte {
	r, _ := u256_parse_hex(hex)
	return r
}

u256_from_u64 :: proc(v: u64) -> (r: [32]byte) {
	for i in 0 ..< 8 {
		r[31 - i] = byte(v >> (8 * uint(i)))
	}
	return
}

u256_low64 :: proc(a: [32]byte) -> (v: u64) {
	for i in 0 ..< 8 {
		v |= u64(a[31 - i]) << (8 * uint(i))
	}
	return
}

// Logical shifts on a big-endian 256-bit value; bits shifted out are lost.
u256_shr :: proc(a: [32]byte, n: int) -> (r: [32]byte) {
	if n >= 256 { return }
	bytes, bits := n / 8, uint(n % 8)
	for i := 31; i >= bytes; i -= 1 {
		v := u16(a[i - bytes]) >> bits
		if bits > 0 && i - bytes - 1 >= 0 {
			v |= u16(a[i - bytes - 1]) << (8 - bits)
		}
		r[i] = byte(v)
	}
	return
}

u256_shl :: proc(a: [32]byte, n: int) -> (r: [32]byte) {
	if n >= 256 { return }
	bytes, bits := n / 8, uint(n % 8)
	for i in 0 ..< 32 - bytes {
		v := u16(a[i + bytes]) << bits
		if bits > 0 && i + bytes + 1 < 32 {
			v |= u16(a[i + bytes + 1]) >> (8 - bits)
		}
		r[i] = byte(v)
	}
	return
}

// eCash legacy retarget (fork height up to ASERT activation): every 288
// blocks, the new target is the old one moved one seventh of the way toward
// the measured target — target * (6T + actual) / 7T, with `actual` clamped to
// [T/4, 4T], T = 288 * spacing.
calculate_next_work_required_ecash :: proc(first_time: u32, last_time: u32, current_bits: u32, params: ^Chain_Params) -> u32 {
	if params.pow_no_retargeting {
		return current_bits
	}
	timespan := i64(ECASH_RETARGET_INTERVAL) * i64(params.target_spacing)
	actual := i64(last_time) - i64(first_time)
	actual = clamp(actual, timespan / 4, timespan * 4)

	new_target := _u256_multiply_ratio(bits_to_target(current_bits), u64(6 * timespan + actual), u64(7 * timespan))
	if u256_compare(new_target, params.pow_limit) > 0 {
		new_target = params.pow_limit
	}
	return target_to_bits(new_target)
}

// aserti3-2d (Bitcoin Cash, 2020-11-15; https://reference.cash/protocol/forks/2020-11-15-asert),
// as used by eCash: the target for the block after a parent that is
// `height_diff` blocks above the anchor and whose timestamp is `time_diff`
// seconds after the anchor's PARENT. Half-life two days.
// Returns 0 for an invalid anchor (never a valid nBits).
// Line-for-line port of ecash-com/bitcoin CalculateASERTTarget.
calculate_asert_target :: proc(anchor_bits: u32, time_diff: i64, height_diff: i64, params: ^Chain_Params) -> u32 {
	anchor, ok := derive_target(anchor_bits, params)
	if !ok || height_diff < 0 || height_diff > i64(max(i32)) {
		return 0
	}
	HALF_LIFE :: i64(2 * 24 * 60 * 60)
	RADIX     :: i64(1 << 16)
	expected := i64(params.target_spacing) * (height_diff + 1)
	limit := params.pow_limit
	// Beyond 256 half-lives every positive 256-bit anchor reaches the same bound.
	if time_diff >= expected + 256 * HALF_LIFE { return target_to_bits(limit) }
	if time_diff <= expected - 256 * HALF_LIFE { return target_to_bits(u256_from_u64(1)) }

	// Division truncates toward zero; the arithmetic shift below then floors
	// the integer part (the fractional part is the low 16 bits as unsigned).
	exponent := (time_diff - expected) * RADIX / HALF_LIFE
	frac := u64(u16(exponent))
	factor := u64(RADIX) + ((195766423245049 * frac + 971821376 * frac * frac + 5127 * frac * frac * frac + (1 << 47)) >> 48)

	// Compact targets have at most 23 significant bits: set the trailing
	// zeros aside so mantissa * factor is exact and fits in 64 bits.
	anchor_shift := max(0, u256_bits(anchor) - 23)
	mantissa := u256_low64(u256_shr(anchor, anchor_shift))
	target := u256_from_u64(mantissa * factor)
	shift := int(exponent >> 16) + anchor_shift - 16
	if shift < 0 {
		target = u256_shr(target, -shift)
	} else {
		if shift >= 256 || u256_compare(target, u256_shr(limit, shift)) > 0 {
			return target_to_bits(limit)
		}
		target = u256_shl(target, shift)
	}
	if u256_is_zero(target) { target = u256_from_u64(1) }
	if u256_compare(target, limit) > 0 { target = limit }
	return target_to_bits(target)
}
