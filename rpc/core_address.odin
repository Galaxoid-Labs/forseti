package rpc

// Address decoding with Bitcoin Core's exact acceptance rules and error
// reporting: ports of DecodeBase58 / DecodeBase58Check (base58.cpp),
// bech32::Decode and bech32::LocateErrors (bech32.cpp) and DecodeDestination
// (key_io.cpp). validateaddress answers from this, so that an invalid address
// gets the same message — and the same positions of the wrong characters —
// that Core gives.

import "core:fmt"
import "core:strings"
import "../consensus"
import crypto "../crypto"

BASE58_CHARS :: "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BECH32_CHARS :: "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_CHECKSUM_SIZE :: 6
BECH32_CHAR_LIMIT :: 90

_is_space :: proc(c: byte) -> bool {
	return c == ' ' || (c >= '\t' && c <= '\r')
}

// Core's DecodeBase58: surrounding whitespace is allowed, each leading '1'
// is a zero byte, and the result may not exceed max_len bytes.
_base58_decode :: proc(str: string, max_len: int) -> (out: []byte, ok: bool) {
	if strings.index_byte(str, 0) >= 0 { return nil, false }
	s := str
	for len(s) > 0 && _is_space(s[0]) { s = s[1:] }
	zeroes := 0
	for len(s) > 0 && s[0] == '1' {
		zeroes += 1
		if zeroes > max_len { return nil, false }
		s = s[1:]
	}
	size := len(s) * 733 / 1000 + 1
	b256 := make([]byte, size, context.temp_allocator)
	length := 0
	for len(s) > 0 && !_is_space(s[0]) {
		carry := strings.index_byte(BASE58_CHARS, s[0])
		if carry < 0 { return nil, false }
		i := 0
		for j := size - 1; (carry != 0 || i < length) && j >= 0; j -= 1 {
			carry += 58 * int(b256[j])
			b256[j] = byte(carry % 256)
			carry /= 256
			i += 1
		}
		length = i
		if length + zeroes > max_len { return nil, false }
		s = s[1:]
	}
	for len(s) > 0 && _is_space(s[0]) { s = s[1:] }
	if len(s) != 0 { return nil, false }
	start := size - length
	for start < size && b256[start] == 0 { start += 1 }
	res := make([]byte, zeroes + size - start, context.temp_allocator)
	copy(res[zeroes:], b256[start:])
	return res, true
}

// Core's DecodeBase58Check: the payload without its 4-byte checksum.
_base58check_decode :: proc(str: string, max_len: int) -> (out: []byte, ok: bool) {
	raw, dec_ok := _base58_decode(str, max_len + 4)
	if !dec_ok || len(raw) < 4 { return nil, false }
	sum := crypto.sha256d(raw[:len(raw) - 4])
	for i in 0 ..< 4 {
		if raw[len(raw) - 4 + i] != sum[i] { return nil, false }
	}
	return raw[:len(raw) - 4], true
}

Bech32_Encoding :: enum {
	Invalid,
	Bech32,
	Bech32m,
}

_bech32_rev :: proc(c: byte) -> int {
	lower := c >= 'A' && c <= 'Z' ? c + 32 : c
	// Digits and letters only; '1', 'b', 'i', 'o' are not in the charset.
	return strings.index_byte(BECH32_CHARS, lower)
}

_bech32_polymod :: proc(values: []byte) -> u32 {
	c: u32 = 1
	for v in values {
		c0 := c >> 25
		c = ((c & 0x1ffffff) << 5) ~ u32(v)
		if c0 & 1 != 0 { c ~= 0x3b6a57b2 }
		if c0 & 2 != 0 { c ~= 0x26508e6d }
		if c0 & 4 != 0 { c ~= 0x1ea119fa }
		if c0 & 8 != 0 { c ~= 0x3d4233dd }
		if c0 & 16 != 0 { c ~= 0x2a1462b3 }
	}
	return c
}

_bech32_constant :: proc(e: Bech32_Encoding) -> u32 {
	return e == .Bech32 ? 1 : 0x2bc830a3
}

// hrp (expanded) followed by the data values, ready for the checksum.
_bech32_poly_input :: proc(hrp: string, values: []byte) -> []byte {
	out := make([]byte, 2 * len(hrp) + 1 + len(values), context.temp_allocator)
	for i in 0 ..< len(hrp) {
		out[i] = hrp[i] >> 5
		out[len(hrp) + 1 + i] = hrp[i] & 0x1f
	}
	copy(out[2 * len(hrp) + 1:], values)
	return out
}

// Positions of characters that break the case or range rules.
_bech32_check_characters :: proc(str: string) -> []int {
	errors := make([dynamic]int, 0, 4, context.temp_allocator)
	lower, upper := false, false
	for i in 0 ..< len(str) {
		c := str[i]
		switch {
		case c >= 'a' && c <= 'z':
			if upper { append(&errors, i) } else { lower = true }
		case c >= 'A' && c <= 'Z':
			if lower { append(&errors, i) } else { upper = true }
		case c < 33 || c > 126:
			append(&errors, i)
		}
	}
	return errors[:]
}

// Core's bech32::Decode. data excludes the checksum.
_bech32_decode :: proc(str: string) -> (enc: Bech32_Encoding, hrp: string, data: []byte) {
	if len(_bech32_check_characters(str)) > 0 { return }
	pos := strings.last_index_byte(str, '1')
	if len(str) > BECH32_CHAR_LIMIT { return }
	if pos <= 0 || pos + BECH32_CHECKSUM_SIZE >= len(str) { return }
	values := make([]byte, len(str) - 1 - pos, context.temp_allocator)
	for i in 0 ..< len(values) {
		rev := _bech32_rev(str[pos + 1 + i])
		if rev < 0 || str[pos + 1 + i] == '1' { return }
		values[i] = byte(rev)
	}
	hrp = strings.to_lower(str[:pos], context.temp_allocator)
	check := _bech32_polymod(_bech32_poly_input(hrp, values))
	switch check {
	case _bech32_constant(.Bech32): enc = .Bech32
	case _bech32_constant(.Bech32m): enc = .Bech32m
	case: return .Invalid, "", nil
	}
	return enc, hrp, values[:len(values) - BECH32_CHECKSUM_SIZE]
}

// GF(1024) exp/log tables and the syndrome constants used to locate errors
// (Core builds the same tables at compile time).
_GF1024_EXP: [1023]i16
_GF1024_LOG: [1024]i16
_BECH32_SYNDROME: [25]u32

@(init)
_init_bech32_tables :: proc "contextless" () {
	gf32_exp: [31]int
	gf32_log: [32]int
	gf32_exp[0] = 1
	gf32_log[0] = -1
	gf32_log[1] = 0
	v := 1
	for i in 1 ..< 31 {
		v = v << 1
		if v & 32 != 0 { v ~= 41 }
		gf32_exp[i] = v
		gf32_log[v] = i
	}
	_GF1024_EXP[0] = 1
	_GF1024_LOG[0] = -1
	_GF1024_LOG[1] = 0
	v = 1
	for i in 1 ..< 1023 {
		v0 := v & 31
		v1 := v >> 5
		v0n := v1 != 0 ? gf32_exp[(gf32_log[v1] + gf32_log[23]) % 31] : 0
		v1n := (v1 != 0 ? gf32_exp[(gf32_log[v1] + gf32_log[9]) % 31] : 0) ~ v0
		v = v1n << 5 | v0n
		_GF1024_EXP[i] = i16(v)
		_GF1024_LOG[v] = i16(i)
	}
	for k in 1 ..< 6 {
		for shift in 0 ..< 5 {
			b := int(_GF1024_LOG[1 << uint(shift)])
			c0 := u32(_GF1024_EXP[(997 * k + b) % 1023])
			c1 := u32(_GF1024_EXP[(998 * k + b) % 1023])
			c2 := u32(_GF1024_EXP[(999 * k + b) % 1023])
			_BECH32_SYNDROME[5 * (k - 1) + shift] = c2 << 20 | c1 << 10 | c0
		}
	}
}

_bech32_syndrome :: proc(residue: u32) -> u32 {
	low := residue & 0x1f
	result := low ~ (low << 10) ~ (low << 20)
	for i in 0 ..< 25 {
		if (residue >> uint(5 + i)) & 1 != 0 {
			result ~= _BECH32_SYNDROME[i]
		}
	}
	return result
}

// Core's bech32::LocateErrors: why a string is not valid Bech32, and where.
// For up to two substituted characters the positions are exact.
_bech32_locate_errors :: proc(str: string) -> (message: string, locations: []int) {
	if len(str) > BECH32_CHAR_LIMIT {
		locs := make([]int, len(str) - BECH32_CHAR_LIMIT, context.temp_allocator)
		for i in 0 ..< len(locs) { locs[i] = BECH32_CHAR_LIMIT + i }
		return "Bech32 string too long", locs
	}
	if bad := _bech32_check_characters(str); len(bad) > 0 {
		return "Invalid character or mixed case", bad
	}
	pos := strings.last_index_byte(str, '1')
	if pos < 0 {
		return "Missing separator", nil
	}
	if pos == 0 || pos + BECH32_CHECKSUM_SIZE >= len(str) {
		locs := make([]int, 1, context.temp_allocator)
		locs[0] = pos
		return "Invalid separator position", locs
	}
	hrp := strings.to_lower(str[:pos], context.temp_allocator)
	length := len(str) - 1 - pos
	values := make([]byte, length, context.temp_allocator)
	for i in pos + 1 ..< len(str) {
		rev := _bech32_rev(str[i])
		if rev < 0 || str[i] == '1' {
			locs := make([]int, 1, context.temp_allocator)
			locs[0] = i
			return "Invalid Base 32 character", locs
		}
		values[i - pos - 1] = byte(rev)
	}

	error_locations: []int
	error_encoding := Bech32_Encoding.Invalid
	for encoding in ([2]Bech32_Encoding{.Bech32, .Bech32m}) {
		possible := make([dynamic]int, 0, 2, context.temp_allocator)
		residue := _bech32_polymod(_bech32_poly_input(hrp, values)) ~ _bech32_constant(encoding)
		if residue == 0 {
			return "", nil
		}
		syn := _bech32_syndrome(residue)
		s0 := int(syn & 0x3ff)
		s1 := int((syn >> 10) & 0x3ff)
		s2 := int(syn >> 20)
		l_s0 := int(_GF1024_LOG[s0])
		l_s1 := int(_GF1024_LOG[s1])
		l_s2 := int(_GF1024_LOG[s2])
		if l_s0 != -1 && l_s1 != -1 && l_s2 != -1 && (2 * l_s1 - l_s2 - l_s0 + 2046) % 1023 == 0 {
			// One error.
			p1 := (l_s1 - l_s0 + 1023) % 1023
			l_e1 := l_s0 + (1023 - 997) * p1
			if p1 < length && l_e1 % 33 == 0 {
				append(&possible, len(str) - p1 - 1)
			}
		} else {
			// Two errors: try every position for the first.
			for p1 in 0 ..< length {
				s2_s1p1 := s2 ~ (s1 == 0 ? 0 : int(_GF1024_EXP[(l_s1 + p1) % 1023]))
				if s2_s1p1 == 0 { continue }
				l_s2_s1p1 := int(_GF1024_LOG[s2_s1p1])
				s1_s0p1 := s1 ~ (s0 == 0 ? 0 : int(_GF1024_EXP[(l_s0 + p1) % 1023]))
				if s1_s0p1 == 0 { continue }
				l_s1_s0p1 := int(_GF1024_LOG[s1_s0p1])
				p2 := (l_s2_s1p1 - l_s1_s0p1 + 1023) % 1023
				if p2 >= length || p1 == p2 { continue }
				s1_s0p2 := s1 ~ (s0 == 0 ? 0 : int(_GF1024_EXP[(l_s0 + p2) % 1023]))
				if s1_s0p2 == 0 { continue }
				l_s1_s0p2 := int(_GF1024_LOG[s1_s0p2])
				inv_p1_p2 := 1023 - int(_GF1024_LOG[int(_GF1024_EXP[p1]) ~ int(_GF1024_EXP[p2])])
				l_e2 := l_s1_s0p1 + inv_p1_p2 + (1023 - 997) * p2
				if l_e2 % 33 != 0 { continue }
				l_e1 := l_s1_s0p2 + inv_p1_p2 + (1023 - 997) * p1
				if l_e1 % 33 != 0 { continue }
				if p1 > p2 {
					append(&possible, len(str) - p1 - 1)
					append(&possible, len(str) - p2 - 1)
				} else {
					append(&possible, len(str) - p2 - 1)
					append(&possible, len(str) - p1 - 1)
				}
				break
			}
		}
		if len(error_locations) == 0 || (len(possible) > 0 && len(possible) < len(error_locations)) {
			error_locations = possible[:]
			if len(error_locations) > 0 { error_encoding = encoding }
		}
	}
	switch error_encoding {
	case .Bech32m: message = "Invalid Bech32m checksum"
	case .Bech32: message = "Invalid Bech32 checksum"
	case .Invalid: message = "Invalid checksum"
	}
	return message, error_locations
}

Destination_Kind :: enum {
	None,
	PKH,
	SH,
	Witness_V0_Keyhash,
	Witness_V0_Scripthash,
	Taproot,
	Anchor,
	Witness_Unknown,
}

Destination :: struct {
	kind:    Destination_Kind,
	version: int, // witness version
	program: []byte, // hash or witness program
}

// Core's DecodeDestination.
_decode_destination :: proc(str: string, params: ^consensus.Chain_Params) -> (dest: Destination, error: string, locations: []int) {
	hrp := params.bech32_hrp
	is_bech32 := len(str) >= len(hrp) && strings.to_lower(str[:len(hrp)], context.temp_allocator) == hrp
	if !is_bech32 {
		if data, ok := _base58check_decode(str, 21); ok {
			is_pkh := len(data) >= 1 && data[0] == params.p2pkh_prefix
			is_sh := len(data) >= 1 && data[0] == params.p2sh_prefix
			if len(data) == 21 && is_pkh { return {.PKH, 0, data[1:]}, "", nil }
			if len(data) == 21 && is_sh { return {.SH, 0, data[1:]}, "", nil }
			if is_pkh || is_sh {
				return {}, "Invalid length for Base58 address (P2PKH or P2SH)", nil
			}
			return {}, "Invalid or unsupported Base58-encoded address.", nil
		}
		if _, ok := _base58_decode(str, 100); !ok {
			return {}, "Invalid or unsupported Segwit (Bech32) or Base58 encoding.", nil
		}
		return {}, "Invalid checksum or length of Base58 address (P2PKH or P2SH)", nil
	}

	enc, dec_hrp, values := _bech32_decode(str)
	if enc == .Invalid {
		msg, locs := _bech32_locate_errors(str)
		return {}, msg, locs
	}
	if len(values) == 0 {
		return {}, "Empty Bech32 data section", nil
	}
	if dec_hrp != hrp {
		return {}, fmt.tprintf("Invalid or unsupported prefix for Segwit (Bech32) address (expected %s, got %s).", hrp, dec_hrp), nil
	}
	version := int(values[0])
	if version == 0 && enc != .Bech32 {
		return {}, "Version 0 witness address must use Bech32 checksum", nil
	}
	if version != 0 && enc != .Bech32m {
		return {}, "Version 1+ witness address must use Bech32m checksum", nil
	}
	// 5-bit groups to bytes, no padding allowed beyond zero bits.
	prog := make([dynamic]byte, 0, len(values) * 5 / 8, context.temp_allocator)
	acc, bits: u32
	for v in values[1:] {
		acc = (acc << 5 | u32(v)) & 0xfff
		bits += 5
		for bits >= 8 {
			bits -= 8
			append(&prog, byte(acc >> bits))
		}
	}
	if bits >= 5 || (acc << (8 - bits)) & 0xff != 0 {
		return {}, "Invalid padding in Bech32 data section", nil
	}
	unit := len(prog) == 1 ? "byte" : "bytes"
	if version == 0 {
		if len(prog) == 20 { return {.Witness_V0_Keyhash, 0, prog[:]}, "", nil }
		if len(prog) == 32 { return {.Witness_V0_Scripthash, 0, prog[:]}, "", nil }
		return {}, fmt.tprintf("Invalid Bech32 v0 address program size (%d %s), per BIP141", len(prog), unit), nil
	}
	if version == 1 && len(prog) == 32 {
		return {.Taproot, 1, prog[:]}, "", nil
	}
	if version == 1 && len(prog) == 2 && prog[0] == 0x4e && prog[1] == 0x73 {
		return {.Anchor, 1, prog[:]}, "", nil
	}
	if version > 16 {
		return {}, "Invalid Bech32 address witness version", nil
	}
	if len(prog) < 2 || len(prog) > 40 {
		return {}, fmt.tprintf("Invalid Bech32 address program size (%d %s)", len(prog), unit), nil
	}
	return {.Witness_Unknown, version, prog[:]}, "", nil
}

// The scriptPubKey paying to a decoded destination.
_destination_script :: proc(d: Destination) -> []byte {
	#partial switch d.kind {
	case .PKH:
		spk := make([]byte, 25, context.temp_allocator)
		spk[0], spk[1], spk[2] = 0x76, 0xa9, 0x14
		copy(spk[3:23], d.program)
		spk[23], spk[24] = 0x88, 0xac
		return spk
	case .SH:
		spk := make([]byte, 23, context.temp_allocator)
		spk[0], spk[1] = 0xa9, 0x14
		copy(spk[2:22], d.program)
		spk[22] = 0x87
		return spk
	case .None:
		return nil
	}
	spk := make([]byte, 2 + len(d.program), context.temp_allocator)
	spk[0] = d.version == 0 ? 0x00 : byte(0x50 + d.version)
	spk[1] = byte(len(d.program))
	copy(spk[2:], d.program)
	return spk
}

// Core's EncodeDestination: the canonical spelling of the address.
_destination_address :: proc(d: Destination, params: ^consensus.Chain_Params) -> string {
	#partial switch d.kind {
	case .PKH: return crypto.base58check_encode(params.p2pkh_prefix, d.program)
	case .SH: return crypto.base58check_encode(params.p2sh_prefix, d.program)
	case .None: return ""
	}
	return crypto.bech32_encode(params.bech32_hrp, d.version, d.program)
}
