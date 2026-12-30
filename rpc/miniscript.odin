package rpc

// Miniscript, P2WSH context: script → expression → text.
//
// A port of the decoding half of Bitcoin Core's script/miniscript.{h,cpp}
// (v30): DecomposeScript, DecodeScript, the type system (ComputeType), the
// op-count and stack-size bounds, the sanity test and ToString. It exists so
// that decodescript can describe the P2WSH form of a script the way Core does
// ("wsh(and_v(v:pk(K),older(144)))"); nothing here is consensus or policy.
//
// Not ported: parsing from text, satisfaction, and the tapscript context.

import "core:fmt"
import "core:strings"

Ms_Frag :: enum u8 {
	Just_0, Just_1, Pk_K, Pk_H, Older, After, Sha256, Hash256, Ripemd160, Hash160,
	Wrap_A, Wrap_S, Wrap_C, Wrap_D, Wrap_V, Wrap_J, Wrap_N,
	And_V, And_B, Or_B, Or_C, Or_D, Or_I, Andor, Thresh, Multi,
}

// Type properties as a bit set, one bit per letter of MS_TYPE_LETTERS.
Ms_Type :: distinct u32
MS_TYPE_LETTERS :: "BVKWzonduefsmxghijk"

_mst :: proc(letters: string) -> (t: Ms_Type) {
	for ch in letters {
		idx := strings.index_rune(MS_TYPE_LETTERS, ch)
		assert(idx >= 0)
		t |= Ms_Type(1) << uint(idx)
	}
	return
}

// Core's `a << b`: a has every property of b.
_ms_has :: proc(a: Ms_Type, letters: string) -> bool {
	b := _mst(letters)
	return a & b == b
}

_ms_if :: proc(letters: string, cond: bool) -> Ms_Type {
	return cond ? _mst(letters) : 0
}

_ms_tif :: proc(t: Ms_Type, cond: bool) -> Ms_Type {
	return cond ? t : 0
}

// Core's MaxInt: an optional maximum.
Ms_Max :: struct {
	valid: bool,
	value: i64,
}

_mx :: proc(v: i64) -> Ms_Max { return {true, v} }

_mx_add :: proc(a, b: Ms_Max) -> Ms_Max {
	if !a.valid || !b.valid { return {} }
	return {true, a.value + b.value}
}

_mx_or :: proc(a, b: Ms_Max) -> Ms_Max {
	if !a.valid { return b }
	if !b.valid { return a }
	return {true, max(a.value, b.value)}
}

// Core's SatInfo: a set of execution traces, by net stack effect.
Ms_Sat :: struct {
	valid:   bool,
	netdiff: i32,
	exec:    i32,
}

_si :: proc(netdiff, exec: i32) -> Ms_Sat { return {true, netdiff, exec} }

_si_add :: proc(a, b: Ms_Sat) -> Ms_Sat {
	if !a.valid || !b.valid { return {} }
	return {true, a.netdiff + b.netdiff, max(b.exec, b.netdiff + a.exec)}
}

_si_or :: proc(a, b: Ms_Sat) -> Ms_Sat {
	if !a.valid { return b }
	if !b.valid { return a }
	return {true, max(a.netdiff, b.netdiff), max(a.exec, b.exec)}
}

_si_sum :: proc(parts: ..Ms_Sat) -> Ms_Sat {
	acc := parts[0]
	for p in parts[1:] {
		acc = _si_add(acc, p)
	}
	return acc
}

MS_PUSH :: Ms_Sat{true, -1, 0}
MS_NOP :: Ms_Sat{true, 0, 0} // also a hash opcode, OP_0NOTEQUAL, the empty script
MS_BIN :: Ms_Sat{true, 1, 1} // OP_IF/NOTIF, binary operators, OP_EQUAL, OP_CHECKSIG, OP_VERIFY
MS_EQUALVERIFY :: Ms_Sat{true, 2, 2}

Ms_Node :: struct {
	frag:      Ms_Frag,
	k:         u32,
	data:      []byte,
	keys:      [][]byte,
	subs:      []^Ms_Node,
	typ:       Ms_Type,
	ops_count: i64,
	ops_sat:   Ms_Max,
	ops_dsat:  Ms_Max,
	ss_sat:    Ms_Sat,
	ss_dsat:   Ms_Sat,
}

MS_MAX_SCRIPT_SIZE :: 3600 // MAX_STANDARD_P2WSH_SCRIPT_SIZE
MS_MAX_OPS :: 201 // MAX_OPS_PER_SCRIPT
MS_MAX_STACK_ITEMS :: 100 // MAX_STANDARD_P2WSH_STACK_ITEMS

// g/h and i/j are the two kinds of relative and absolute timelock; mixing
// kinds in one spending path loses the k property.
_ms_timelock_conflict :: proc(x, y: Ms_Type) -> bool {
	return (_ms_has(x, "g") && _ms_has(y, "h")) || (_ms_has(x, "h") && _ms_has(y, "g")) ||
	       (_ms_has(x, "i") && _ms_has(y, "j")) || (_ms_has(x, "j") && _ms_has(y, "i"))
}

// Core's ComputeType + SanitizeType (P2WSH context).
_ms_type :: proc(n: ^Ms_Node) -> Ms_Type {
	x, y, z: Ms_Type
	if len(n.subs) > 0 { x = n.subs[0].typ }
	if len(n.subs) > 1 { y = n.subs[1].typ }
	if len(n.subs) > 2 { z = n.subs[2].typ }
	t: Ms_Type
	switch n.frag {
	case .Pk_K: t = _mst("Konudemsxk")
	case .Pk_H: t = _mst("Knudemsxk")
	case .Older:
		relative_time := n.k & (1 << 22) != 0 // SEQUENCE_LOCKTIME_TYPE_FLAG
		t = _ms_if("g", relative_time) | _ms_if("h", !relative_time) | _mst("Bzfmxk")
	case .After:
		t = _ms_if("i", n.k >= 500_000_000) | _ms_if("j", n.k < 500_000_000) | _mst("Bzfmxk")
	case .Sha256, .Ripemd160, .Hash256, .Hash160: t = _mst("Bonudmk")
	case .Just_1: t = _mst("Bzufmxk")
	case .Just_0: t = _mst("Bzudemsxk")
	case .Wrap_A:
		t = _ms_if("W", _ms_has(x, "B")) | (x & _mst("ghijk")) | (x & _mst("udfems")) | _mst("x")
	case .Wrap_S:
		t = _ms_if("W", _ms_has(x, "Bo")) | (x & _mst("ghijk")) | (x & _mst("udfemsx"))
	case .Wrap_C:
		t = _ms_if("B", _ms_has(x, "K")) | (x & _mst("ghijk")) | (x & _mst("ondfem")) | _mst("us")
	case .Wrap_D:
		t = _ms_if("B", _ms_has(x, "Vz")) | _ms_if("o", _ms_has(x, "z")) | _ms_if("e", _ms_has(x, "f")) |
		    (x & _mst("ghijk")) | (x & _mst("ms")) | _mst("ndx")
	case .Wrap_V:
		t = _ms_if("V", _ms_has(x, "B")) | (x & _mst("ghijk")) | (x & _mst("zonms")) | _mst("fx")
	case .Wrap_J:
		t = _ms_if("B", _ms_has(x, "Bn")) | _ms_if("e", _ms_has(x, "f")) | (x & _mst("ghijk")) |
		    (x & _mst("oums")) | _mst("ndx")
	case .Wrap_N:
		t = (x & _mst("ghijk")) | (x & _mst("Bzondfems")) | _mst("ux")
	case .And_V:
		t = _ms_tif(y & _mst("KVB"), _ms_has(x, "V")) |
		    (x & _mst("n")) | _ms_tif(y & _mst("n"), _ms_has(x, "z")) |
		    _ms_tif((x | y) & _mst("o"), _ms_has(x | y, "z")) |
		    (x & y & _mst("dmz")) |
		    ((x | y) & _mst("s")) |
		    _ms_if("f", _ms_has(y, "f") || _ms_has(x, "s")) |
		    (y & _mst("ux")) |
		    ((x | y) & _mst("ghij")) |
		    _ms_if("k", _ms_has(x & y, "k") && !_ms_timelock_conflict(x, y))
	case .And_B:
		t = _ms_tif(x & _mst("B"), _ms_has(y, "W")) |
		    _ms_tif((x | y) & _mst("o"), _ms_has(x | y, "z")) |
		    (x & _mst("n")) | _ms_tif(y & _mst("n"), _ms_has(x, "z")) |
		    _ms_tif(x & y & _mst("e"), _ms_has(x & y, "s")) |
		    (x & y & _mst("dzm")) |
		    _ms_if("f", _ms_has(x & y, "f") || _ms_has(x, "sf") || _ms_has(y, "sf")) |
		    ((x | y) & _mst("s")) |
		    _mst("ux") |
		    ((x | y) & _mst("ghij")) |
		    _ms_if("k", _ms_has(x & y, "k") && !_ms_timelock_conflict(x, y))
	case .Or_B:
		t = _ms_if("B", _ms_has(x, "Bd") && _ms_has(y, "Wd")) |
		    _ms_tif((x | y) & _mst("o"), _ms_has(x | y, "z")) |
		    _ms_tif(x & y & _mst("m"), _ms_has(x | y, "s") && _ms_has(x & y, "e")) |
		    (x & y & _mst("zse")) |
		    _mst("dux") |
		    ((x | y) & _mst("ghij")) |
		    (x & y & _mst("k"))
	case .Or_D:
		t = _ms_tif(y & _mst("B"), _ms_has(x, "Bdu")) |
		    _ms_tif(x & _mst("o"), _ms_has(y, "z")) |
		    _ms_tif(x & y & _mst("m"), _ms_has(x, "e") && _ms_has(x | y, "s")) |
		    (x & y & _mst("zs")) |
		    (y & _mst("ufde")) |
		    _mst("x") |
		    ((x | y) & _mst("ghij")) |
		    (x & y & _mst("k"))
	case .Or_C:
		t = _ms_tif(y & _mst("V"), _ms_has(x, "Bdu")) |
		    _ms_tif(x & _mst("o"), _ms_has(y, "z")) |
		    _ms_tif(x & y & _mst("m"), _ms_has(x, "e") && _ms_has(x | y, "s")) |
		    (x & y & _mst("zs")) |
		    _mst("fx") |
		    ((x | y) & _mst("ghij")) |
		    (x & y & _mst("k"))
	case .Or_I:
		t = (x & y & _mst("VBKufs")) |
		    _ms_if("o", _ms_has(x & y, "z")) |
		    _ms_tif((x | y) & _mst("e"), _ms_has(x | y, "f")) |
		    _ms_tif(x & y & _mst("m"), _ms_has(x | y, "s")) |
		    ((x | y) & _mst("d")) |
		    _mst("x") |
		    ((x | y) & _mst("ghij")) |
		    (x & y & _mst("k"))
	case .Andor:
		t = _ms_tif(y & z & _mst("BKV"), _ms_has(x, "Bdu")) |
		    (x & y & z & _mst("z")) |
		    _ms_tif((x | (y & z)) & _mst("o"), _ms_has(x | (y & z), "z")) |
		    (y & z & _mst("u")) |
		    _ms_tif(z & _mst("f"), _ms_has(x, "s") || _ms_has(y, "f")) |
		    (z & _mst("d")) |
		    _ms_tif(z & _mst("e"), _ms_has(x, "s") || _ms_has(y, "f")) |
		    _ms_tif(x & y & z & _mst("m"), _ms_has(x, "e") && _ms_has(x | y | z, "s")) |
		    (z & (x | y) & _mst("s")) |
		    _mst("x") |
		    ((x | y | z) & _mst("ghij")) |
		    _ms_if("k", _ms_has(x & y & z, "k") && !_ms_timelock_conflict(x, y))
	case .Multi: t = _mst("Bnudemsk")
	case .Thresh:
		all_e, all_m := true, true
		args, num_s := 0, 0
		acc_tl := _mst("k")
		for sub, i in n.subs {
			st := sub.typ
			if !_ms_has(st, i > 0 ? "Wdu" : "Bdu") { return 0 }
			if !_ms_has(st, "e") { all_e = false }
			if !_ms_has(st, "m") { all_m = false }
			if _ms_has(st, "s") { num_s += 1 }
			args += _ms_has(st, "z") ? 0 : _ms_has(st, "o") ? 1 : 2
			acc_tl = ((acc_tl | st) & _mst("ghij")) |
			         _ms_if("k", _ms_has(acc_tl & st, "k") && (n.k <= 1 || !_ms_timelock_conflict(acc_tl, st)))
		}
		n_subs := len(n.subs)
		t = _mst("Bdu") |
		    _ms_if("z", args == 0) |
		    _ms_if("o", args == 1) |
		    _ms_if("e", all_e && num_s == n_subs) |
		    _ms_if("m", all_e && all_m && num_s >= n_subs - int(n.k)) |
		    _ms_if("s", num_s >= n_subs - int(n.k) + 1) |
		    acc_tl
	}
	// SanitizeType: without a base type the rest is meaningless.
	if t & _mst("KVBW") == 0 { return 0 }
	return t
}

// Core's CalcOps.
_ms_ops :: proc(n: ^Ms_Node) {
	s := n.subs
	switch n.frag {
	case .Just_1: n.ops_count, n.ops_sat, n.ops_dsat = 0, _mx(0), {}
	case .Just_0: n.ops_count, n.ops_sat, n.ops_dsat = 0, {}, _mx(0)
	case .Pk_K: n.ops_count, n.ops_sat, n.ops_dsat = 0, _mx(0), _mx(0)
	case .Pk_H: n.ops_count, n.ops_sat, n.ops_dsat = 3, _mx(0), _mx(0)
	case .Older, .After: n.ops_count, n.ops_sat, n.ops_dsat = 1, _mx(0), {}
	case .Sha256, .Ripemd160, .Hash256, .Hash160: n.ops_count, n.ops_sat, n.ops_dsat = 4, _mx(0), {}
	case .And_V:
		n.ops_count = s[0].ops_count + s[1].ops_count
		n.ops_sat = _mx_add(s[0].ops_sat, s[1].ops_sat)
		n.ops_dsat = {}
	case .And_B:
		n.ops_count = 1 + s[0].ops_count + s[1].ops_count
		n.ops_sat = _mx_add(s[0].ops_sat, s[1].ops_sat)
		n.ops_dsat = _mx_add(s[0].ops_dsat, s[1].ops_dsat)
	case .Or_B:
		n.ops_count = 1 + s[0].ops_count + s[1].ops_count
		n.ops_sat = _mx_or(_mx_add(s[0].ops_sat, s[1].ops_dsat), _mx_add(s[1].ops_sat, s[0].ops_dsat))
		n.ops_dsat = _mx_add(s[0].ops_dsat, s[1].ops_dsat)
	case .Or_D:
		n.ops_count = 3 + s[0].ops_count + s[1].ops_count
		n.ops_sat = _mx_or(s[0].ops_sat, _mx_add(s[1].ops_sat, s[0].ops_dsat))
		n.ops_dsat = _mx_add(s[0].ops_dsat, s[1].ops_dsat)
	case .Or_C:
		n.ops_count = 2 + s[0].ops_count + s[1].ops_count
		n.ops_sat = _mx_or(s[0].ops_sat, _mx_add(s[1].ops_sat, s[0].ops_dsat))
		n.ops_dsat = {}
	case .Or_I:
		n.ops_count = 3 + s[0].ops_count + s[1].ops_count
		n.ops_sat = _mx_or(s[0].ops_sat, s[1].ops_sat)
		n.ops_dsat = _mx_or(s[0].ops_dsat, s[1].ops_dsat)
	case .Andor:
		n.ops_count = 3 + s[0].ops_count + s[1].ops_count + s[2].ops_count
		n.ops_sat = _mx_or(_mx_add(s[1].ops_sat, s[0].ops_sat), _mx_add(s[0].ops_dsat, s[2].ops_sat))
		n.ops_dsat = _mx_add(s[0].ops_dsat, s[2].ops_dsat)
	case .Multi:
		n.ops_count, n.ops_sat, n.ops_dsat = 1, _mx(i64(len(n.keys))), _mx(i64(len(n.keys)))
	case .Wrap_S, .Wrap_C, .Wrap_N:
		n.ops_count, n.ops_sat, n.ops_dsat = 1 + s[0].ops_count, s[0].ops_sat, s[0].ops_dsat
	case .Wrap_A:
		n.ops_count, n.ops_sat, n.ops_dsat = 2 + s[0].ops_count, s[0].ops_sat, s[0].ops_dsat
	case .Wrap_D:
		n.ops_count, n.ops_sat, n.ops_dsat = 3 + s[0].ops_count, s[0].ops_sat, _mx(0)
	case .Wrap_J:
		n.ops_count, n.ops_sat, n.ops_dsat = 4 + s[0].ops_count, s[0].ops_sat, _mx(0)
	case .Wrap_V:
		n.ops_count = s[0].ops_count + (_ms_has(s[0].typ, "x") ? 1 : 0)
		n.ops_sat = s[0].ops_sat
		n.ops_dsat = {}
	case .Thresh:
		count: i64
		sats := make([dynamic]Ms_Max, 0, len(s) + 1, context.temp_allocator)
		append(&sats, _mx(0))
		for sub in s {
			count += sub.ops_count + 1
			next := make([dynamic]Ms_Max, 0, len(sats) + 1, context.temp_allocator)
			append(&next, _mx_add(sats[0], sub.ops_dsat))
			for j in 1 ..< len(sats) {
				append(&next, _mx_or(_mx_add(sats[j], sub.ops_dsat), _mx_add(sats[j - 1], sub.ops_sat)))
			}
			append(&next, _mx_add(sats[len(sats) - 1], sub.ops_sat))
			sats = next
		}
		n.ops_count, n.ops_sat, n.ops_dsat = count, sats[n.k], sats[0]
	}
}

// Core's CalcStackSize.
_ms_stack :: proc(n: ^Ms_Node) {
	s := n.subs
	switch n.frag {
	case .Just_0: n.ss_sat, n.ss_dsat = {}, MS_PUSH
	case .Just_1: n.ss_sat, n.ss_dsat = MS_PUSH, {}
	case .Older, .After: n.ss_sat, n.ss_dsat = _si_add(MS_PUSH, MS_NOP), {}
	case .Pk_K: n.ss_sat, n.ss_dsat = MS_PUSH, MS_PUSH
	case .Pk_H:
		both := _si_sum(MS_PUSH, MS_NOP, MS_PUSH, MS_EQUALVERIFY)
		n.ss_sat, n.ss_dsat = both, both
	case .Sha256, .Ripemd160, .Hash256, .Hash160:
		n.ss_sat = _si_sum(MS_PUSH, MS_PUSH, MS_EQUALVERIFY, MS_NOP, MS_PUSH, MS_BIN)
		n.ss_dsat = {}
	case .Andor:
		x, y, z := s[0], s[1], s[2]
		n.ss_sat = _si_or(_si_sum(x.ss_sat, MS_BIN, y.ss_sat), _si_sum(x.ss_dsat, MS_BIN, z.ss_sat))
		n.ss_dsat = _si_sum(x.ss_dsat, MS_BIN, z.ss_dsat)
	case .And_V:
		n.ss_sat, n.ss_dsat = _si_add(s[0].ss_sat, s[1].ss_sat), {}
	case .And_B:
		n.ss_sat = _si_sum(s[0].ss_sat, s[1].ss_sat, MS_BIN)
		n.ss_dsat = _si_sum(s[0].ss_dsat, s[1].ss_dsat, MS_BIN)
	case .Or_B:
		x, y := s[0], s[1]
		n.ss_sat = _si_add(_si_or(_si_add(x.ss_sat, y.ss_dsat), _si_add(x.ss_dsat, y.ss_sat)), MS_BIN)
		n.ss_dsat = _si_sum(x.ss_dsat, y.ss_dsat, MS_BIN)
	case .Or_C:
		x, y := s[0], s[1]
		n.ss_sat = _si_or(_si_add(x.ss_sat, MS_BIN), _si_sum(x.ss_dsat, MS_BIN, y.ss_sat))
		n.ss_dsat = {}
	case .Or_D:
		x, y := s[0], s[1]
		// OP_IFDUP duplicates only a true top element.
		n.ss_sat = _si_or(_si_sum(x.ss_sat, MS_PUSH, MS_BIN), _si_sum(x.ss_dsat, MS_NOP, MS_BIN, y.ss_sat))
		n.ss_dsat = _si_sum(x.ss_dsat, MS_NOP, MS_BIN, y.ss_dsat)
	case .Or_I:
		x, y := s[0], s[1]
		n.ss_sat = _si_add(MS_BIN, _si_or(x.ss_sat, y.ss_sat))
		n.ss_dsat = _si_add(MS_BIN, _si_or(x.ss_dsat, y.ss_dsat))
	case .Multi:
		both := _si(i32(n.k), i32(int(n.k) + len(n.keys) + 2))
		n.ss_sat, n.ss_dsat = both, both
	case .Wrap_A, .Wrap_N, .Wrap_S:
		n.ss_sat, n.ss_dsat = s[0].ss_sat, s[0].ss_dsat
	case .Wrap_C:
		n.ss_sat, n.ss_dsat = _si_add(s[0].ss_sat, MS_BIN), _si_add(s[0].ss_dsat, MS_BIN)
	case .Wrap_D:
		n.ss_sat = _si_sum(MS_PUSH, MS_BIN, s[0].ss_sat)
		n.ss_dsat = _si_add(MS_PUSH, MS_BIN)
	case .Wrap_V:
		n.ss_sat, n.ss_dsat = _si_add(s[0].ss_sat, MS_BIN), {}
	case .Wrap_J:
		n.ss_sat = _si_sum(MS_PUSH, MS_NOP, MS_BIN, s[0].ss_sat)
		n.ss_dsat = _si_sum(MS_PUSH, MS_NOP, MS_BIN)
	case .Thresh:
		sats := make([dynamic]Ms_Sat, 0, len(s) + 1, context.temp_allocator)
		append(&sats, _si(0, 0))
		for sub, i in s {
			add := i > 0 ? MS_BIN : _si(0, 0)
			next := make([dynamic]Ms_Sat, 0, len(sats) + 1, context.temp_allocator)
			append(&next, _si_sum(sats[0], sub.ss_dsat, add))
			for j in 1 ..< len(sats) {
				append(&next, _si_add(_si_or(_si_add(sats[j], sub.ss_dsat), _si_add(sats[j - 1], sub.ss_sat)), add))
			}
			append(&next, _si_sum(sats[len(sats) - 1], sub.ss_sat, add))
			sats = next
		}
		n.ss_sat = _si_sum(sats[n.k], MS_PUSH, MS_BIN)
		n.ss_dsat = _si_sum(sats[0], MS_PUSH, MS_BIN)
	}
}

_ms_make :: proc(frag: Ms_Frag, subs: []^Ms_Node = nil, keys: [][]byte = nil, data: []byte = nil, k: u32 = 0) -> ^Ms_Node {
	n := new(Ms_Node, context.temp_allocator)
	n.frag, n.subs, n.keys, n.data, n.k = frag, subs, keys, data, k
	_ms_ops(n)
	_ms_stack(n)
	n.typ = _ms_type(n)
	return n
}

_ms_subs :: proc(nodes: ..^Ms_Node) -> []^Ms_Node {
	out := make([]^Ms_Node, len(nodes), context.temp_allocator)
	copy(out, nodes)
	return out
}

// One script element: an opcode and, for pushes, its data.
Ms_Op :: struct {
	op:   byte,
	data: []byte,
}

// Core's CheckMinimalPush for a push made with opcode 0x01..0x4e.
_ms_minimal_push :: proc(data: []byte, op: byte) -> bool {
	switch {
	case len(data) == 0: return false // should have been OP_0
	case len(data) == 1 && data[0] >= 1 && data[0] <= 16: return false // OP_1..OP_16
	case len(data) == 1 && data[0] == 0x81: return false // OP_1NEGATE
	case len(data) <= 75: return int(op) == len(data)
	case len(data) <= 255: return op == 0x4c
	case len(data) <= 65535: return op == 0x4d
	}
	return true
}

// Core's DecomposeScript: split into elements (OP_n as numbers, the *VERIFY
// opcodes as two), refuse non-minimal pushes, and reverse.
_ms_decompose :: proc(spk: []byte) -> (out: []Ms_Op, ok: bool) {
	list := make([dynamic]Ms_Op, 0, len(spk), context.temp_allocator)
	pos := 0
	for pos < len(spk) {
		op := spk[pos]
		pos += 1
		data: []byte
		if op <= 0x4e {
			n := 0
			switch {
			case op < 0x4c:
				n = int(op)
			case op == 0x4c:
				if pos + 1 > len(spk) { return nil, false }
				n = int(spk[pos])
				pos += 1
			case op == 0x4d:
				if pos + 2 > len(spk) { return nil, false }
				n = int(spk[pos]) | int(spk[pos + 1]) << 8
				pos += 2
			case:
				if pos + 4 > len(spk) { return nil, false }
				n = int(spk[pos]) | int(spk[pos + 1]) << 8 | int(spk[pos + 2]) << 16 | int(spk[pos + 3]) << 24
				pos += 4
			}
			if n < 0 || pos + n > len(spk) { return nil, false }
			data = spk[pos:pos + n]
			pos += n
		}
		switch {
		case op >= 0x51 && op <= 0x60:
			one := make([]byte, 1, context.temp_allocator)
			one[0] = op - 0x50
			data = one
		case op == 0xad: // OP_CHECKSIGVERIFY
			append(&list, Ms_Op{0xac, nil})
			op = 0x69
		case op == 0xaf: // OP_CHECKMULTISIGVERIFY
			append(&list, Ms_Op{0xae, nil})
			op = 0x69
		case op == 0x88: // OP_EQUALVERIFY
			append(&list, Ms_Op{0x87, nil})
			op = 0x69
		case op == 0x9d: // OP_NUMEQUALVERIFY
			append(&list, Ms_Op{0x9c, nil})
			op = 0x69
		case op > 0x00 && op <= 0x4e:
			if !_ms_minimal_push(data, op) { return nil, false }
		case pos < len(spk) && (op == 0xac || op == 0xae || op == 0x87 || op == 0x9c) && spk[pos] == 0x69:
			return nil, false // must be written as the combined *VERIFY opcode
		}
		append(&list, Ms_Op{op, data})
	}
	for i, j := 0, len(list) - 1; i < j; i, j = i + 1, j - 1 {
		list[i], list[j] = list[j], list[i]
	}
	return list[:], true
}

// Core's ParseScriptNumber: OP_0, or a minimally encoded number of at most
// four bytes.
_ms_number :: proc(e: Ms_Op) -> (v: i64, ok: bool) {
	if e.op == 0x00 { return 0, true }
	d := e.data
	if len(d) == 0 || len(d) > 4 { return 0, false }
	if d[len(d) - 1] & 0x7f == 0 {
		if len(d) <= 1 || d[len(d) - 2] & 0x80 == 0 { return 0, false }
	}
	for b, i in d {
		v |= i64(b) << uint(8 * i)
	}
	if d[len(d) - 1] & 0x80 != 0 {
		v = -(v & ~(i64(0x80) << uint(8 * (len(d) - 1))))
	}
	return v, true
}

// A key Core accepts inside P2WSH miniscript: compressed, 02/03 header.
_ms_key_ok :: proc(d: []byte) -> bool {
	return len(d) == 33 && (d[0] == 0x02 || d[0] == 0x03)
}

Ms_Ctx :: enum u8 {
	Single_Bkv, Bkv, W_Expr, Swap, Alt, Check, Dup_If, Verify, Non_Zero, Zero_Notequal,
	Maybe_And_V, And_V, And_B, Andor, Or_B, Or_C, Or_D, Thresh_W, Thresh_E,
	Endif, Endif_Notif, Endif_Else,
}

Ms_Todo :: struct {
	ctx:  Ms_Ctx,
	n, k: i64,
}

// Core's FromScript + DecodeScript. Returns nil when the script is not a
// miniscript.
_ms_from_script :: proc(spk: []byte) -> ^Ms_Node {
	if len(spk) > MS_MAX_SCRIPT_SIZE { return nil }
	ins, dec_ok := _ms_decompose(spk)
	if !dec_ok { return nil }

	todo := make([dynamic]Ms_Todo, 0, 16, context.temp_allocator)
	built := make([dynamic]^Ms_Node, 0, 16, context.temp_allocator)
	push :: proc(todo: ^[dynamic]Ms_Todo, ctx: Ms_Ctx, n: i64 = -1, k: i64 = -1) {
		append(todo, Ms_Todo{ctx, n, k})
	}
	// Wrap the newest node.
	wrap :: proc(built: ^[dynamic]^Ms_Node, frag: Ms_Frag) -> bool {
		if len(built) == 0 { return false }
		built[len(built) - 1] = _ms_make(frag, _ms_subs(built[len(built) - 1]))
		return true
	}
	// Core's BuildBack(reverse = true): the newest node becomes the first child.
	join :: proc(built: ^[dynamic]^Ms_Node, frag: Ms_Frag) -> bool {
		if len(built) < 2 { return false }
		child := pop(built)
		built[len(built) - 1] = _ms_make(frag, _ms_subs(child, built[len(built) - 1]))
		return true
	}

	at := 0
	push(&todo, .Bkv)
	for len(todo) > 0 {
		if len(built) > 0 && built[len(built) - 1].typ == 0 { return nil }
		cur := pop(&todo)
		left := len(ins) - at
		switch cur.ctx {
		case .Single_Bkv:
			if left <= 0 { return nil }
			e := ins[at]
			if e.op == 0x51 {
				at += 1
				append(&built, _ms_make(.Just_1))
				continue
			}
			if e.op == 0x00 {
				at += 1
				append(&built, _ms_make(.Just_0))
				continue
			}
			if len(e.data) == 33 || len(e.data) == 32 {
				if !_ms_key_ok(e.data) { return nil }
				at += 1
				keys := make([][]byte, 1, context.temp_allocator)
				keys[0] = e.data
				append(&built, _ms_make(.Pk_K, nil, keys))
				continue
			}
			if left >= 5 && e.op == 0x69 && ins[at + 1].op == 0x87 && ins[at + 3].op == 0xa9 && ins[at + 4].op == 0x76 && len(ins[at + 2].data) == 20 {
				// pk_h: the key behind the hash is not known here, and Core
				// cannot describe it either.
				return nil
			}
			if left >= 2 && e.op == 0xb2 {
				if num, num_ok := _ms_number(ins[at + 1]); num_ok {
					at += 2
					if num < 1 || num > 0x7fffffff { return nil }
					append(&built, _ms_make(.Older, nil, nil, nil, u32(num)))
					continue
				}
			}
			if left >= 2 && e.op == 0xb1 {
				if num, num_ok := _ms_number(ins[at + 1]); num_ok {
					at += 2
					if num < 1 || num > 0x7fffffff { return nil }
					append(&built, _ms_make(.After, nil, nil, nil, u32(num)))
					continue
				}
			}
			if left >= 7 && e.op == 0x87 && ins[at + 3].op == 0x69 && ins[at + 4].op == 0x87 && ins[at + 6].op == 0x82 {
				if num, num_ok := _ms_number(ins[at + 5]); num_ok && num == 32 {
					frag := Ms_Frag.Just_0
					size := len(ins[at + 1].data)
					switch ins[at + 2].op {
					case 0xa8: if size == 32 { frag = .Sha256 }
					case 0xa6: if size == 20 { frag = .Ripemd160 }
					case 0xaa: if size == 32 { frag = .Hash256 }
					case 0xa9: if size == 20 { frag = .Hash160 }
					}
					if frag != .Just_0 {
						append(&built, _ms_make(frag, nil, nil, ins[at + 1].data))
						at += 7
						continue
					}
				}
			}
			if left >= 3 && e.op == 0xae {
				n, n_ok := _ms_number(ins[at + 1])
				if !n_ok || i64(left) < 3 + n { return nil }
				if n < 1 || n > 20 { return nil }
				keys := make([][]byte, int(n), context.temp_allocator)
				for i in 0 ..< int(n) {
					d := ins[at + 2 + i].data
					if len(d) != 33 || !_ms_key_ok(d) { return nil }
					keys[int(n) - 1 - i] = d
				}
				k, k_ok := _ms_number(ins[at + 2 + int(n)])
				if !k_ok || k < 1 || k > n { return nil }
				at += 3 + int(n)
				append(&built, _ms_make(.Multi, nil, keys, nil, u32(k)))
				continue
			}
			if left >= 4 && e.op == 0x9c {
				return nil // multi_a: tapscript only
			}
			if e.op == 0xac {
				at += 1
				push(&todo, .Check)
				push(&todo, .Single_Bkv)
				continue
			}
			if e.op == 0x69 {
				at += 1
				push(&todo, .Verify)
				push(&todo, .Single_Bkv)
				continue
			}
			if e.op == 0x92 {
				at += 1
				push(&todo, .Zero_Notequal)
				push(&todo, .Single_Bkv)
				continue
			}
			if left >= 3 && e.op == 0x87 {
				if num, num_ok := _ms_number(ins[at + 1]); num_ok {
					if num < 1 { return nil }
					at += 2
					push(&todo, .Thresh_W, 0, num)
					continue
				}
			}
			if e.op == 0x68 {
				at += 1
				push(&todo, .Endif)
				push(&todo, .Bkv)
				continue
			}
			if e.op == 0x9a {
				at += 1
				push(&todo, .And_B)
				push(&todo, .Single_Bkv)
				push(&todo, .W_Expr)
				continue
			}
			if e.op == 0x9b {
				at += 1
				push(&todo, .Or_B)
				push(&todo, .Single_Bkv)
				push(&todo, .W_Expr)
				continue
			}
			return nil
		case .Bkv:
			push(&todo, .Maybe_And_V)
			push(&todo, .Single_Bkv)
		case .W_Expr:
			if left <= 0 { return nil }
			if ins[at].op == 0x6c {
				at += 1
				push(&todo, .Alt)
			} else {
				push(&todo, .Swap)
			}
			push(&todo, .Bkv)
		case .Maybe_And_V:
			if left > 0 {
				op := ins[at].op
				if op != 0x63 && op != 0x67 && op != 0x64 && op != 0x6b && op != 0x7c {
					push(&todo, .And_V)
					push(&todo, .Bkv)
				}
			}
		case .Swap:
			if left <= 0 || ins[at].op != 0x7c || !wrap(&built, .Wrap_S) { return nil }
			at += 1
		case .Alt:
			if left <= 0 || ins[at].op != 0x6b || !wrap(&built, .Wrap_A) { return nil }
			at += 1
		case .Check: if !wrap(&built, .Wrap_C) { return nil }
		case .Dup_If: if !wrap(&built, .Wrap_D) { return nil }
		case .Verify: if !wrap(&built, .Wrap_V) { return nil }
		case .Non_Zero: if !wrap(&built, .Wrap_J) { return nil }
		case .Zero_Notequal: if !wrap(&built, .Wrap_N) { return nil }
		case .And_V: if !join(&built, .And_V) { return nil }
		case .And_B: if !join(&built, .And_B) { return nil }
		case .Or_B: if !join(&built, .Or_B) { return nil }
		case .Or_C: if !join(&built, .Or_C) { return nil }
		case .Or_D: if !join(&built, .Or_D) { return nil }
		case .Andor:
			if len(built) < 3 { return nil }
			first := pop(&built)
			last := pop(&built)
			mid := built[len(built) - 1]
			built[len(built) - 1] = _ms_make(.Andor, _ms_subs(first, mid, last))
		case .Thresh_W:
			if left <= 0 { return nil }
			if ins[at].op == 0x93 {
				at += 1
				push(&todo, .Thresh_W, cur.n + 1, cur.k)
				push(&todo, .W_Expr)
			} else {
				push(&todo, .Thresh_E, cur.n + 1, cur.k)
				push(&todo, .Single_Bkv)
			}
		case .Thresh_E:
			if cur.k < 1 || cur.k > cur.n || i64(len(built)) < cur.n { return nil }
			subs := make([]^Ms_Node, int(cur.n), context.temp_allocator)
			for i in 0 ..< int(cur.n) {
				subs[i] = pop(&built)
			}
			append(&built, _ms_make(.Thresh, subs, nil, nil, u32(cur.k)))
		case .Endif:
			if left <= 0 { return nil }
			switch ins[at].op {
			case 0x67:
				at += 1
				push(&todo, .Endif_Else)
				push(&todo, .Bkv)
			case 0x63:
				if left >= 2 && ins[at + 1].op == 0x76 {
					at += 2
					push(&todo, .Dup_If)
				} else if left >= 3 && ins[at + 1].op == 0x92 && ins[at + 2].op == 0x82 {
					at += 3
					push(&todo, .Non_Zero)
				} else {
					return nil
				}
			case 0x64:
				at += 1
				push(&todo, .Endif_Notif)
			case:
				return nil
			}
		case .Endif_Notif:
			if left <= 0 { return nil }
			if ins[at].op == 0x73 {
				at += 1
				push(&todo, .Or_D)
			} else {
				push(&todo, .Or_C)
			}
			push(&todo, .Single_Bkv)
		case .Endif_Else:
			if left <= 0 { return nil }
			switch ins[at].op {
			case 0x63:
				at += 1
				if !join(&built, .Or_I) { return nil }
			case 0x64:
				at += 1
				push(&todo, .Andor)
				push(&todo, .Single_Bkv)
			case:
				return nil
			}
		}
	}
	if len(built) != 1 || at != len(ins) { return nil }
	root := built[0]
	if root.typ == 0 || !_ms_has(root.typ, "B") { return nil }
	return root
}

// Core's IsSane for the top-level node: valid, within the op and stack
// limits, non-malleable, no timelock mixing, no repeated key, and needing a
// signature.
_ms_is_sane :: proc(root: ^Ms_Node) -> bool {
	if root == nil || !_ms_has(root.typ, "B") { return false }
	if root.ops_sat.valid && root.ops_count + root.ops_sat.value > MS_MAX_OPS { return false }
	if root.ss_sat.valid {
		// B, K and W leave one element; Core compares as unsigned.
		needed := u32(root.ss_sat.netdiff + (root.typ & _mst("BKW") != 0 ? 1 : 0))
		if needed > MS_MAX_STACK_ITEMS { return false }
	}
	if !_ms_has(root.typ, "msk") { return false }

	seen := make(map[string]bool, 8, context.temp_allocator)
	stack := make([dynamic]^Ms_Node, 0, 16, context.temp_allocator)
	append(&stack, root)
	for len(stack) > 0 {
		n := pop(&stack)
		for key in n.keys {
			if string(key) in seen { return false }
			seen[string(key)] = true
		}
		for sub in n.subs {
			append(&stack, sub)
		}
	}
	return true
}

// Core's Node::ToString (iterative: wrappers can nest thousands deep).
_ms_to_string :: proc(root: ^Ms_Node) -> string {
	Frame :: struct {
		node:    ^Ms_Node,
		wrapped: bool,
		visited: bool,
	}
	// Wrappers, and the and_v/or_i forms written as t:/l:/u:, join their
	// child with a colon.
	wraps_child :: proc(n: ^Ms_Node) -> bool {
		#partial switch n.frag {
		case .Wrap_A, .Wrap_S, .Wrap_D, .Wrap_V, .Wrap_J, .Wrap_N, .Wrap_C: return true
		case .And_V: return n.subs[1].frag == .Just_1
		case .Or_I: return n.subs[0].frag == .Just_0 || n.subs[1].frag == .Just_0
		}
		return false
	}
	frames := make([dynamic]Frame, 0, 32, context.temp_allocator)
	results := make([dynamic]string, 0, 32, context.temp_allocator)
	append(&frames, Frame{root, false, false})
	for len(frames) > 0 {
		f := &frames[len(frames) - 1]
		if !f.visited {
			f.visited = true
			node, child_wrapped := f.node, wraps_child(f.node)
			for i := len(node.subs) - 1; i >= 0; i -= 1 {
				append(&frames, Frame{node.subs[i], child_wrapped, false})
			}
			continue
		}
		node, wrapped := f.node, f.wrapped
		pop(&frames)
		n_subs := len(node.subs)
		subs := results[len(results) - n_subs:]
		ret := wrapped ? ":" : ""
		out: string
		done := true
		#partial switch node.frag {
		case .Wrap_A: out = fmt.tprintf("a%s", subs[0])
		case .Wrap_S: out = fmt.tprintf("s%s", subs[0])
		case .Wrap_C:
			if node.subs[0].frag == .Pk_K {
				out = fmt.tprintf("%spk(%s)", ret, _bytes_to_hex(node.subs[0].keys[0]))
			} else {
				out = fmt.tprintf("c%s", subs[0])
			}
		case .Wrap_D: out = fmt.tprintf("d%s", subs[0])
		case .Wrap_V: out = fmt.tprintf("v%s", subs[0])
		case .Wrap_J: out = fmt.tprintf("j%s", subs[0])
		case .Wrap_N: out = fmt.tprintf("n%s", subs[0])
		case .And_V:
			if node.subs[1].frag == .Just_1 { out = fmt.tprintf("t%s", subs[0]) } else { done = false }
		case .Or_I:
			if node.subs[0].frag == .Just_0 {
				out = fmt.tprintf("l%s", subs[1])
			} else if node.subs[1].frag == .Just_0 {
				out = fmt.tprintf("u%s", subs[0])
			} else {
				done = false
			}
		case:
			done = false
		}
		if !done {
			#partial switch node.frag {
			case .Pk_K: out = fmt.tprintf("%spk_k(%s)", ret, _bytes_to_hex(node.keys[0]))
			case .Pk_H: out = fmt.tprintf("%spk_h(%s)", ret, _bytes_to_hex(node.keys[0]))
			case .After: out = fmt.tprintf("%safter(%d)", ret, node.k)
			case .Older: out = fmt.tprintf("%solder(%d)", ret, node.k)
			case .Hash256: out = fmt.tprintf("%shash256(%s)", ret, _bytes_to_hex(node.data))
			case .Hash160: out = fmt.tprintf("%shash160(%s)", ret, _bytes_to_hex(node.data))
			case .Sha256: out = fmt.tprintf("%ssha256(%s)", ret, _bytes_to_hex(node.data))
			case .Ripemd160: out = fmt.tprintf("%sripemd160(%s)", ret, _bytes_to_hex(node.data))
			case .Just_1: out = fmt.tprintf("%s1", ret)
			case .Just_0: out = fmt.tprintf("%s0", ret)
			case .And_V: out = fmt.tprintf("%sand_v(%s,%s)", ret, subs[0], subs[1])
			case .And_B: out = fmt.tprintf("%sand_b(%s,%s)", ret, subs[0], subs[1])
			case .Or_B: out = fmt.tprintf("%sor_b(%s,%s)", ret, subs[0], subs[1])
			case .Or_D: out = fmt.tprintf("%sor_d(%s,%s)", ret, subs[0], subs[1])
			case .Or_C: out = fmt.tprintf("%sor_c(%s,%s)", ret, subs[0], subs[1])
			case .Or_I: out = fmt.tprintf("%sor_i(%s,%s)", ret, subs[0], subs[1])
			case .Andor:
				if node.subs[2].frag == .Just_0 {
					out = fmt.tprintf("%sand_n(%s,%s)", ret, subs[0], subs[1])
				} else {
					out = fmt.tprintf("%sandor(%s,%s,%s)", ret, subs[0], subs[1], subs[2])
				}
			case .Multi:
				b := strings.builder_make(context.temp_allocator)
				fmt.sbprintf(&b, "%smulti(%d", ret, node.k)
				for key in node.keys {
					fmt.sbprintf(&b, ",%s", _bytes_to_hex(key))
				}
				strings.write_byte(&b, ')')
				out = strings.to_string(b)
			case .Thresh:
				b := strings.builder_make(context.temp_allocator)
				fmt.sbprintf(&b, "%sthresh(%d", ret, node.k)
				for sub in subs {
					fmt.sbprintf(&b, ",%s", sub)
				}
				strings.write_byte(&b, ')')
				out = strings.to_string(b)
			}
		}
		resize(&results, len(results) - n_subs)
		append(&results, out)
	}
	return results[0]
}

// The miniscript text of a witness script, when Core would describe it with
// one (a sane miniscript); "" otherwise.
_miniscript_for :: proc(spk: []byte) -> string {
	root := _ms_from_script(spk)
	if root == nil || !_ms_is_sane(root) { return "" }
	return _ms_to_string(root)
}
