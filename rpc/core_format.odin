package rpc

// Output shapes shared by the RPCs that print scripts, transactions and
// argument errors, written against Bitcoin Core v30's replies (found by
// diffing every read-only RPC against a Core node on the same chain).

import "core:encoding/json"
import "core:fmt"
import "core:strings"
import "../chain"
import "../consensus"
import crypto "../crypto"
import "../descriptor"
import "../mempool"
import "../script"
import "../storage"
import "../wire"

// Core's ParseHashV: a 64-character hex string, with its two error messages
// (RPC_INVALID_PARAMETER). `name` is what Core calls the argument.
_parse_hash_arg :: proc(srv: ^RPC_Server, s: string, name: string) -> (hash: Hash256, resp: RPC_Response, ok: bool) {
	if len(s) != 64 {
		return {}, _make_error(.Invalid_Parameter, fmt.tprintf("%s must be of length 64 (not %d, for '%s')", name, len(s), s), srv._current_id), false
	}
	h, h_ok := _hex_to_hash(s)
	if !h_ok {
		return {}, _make_error(.Invalid_Parameter, fmt.tprintf("%s must be hexadecimal string (not '%s')", name, s), srv._current_id), false
	}
	return h, {}, true
}

// A bare multisig script, by Core's MatchMultisig: <k> <key>... <n>
// OP_CHECKMULTISIG with 1 <= k <= n <= 20, the counts as OP_n or minimal
// number pushes, and every key 33 bytes (02/03) or 65 bytes (04/06/07).
_bare_multisig :: proc(spk: []byte) -> (k: int, keys: [][]byte, ok: bool) {
	n := len(spk)
	if n < 1 || spk[n - 1] != 0xae {
		return
	}
	// One script element; data is set for pushes.
	get_op :: proc(spk: []byte, pos: ^int) -> (op: byte, data: []byte, ok: bool) {
		if pos^ >= len(spk) { return }
		op = spk[pos^]
		pos^ += 1
		if op > 0x4e { return op, nil, true }
		size := 0
		switch {
		case op < 0x4c:
			size = int(op)
		case op == 0x4c:
			if pos^ + 1 > len(spk) { return }
			size = int(spk[pos^])
			pos^ += 1
		case op == 0x4d:
			if pos^ + 2 > len(spk) { return }
			size = int(spk[pos^]) | int(spk[pos^ + 1]) << 8
			pos^ += 2
		case:
			if pos^ + 4 > len(spk) { return }
			size = int(spk[pos^]) | int(spk[pos^ + 1]) << 8 | int(spk[pos^ + 2]) << 16 | int(spk[pos^ + 3]) << 24
			pos^ += 4
		}
		if size < 0 || pos^ + size > len(spk) { return }
		data = spk[pos^:pos^ + size]
		pos^ += size
		return op, data, true
	}
	number :: proc(op: byte, data: []byte, lo, hi: int) -> (int, bool) {
		v: i64
		if op >= 0x51 && op <= 0x60 {
			v = i64(op) - 0x50
		} else if op > 0x00 && op <= 0x4e {
			if !_ms_minimal_push(data, op) { return 0, false }
			num, num_ok := _ms_number(Ms_Op{op, data})
			if !num_ok { return 0, false }
			v = num
		} else {
			return 0, false
		}
		if v < i64(lo) || v > i64(hi) { return 0, false }
		return int(v), true
	}
	valid_key_size :: proc(d: []byte) -> bool {
		if len(d) == 0 { return false }
		switch d[0] {
		case 2, 3: return len(d) == 33
		case 4, 6, 7: return len(d) == 65
		}
		return false
	}

	pos := 0
	op, data, got := get_op(spk, &pos)
	if !got { return }
	required, k_ok := number(op, data, 1, 20)
	if !k_ok { return }
	list := make([dynamic][]byte, 0, 20, context.temp_allocator)
	for {
		op, data, got = get_op(spk, &pos)
		if !got { return }
		if !valid_key_size(data) { break }
		append(&list, data)
	}
	total, n_ok := number(op, data, required, 20)
	if !n_ok || len(list) != total || pos + 1 != n {
		return
	}
	return required, list[:], true
}

// Core's script type name (classify_script has no multisig class).
// Set from the network at server init: on eCash a 4-byte OP_DRIVECHAIN script
// has its own type name, as in the eCash node (TxoutType::DRIVECHAIN).
Ecash_Script_Types: bool

_script_type_name :: proc(spk: []byte) -> string {
	if Ecash_Script_Types && mempool.is_ecash_drivechain_script(spk) {
		return "drivechain"
	}
	stype := script.classify_script(spk)
	if stype == .Non_Standard {
		if _, _, ms := _bare_multisig(spk); ms {
			return "multisig"
		}
	}
	if len(spk) == 4 && spk[0] == 0x51 && spk[1] == 0x02 && spk[2] == 0x4e && spk[3] == 0x73 {
		return "anchor" // pay-to-anchor
	}
	return script.script_type_name(stype)
}

// Core's InferDescriptor for a script with no key information: pk() and
// multi() where the script shows the keys, rawtr() for a taproot output,
// addr() for anything else with an address, raw() for the rest.
_infer_descriptor :: proc(spk: []byte, params: ^consensus.Chain_Params) -> string {
	body: string
	stype := script.classify_script(spk)
	#partial switch stype {
	case .P2PK:
		// Core describes the key unless it is a hybrid (06/07) one.
		if spk[1] != 0x06 && spk[1] != 0x07 {
			body = fmt.tprintf("pk(%s)", _bytes_to_hex(spk[1:len(spk) - 1]))
		}
	case .P2TR:
		// rawtr() only for a key that is on the curve; otherwise Core falls
		// back to addr().
		if crypto.xonly_pubkey_is_valid(spk[2:34]) {
			body = fmt.tprintf("rawtr(%s)", _bytes_to_hex(spk[2:34]))
		}
	case .Non_Standard:
		// Core describes the keys only when none is a hybrid (06/07) key.
		k, keys, ms := _bare_multisig(spk)
		for key in keys {
			if key[0] == 6 || key[0] == 7 { ms = false }
		}
		if ms {
			b := strings.builder_make(context.temp_allocator)
			fmt.sbprintf(&b, "multi(%d", k)
			for key in keys {
				fmt.sbprintf(&b, ",%s", _bytes_to_hex(key))
			}
			strings.write_byte(&b, ')')
			body = strings.to_string(b)
		}
	}
	if body == "" {
		if addr, has_addr := _script_to_address(spk, params); has_addr {
			body = fmt.tprintf("addr(%s)", addr)
		} else {
			body = fmt.tprintf("raw(%s)", _bytes_to_hex(spk))
		}
	}
	if sum, sum_ok := descriptor.checksum_create(body); sum_ok {
		return fmt.tprintf("%s#%s", body, sum)
	}
	return body
}

// Walk a script opcode by opcode. Returns how many bytes parse cleanly and
// whether the whole script does (a push running past the end does not).
_script_walk :: proc(spk: []byte, visit: proc(op: byte, push_len: int, ok: ^bool) = nil) -> (parsed: int, ok: bool) {
	pos := 0
	fine := true
	for pos < len(spk) {
		op := spk[pos]
		next := pos + 1
		n := 0
		switch {
		case op >= 1 && op <= 75:
			n = int(op)
		case op == 0x4c:
			if next + 1 > len(spk) { return pos, false }
			n = int(spk[next])
			next += 1
		case op == 0x4d:
			if next + 2 > len(spk) { return pos, false }
			n = int(spk[next]) | int(spk[next + 1]) << 8
			next += 2
		case op == 0x4e:
			if next + 4 > len(spk) { return pos, false }
			n = int(spk[next]) | int(spk[next + 1]) << 8 | int(spk[next + 2]) << 16 | int(spk[next + 3]) << 24
			next += 4
		}
		if n < 0 || next + n > len(spk) {
			return pos, false
		}
		if visit != nil {
			visit(op, n, &fine)
		}
		pos = next + n
	}
	return pos, fine
}

// Core's decodescript "can_wrap" test: every opcode valid (no push over 520
// bytes, nothing above OP_CHECKSIGADD), spendable, and free of
// OP_CHECKSIGADD and the OP_SUCCESS opcodes.
_script_wrappable :: proc(spk: []byte) -> bool {
	if len(spk) > 10_000 || (len(spk) > 0 && spk[0] == 0x6a) {
		return false
	}
	_, ok := _script_walk(spk, proc(op: byte, push_len: int, ok: ^bool) {
		if push_len > 520 || op >= 0xba {
			ok^ = false
			return
		}
		switch op {
		case 80, 98, 126 ..= 129, 131 ..= 134, 137 ..= 138, 141 ..= 142, 149 ..= 153:
			ok^ = false // OP_SUCCESSx
		}
	})
	return ok
}

// Core's ScriptToAsmStr: pushes of up to four bytes print as numbers, longer
// ones as hex, and a push running past the end as "[error]". With
// sighash_decode (scriptSig), a DER signature's hash-type byte is written out
// as "[ALL]" and so on.
_script_asm :: proc(spk: []byte, sighash_decode := false) -> string {
	b := strings.builder_make(0, len(spk) * 3, context.temp_allocator)
	unspendable := len(spk) > 10_000 || (len(spk) > 0 && spk[0] == 0x6a)
	pos := 0
	for pos < len(spk) {
		if strings.builder_len(b) > 0 {
			strings.write_byte(&b, ' ')
		}
		op := spk[pos]
		pos += 1
		if op > 0x4e {
			switch {
			case op == 0x4f: strings.write_string(&b, "-1")
			case op >= 0x51 && op <= 0x60: fmt.sbprintf(&b, "%d", int(op) - 0x50)
			case:
				name := script.opcode_name(op)
				strings.write_string(&b, strings.has_prefix(name, "OP_UNKNOWN") ? "OP_UNKNOWN" : name)
			}
			continue
		}
		size := 0
		fits := true
		switch {
		case op < 0x4c:
			size = int(op)
		case op == 0x4c:
			if pos + 1 > len(spk) { fits = false; break }
			size = int(spk[pos])
			pos += 1
		case op == 0x4d:
			if pos + 2 > len(spk) { fits = false; break }
			size = int(spk[pos]) | int(spk[pos + 1]) << 8
			pos += 2
		case:
			if pos + 4 > len(spk) { fits = false; break }
			size = int(spk[pos]) | int(spk[pos + 1]) << 8 | int(spk[pos + 2]) << 16 | int(spk[pos + 3]) << 24
			pos += 4
		}
		if !fits || size < 0 || pos + size > len(spk) {
			strings.write_string(&b, "[error]")
			break
		}
		data := spk[pos:pos + size]
		pos += size
		if len(data) <= 4 {
			// CScriptNum, not required to be minimal.
			v: i64
			for byte_val, i in data {
				v |= i64(byte_val) << uint(8 * i)
			}
			if len(data) > 0 && data[len(data) - 1] & 0x80 != 0 {
				v = -(v & ~(i64(0x80) << uint(8 * (len(data) - 1))))
			}
			fmt.sbprintf(&b, "%d", v)
			continue
		}
		if sighash_decode && !unspendable && _is_der_signature(data) {
			name := ""
			switch data[len(data) - 1] {
			case 0x01: name = "ALL"
			case 0x02: name = "NONE"
			case 0x03: name = "SINGLE"
			case 0x81: name = "ALL|ANYONECANPAY"
			case 0x82: name = "NONE|ANYONECANPAY"
			case 0x83: name = "SINGLE|ANYONECANPAY"
			}
			if name != "" {
				fmt.sbprintf(&b, "%s[%s]", _bytes_to_hex(data[:len(data) - 1]), name)
				continue
			}
		}
		strings.write_string(&b, _bytes_to_hex(data))
	}
	return strings.to_string(b)
}

// BIP66 strict DER, with the trailing hash-type byte (Core's
// IsValidSignatureEncoding).
_is_der_signature :: proc(sig: []byte) -> bool {
	n := len(sig)
	if n < 9 || n > 73 { return false }
	if sig[0] != 0x30 || int(sig[1]) != n - 3 { return false }
	len_r := int(sig[3])
	if 5 + len_r >= n { return false }
	len_s := int(sig[5 + len_r])
	if len_r + len_s + 7 != n { return false }
	if sig[2] != 0x02 || len_r == 0 || sig[4] & 0x80 != 0 { return false }
	if len_r > 1 && sig[4] == 0x00 && sig[5] & 0x80 == 0 { return false }
	if sig[len_r + 4] != 0x02 || len_s == 0 || sig[len_r + 6] & 0x80 != 0 { return false }
	if len_s > 1 && sig[len_r + 6] == 0x00 && sig[len_r + 7] & 0x80 == 0 { return false }
	return true
}

// Core's ScriptToUniv for a scriptPubKey: asm, desc, hex, address, type.
_spk_json :: proc(spk: []byte, params: ^consensus.Chain_Params, include_hex := true) -> json.Object {
	obj := make(json.Object, 5, context.temp_allocator)
	obj["asm"] = json.Value(json.String(_script_asm(spk)))
	obj["desc"] = json.Value(json.String(_infer_descriptor(spk, params)))
	if include_hex {
		obj["hex"] = json.Value(json.String(_bytes_to_hex(spk)))
	}
	if addr, has_addr := _script_to_address(spk, params); has_addr {
		obj["address"] = json.Value(json.String(addr))
	}
	obj["type"] = json.Value(json.String(_script_type_name(spk)))
	return obj
}

_is_coinbase_input :: proc(inp: ^wire.Tx_In) -> bool {
	return inp.previous_output.hash == HASH_ZERO && inp.previous_output.index == 0xffffffff
}

// The coins a block's non-coinbase inputs spent, in input order (the undo
// record), or ok=false when the node does not have them (pruned, or genesis).
_block_spent_coins :: proc(srv: ^RPC_Server, entry: ^chain.Block_Index_Entry, n_txs: int) -> (spent: []chain.Undo_Coin, ok: bool) {
	if n_txs <= 1 {
		return nil, true
	}
	if .Has_Undo not_in entry.status {
		return nil, false
	}
	undo, err := chain.read_block_undo(&srv.chain.undo_files, entry, context.temp_allocator)
	if err != .None {
		return nil, false
	}
	return undo.spent_coins, true
}

// Split a block's undo list per transaction (index 0, the coinbase, is empty).
_spent_per_tx :: proc(block: ^wire.Block, spent: []chain.Undo_Coin) -> (per_tx: [][]chain.Undo_Coin, ok: bool) {
	per_tx = make([][]chain.Undo_Coin, len(block.txs), context.temp_allocator)
	pos := 0
	for i in 1 ..< len(block.txs) {
		n := len(block.txs[i].inputs)
		if pos + n > len(spent) {
			return nil, false
		}
		per_tx[i] = spent[pos:pos + n]
		pos += n
	}
	return per_tx, pos == len(spent)
}

// Core's "prevout" object on an input (getblock verbosity 3,
// getrawtransaction verbosity 2).
_prevout_json :: proc(coin: storage.UTXO_Coin, params: ^consensus.Chain_Params) -> json.Object {
	obj := make(json.Object, 4, context.temp_allocator)
	obj["generated"] = json.Value(json.Boolean(coin.is_coinbase))
	obj["height"] = json.Value(json.Integer(i64(coin.height)))
	obj["value"] = json.Value(json.Float(_satoshi_to_btc(coin.amount)))
	obj["scriptPubKey"] = json.Value(_spk_json(coin.script, params))
	return obj
}

// Core's descriptor for a P2WSH output whose witness script is known:
// wsh(multi(...)) for a multisig of compressed keys, wsh(<miniscript>) when
// the script is a sane miniscript, and "" (the caller falls back to addr())
// otherwise.
_wsh_descriptor :: proc(witness_script: []byte) -> string {
	inner: string
	if k, keys, ms := _bare_multisig(witness_script); ms {
		compressed := true
		for key in keys {
			if len(key) != 33 { compressed = false }
		}
		if compressed {
			b := strings.builder_make(context.temp_allocator)
			fmt.sbprintf(&b, "multi(%d", k)
			for key in keys {
				fmt.sbprintf(&b, ",%s", _bytes_to_hex(key))
			}
			strings.write_byte(&b, ')')
			inner = strings.to_string(b)
		}
	}
	if inner == "" {
		inner = _miniscript_for(witness_script)
	}
	if inner == "" {
		return ""
	}
	body := fmt.tprintf("wsh(%s)", inner)
	if sum, sum_ok := descriptor.checksum_create(body); sum_ok {
		return fmt.tprintf("%s#%s", body, sum)
	}
	return ""
}
