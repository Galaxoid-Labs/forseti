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

// A bare multisig script: OP_k <key>... OP_n OP_CHECKMULTISIG.
_bare_multisig :: proc(spk: []byte) -> (k: int, keys: [][]byte, ok: bool) {
	n := len(spk)
	if n < 3 || spk[n - 1] != 0xae {
		return
	}
	small :: proc(op: byte) -> (int, bool) {
		if op >= 0x51 && op <= 0x60 {
			return int(op) - 0x50, true
		}
		return 0, false
	}
	required, k_ok := small(spk[0])
	total, n_ok := small(spk[n - 2])
	if !k_ok || !n_ok {
		return
	}
	list := make([dynamic][]byte, 0, total, context.temp_allocator)
	pos := 1
	for pos < n - 2 {
		l := int(spk[pos])
		if (l != 33 && l != 65) || pos + 1 + l > n - 2 {
			return
		}
		append(&list, spk[pos + 1:pos + 1 + l])
		pos += 1 + l
	}
	if len(list) != total || required > total || total == 0 {
		return
	}
	return required, list[:], true
}

// Core's script type name (classify_script has no multisig class).
_script_type_name :: proc(spk: []byte) -> string {
	stype := script.classify_script(spk)
	if stype == .Non_Standard {
		if _, _, ms := _bare_multisig(spk); ms {
			return "multisig"
		}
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
		body = fmt.tprintf("pk(%s)", _bytes_to_hex(spk[1:len(spk) - 1]))
	case .P2TR:
		// rawtr() only for a key that is on the curve; otherwise Core falls
		// back to addr().
		if crypto.xonly_pubkey_is_valid(spk[2:34]) {
			body = fmt.tprintf("rawtr(%s)", _bytes_to_hex(spk[2:34]))
		}
	case .Non_Standard:
		if k, keys, ms := _bare_multisig(spk); ms {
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

// Script assembly, with Core's "[error]" marker where a push runs past the end.
_script_asm :: proc(spk: []byte) -> string {
	parsed, ok := _script_walk(spk)
	if ok {
		return script.script_to_asm(spk)
	}
	if parsed == 0 {
		return "[error]"
	}
	return fmt.tprintf("%s [error]", script.script_to_asm(spk[:parsed]))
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
