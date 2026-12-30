package consensus

import "../wire"

// Signature-operation COST of a transaction's inputs (Bitcoin Core
// GetTransactionSigOpCost, minus the legacy part that check_block already
// counts from the block's own scripts).
//
// A block's limit (MAX_BLOCK_SIGOPS_COST = 80,000) is on the SUM of:
//   legacy sigops x4   (scriptSigs + scriptPubKeys, inaccurate CHECKMULTISIG = 20)
//   P2SH sigops  x4    (accurate count of each spent P2SH input's redeem script)
//   witness sigops x1  (P2WPKH = 1, P2WSH = accurate count of the witness script)
// Only the first term was enforced, so a block packed with P2SH or P2WSH
// multisig spends well past the limit was accepted — a block every other node
// rejects ("bad-blk-sigops").

// Parse one opcode at s[i]. Returns the position after it and its push data.
@(private = "file")
_next_op :: proc(s: []byte, i: int) -> (op: u8, data: []byte, next: int, ok: bool) {
	if i >= len(s) {
		return 0, nil, i, false
	}
	op = s[i]
	p := i + 1
	n := 0
	switch {
	case op <= 0x4b:
		n = int(op)
	case op == 0x4c:
		if p + 1 > len(s) { return op, nil, p, false }
		n = int(s[p])
		p += 1
	case op == 0x4d:
		if p + 2 > len(s) { return op, nil, p, false }
		n = int(s[p]) | int(s[p + 1]) << 8
		p += 2
	case op == 0x4e:
		if p + 4 > len(s) { return op, nil, p, false }
		n = int(s[p]) | int(s[p + 1]) << 8 | int(s[p + 2]) << 16 | int(s[p + 3]) << 24
		p += 4
	case:
		return op, nil, p, true
	}
	if n < 0 || n > len(s) - p {
		return op, nil, p, false
	}
	return op, s[p:p + n], p + n, true
}

// Accurate sigop count (CScript::GetSigOpCount(fAccurate = true)): a
// CHECKMULTISIG preceded by OP_1..OP_16 counts that many keys, otherwise 20.
count_sigops_accurate :: proc(s: []byte) -> int {
	count := 0
	last_op: u8 = 0xff
	i := 0
	for i < len(s) {
		op, _, next, ok := _next_op(s, i)
		if !ok {
			break
		}
		i = next
		switch op {
		case 0xac, 0xad: // OP_CHECKSIG, OP_CHECKSIGVERIFY
			count += 1
		case 0xae, 0xaf: // OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY
			if last_op >= 0x51 && last_op <= 0x60 {
				count += int(last_op) - 0x50
			} else {
				count += 20
			}
		}
		last_op = op
	}
	return count
}

@(private = "file")
_is_p2sh :: proc(spk: []byte) -> bool {
	return len(spk) == 23 && spk[0] == 0xa9 && spk[1] == 0x14 && spk[22] == 0x87
}

@(private = "file")
_witness_program :: proc(s: []byte) -> (version: int, program: []byte, ok: bool) {
	if len(s) < 4 || len(s) > 42 {
		return 0, nil, false
	}
	if s[0] != 0x00 && (s[0] < 0x51 || s[0] > 0x60) {
		return 0, nil, false
	}
	if int(s[1]) + 2 != len(s) {
		return 0, nil, false
	}
	version = 0 if s[0] == 0 else int(s[0]) - 0x50
	return version, s[2:], true
}

// The last item pushed by a scriptSig, provided the script consists of pushes
// only (every opcode <= OP_16) and parses completely.
@(private = "file")
_last_push :: proc(script_sig: []byte) -> (data: []byte, ok: bool) {
	i := 0
	for i < len(script_sig) {
		op, d, next, parsed := _next_op(script_sig, i)
		if !parsed || op > 0x60 {
			return nil, false
		}
		data = d
		i = next
	}
	return data, true
}

@(private = "file")
_witness_sigops :: proc(version: int, program: []byte, witness: [][]byte) -> int {
	if version == 0 {
		if len(program) == 20 {
			return 1
		}
		if len(program) == 32 && len(witness) > 0 {
			return count_sigops_accurate(witness[len(witness) - 1])
		}
	}
	return 0 // taproot and future versions are budgeted per input, not here
}

// The redeem script of a P2SH spend: the last item its scriptSig pushes
// (false when the scriptSig is not push-only or does not parse).
p2sh_redeem_script :: proc(script_sig: []byte) -> (redeem: []byte, ok: bool) {
	return _last_push(script_sig)
}

// Total sigop cost of a non-coinbase transaction (Core's GetTransactionSigOpCost):
// legacy sigops x4, plus P2SH x4 and witness x1 for its inputs.
tx_sigop_cost :: proc(tx: ^wire.Tx, spent_outputs: []wire.Tx_Out) -> int {
	legacy := 0
	for i in 0 ..< len(tx.inputs) {
		legacy += count_legacy_sigops(tx.inputs[i].script_sig)
	}
	for i in 0 ..< len(tx.outputs) {
		legacy += count_legacy_sigops(tx.outputs[i].script_pubkey)
	}
	return legacy * WITNESS_SCALE_FACTOR + tx_input_sigop_cost(tx, spent_outputs, true, true)
}

// P2SH (x4) + witness (x1) sigop cost of one non-coinbase transaction's inputs.
// spent_outputs[i] is the output input i spends.
tx_input_sigop_cost :: proc(tx: ^wire.Tx, spent_outputs: []wire.Tx_Out, p2sh: bool, witness: bool) -> int {
	cost := 0
	for i in 0 ..< len(tx.inputs) {
		if i >= len(spent_outputs) {
			break
		}
		spk := spent_outputs[i].script_pubkey
		script_sig := tx.inputs[i].script_sig
		is_p2sh := _is_p2sh(spk)

		if p2sh && is_p2sh {
			if redeem, ok := _last_push(script_sig); ok {
				cost += count_sigops_accurate(redeem) * WITNESS_SCALE_FACTOR
			}
		}
		if witness {
			wit: [][]byte
			if tx.witness != nil && i < len(tx.witness) {
				wit = tx.witness[i]
			}
			if ver, prog, ok := _witness_program(spk); ok {
				cost += _witness_sigops(ver, prog, wit)
			} else if is_p2sh {
				if redeem, ok2 := _last_push(script_sig); ok2 {
					if ver2, prog2, ok3 := _witness_program(redeem); ok3 {
						cost += _witness_sigops(ver2, prog2, wit)
					}
				}
			}
		}
	}
	return cost
}
