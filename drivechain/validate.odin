// BIP300 M5 (deposit) / M6 (withdrawal) and BIP301 M8 (BMM request)
// transaction handling, and whole-block connection. A port of the CUSF
// enforcer's `fill_ctips`, `handle_m5_m6`, `handle_m6`, `handle_m8` and
// `partial_connect_block` / `finalize_connect_block`
// (`lib/validator/task/mod.rs`) and `compute_m6id` (`lib/messages.rs`).
package drivechain

import "../wire"

// A treasury output: an OP_DRIVECHAIN output for an active sidechain.
Ctip :: struct {
	sidechain: u8,
	txid:      [32]byte,
	vout:      u32,
	value:     i64,
}

MAX_MONEY :: i64(21_000_000 * 100_000_000)

// Blinded withdrawal-bundle id (m6id): the M6 transaction with every input
// removed and output 0 — the new treasury output — replaced by a zero-value
// `OP_RETURN <8-byte big-endian fee>`, where
// fee = old treasury − new treasury − sum of the payout outputs.
// The txid of that transaction is what an M3 proposed: a bundle cannot know
// the treasury outpoint or total in advance, since deposits change both.
compute_m6id :: proc(opcode: u8, tx: ^wire.Tx, old_treasury: i64) -> (m6id: [32]byte, sidechain: u8, why: string) {
	if len(tx.outputs) == 0 {
		return {}, 0, "M6 has no treasury output"
	}
	n, is_treasury := parse_op_drivechain(opcode, tx.outputs[0].script_pubkey)
	if !is_treasury {
		return {}, 0, "M6 output 0 is not a treasury output"
	}
	if len(tx.inputs) == 0 {
		return {}, 0, "M6 has no treasury inputs"
	}
	t_new := tx.outputs[0].value
	p_total: i64 = 0
	for out in tx.outputs[1:] {
		if out.value < 0 || out.value > MAX_MONEY || p_total + out.value > MAX_MONEY {
			return {}, 0, "M6 payout amount overflow"
		}
		p_total += out.value
	}
	if t_new < 0 || t_new > MAX_MONEY || old_treasury < t_new + p_total {
		return {}, 0, "M6 spends more than the treasury holds"
	}
	fee := u64(old_treasury - t_new - p_total)
	fee_script: [10]byte
	fee_script[0] = 0x6a // OP_RETURN
	fee_script[1] = 0x08 // push 8
	for i in 0 ..< 8 {
		fee_script[2 + i] = byte(fee >> uint((7 - i) * 8))
	}
	outputs := make([]wire.Tx_Out, len(tx.outputs), context.temp_allocator)
	copy(outputs, tx.outputs)
	outputs[0] = wire.Tx_Out{value = 0, script_pubkey = fee_script[:]}
	blinded := wire.Tx {
		version  = tx.version,
		outputs  = outputs,
		locktime = tx.locktime,
	}
	return wire.tx_id(&blinded), n, ""
}

// `OP_RETURN <push>` and nothing else: the deposit-address output.
_is_deposit_address :: proc(spk: []byte) -> bool {
	_, ok := op_return_single_push(spk)
	return ok
}

_Tx_Ctips :: struct {
	sidechain:    u8,
	output:       Ctip,
	has_treasury: bool, // spends the sidechain's treasury UTXO
	treasury:     Ctip,
	n_uncons:     int,  // unconsolidated deposits of this sidechain it spends
	uncons_value: i64,
}

// Connect one non-coinbase transaction. `unconsolidated` carries deposits
// made earlier in the same block that did not spend the treasury; they must
// all be folded back into it before the block ends.
// `require_payable` is false only for mempool-style checks.
process_tx :: proc(
	st: ^State, params: ^Params, tx: ^wire.Tx, txid: [32]byte,
	unconsolidated: ^[dynamic]Ctip, require_payable := true,
) -> string {
	op := params.op_drivechain

	// Treasury outputs this tx creates, one per ACTIVE sidechain. For an
	// inactive slot the script is an ordinary anyone-can-spend output.
	infos := make([dynamic]_Tx_Ctips, 0, 2, context.temp_allocator)
	for out, vout in tx.outputs {
		n, ok := parse_op_drivechain(op, out.script_pubkey)
		if !ok || !st.slots[n].active { continue }
		for info in infos {
			if info.sidechain == n {
				return "more than one treasury output for the same sidechain"
			}
		}
		append(&infos, _Tx_Ctips {
			sidechain = n,
			output    = Ctip{sidechain = n, txid = txid, vout = u32(vout), value = out.value},
		})
	}

	// Treasury value this tx spends. Spending a sidechain's treasury (or an
	// unconsolidated deposit to it) without creating a new treasury output
	// for that sidechain would drain the slot: the script is anyone-can-spend
	// on the base chain.
	if len(st.active) > 0 || len(unconsolidated) > 0 {
		for input in tx.inputs {
			prev := input.previous_output
			matched := false
			for n in st.active {
				s := &st.slots[n]
				if !s.has_ctip || prev.index != s.ctip_vout || prev.hash != s.ctip_txid { continue }
				info := _find_info(&infos, n)
				if info == nil {
					return "treasury UTXO spent without creating a new treasury output"
				}
				info.has_treasury = true
				info.treasury = Ctip{sidechain = n, txid = s.ctip_txid, vout = s.ctip_vout, value = s.ctip_amount}
				matched = true
				break
			}
			if matched { continue }
			for u in unconsolidated {
				if prev.index != u.vout || prev.hash != u.txid { continue }
				info := _find_info(&infos, u.sidechain)
				if info == nil {
					return "unconsolidated deposit spent without creating a new treasury output"
				}
				info.n_uncons += 1
				info.uncons_value += u.value
				break
			}
		}
	}

	if len(infos) > 0 {
		// Ascending slot order (the reference iterates a hash map; every
		// outcome below is order-independent).
		for i in 1 ..< len(infos) {
			for j := i; j > 0 && infos[j].sidechain < infos[j - 1].sidechain; j -= 1 {
				infos[j], infos[j - 1] = infos[j - 1], infos[j]
			}
		}
		saw_m5, saw_m6: bool
		for &info in infos {
			s := &st.slots[info.sidechain]
			had_treasury := s.has_ctip
			value_in := info.uncons_value
			if info.has_treasury { value_in += info.treasury.value }

			switch {
			case info.output.value == value_in && info.n_uncons == 0:
				// Same value is only meaningful as a consolidation of deposits.
				return "treasury output does not change the treasury value"

			case info.output.value < value_in:
				// M6: pays out a withdrawal bundle.
				if !info.has_treasury {
					return "M6 does not spend the sidechain's treasury UTXO"
				}
				// Every input must be treasury value of this sidechain.
				for input in tx.inputs {
					prev := input.previous_output
					ok := prev.index == info.treasury.vout && prev.hash == info.treasury.txid
					if !ok {
						for u in unconsolidated {
							if u.sidechain == info.sidechain && prev.index == u.vout && prev.hash == u.txid { ok = true; break }
						}
					}
					if !ok { return "M6 has an input that is not treasury value" }
				}
				if info.output.vout != 0 {
					return "M6 treasury output is not output 0"
				}
				m6id, n, why := compute_m6id(op, tx, value_in)
				if why != "" { return why }
				assert(n == info.sidechain)
				idx := _find_bundle(st, info.sidechain, m6id)
				if idx < 0 {
					return "M6 does not match a pending withdrawal bundle"
				}
				if require_payable && st.bundles[idx].vote_count <= params.bundle_threshold {
					return "M6 pays out a bundle without enough ACKs"
				}
				if saw_m5 { return "transaction is both a deposit and a withdrawal" }
				if saw_m6 { return "M6 has more than one treasury output" }
				saw_m6 = true
				ordered_remove(&st.bundles, idx)
				_set_treasury(s, info.output)

			case:
				// M5: a deposit, or (same value) a consolidation of deposits.
				if info.output.value > value_in {
					// The deposit address follows the treasury output.
					next := int(info.output.vout) + 1
					if next >= len(tx.outputs) || !_is_deposit_address(tx.outputs[next].script_pubkey) {
						return "deposit has no address output after the treasury output"
					}
				}
				if saw_m6 { return "transaction is both a deposit and a withdrawal" }
				saw_m5 = true
				if info.has_treasury || !had_treasury {
					_set_treasury(s, info.output)
				}
			}

			// The deposits this tx folded in are consolidated…
			if info.n_uncons > 0 {
				for i := len(unconsolidated) - 1; i >= 0; i -= 1 {
					u := unconsolidated[i]
					if u.sidechain != info.sidechain { continue }
					for input in tx.inputs {
						if input.previous_output.index == u.vout && input.previous_output.hash == u.txid {
							ordered_remove(unconsolidated, i)
							break
						}
					}
				}
			}
			// …and a treasury output that did not spend the existing treasury
			// is a deposit still to be consolidated.
			if !info.has_treasury && had_treasury {
				append(unconsolidated, info.output)
			}
		}
	}
	return ""
}

_find_info :: proc(infos: ^[dynamic]_Tx_Ctips, sidechain: u8) -> ^_Tx_Ctips {
	for &info in infos {
		if info.sidechain == sidechain { return &info }
	}
	return nil
}

_set_treasury :: proc(s: ^Sidechain, c: Ctip) {
	s.has_ctip = true
	s.ctip_txid = c.txid
	s.ctip_vout = c.vout
	s.ctip_amount = c.value
	s.treasury_count += 1
}

// Connect one full block: coinbase messages, then every other transaction's
// M5/M6 and M8 in block order, then the end-of-block checks. Returns "" or
// the reason the enforcer rejects the block. The state is modified as it
// goes — on a violation the caller must restore its pre-block snapshot.
apply_full_block :: proc(st: ^State, params: ^Params, txs: []wire.Tx, txids: [][32]byte, prev_hash: [32]byte, height: int) -> string {
	// Everything below the activation height is plain history.
	if height < params.activation_height {
		return ""
	}
	if len(txs) == 0 {
		return "block has no coinbase"
	}

	scripts := make([][]byte, len(txs[0].outputs), context.temp_allocator)
	for out, i in txs[0].outputs {
		scripts[i] = out.script_pubkey
	}
	accepts := new(Bmm_Accepts, context.temp_allocator)
	if v := apply_coinbase(st, params, scripts, height, accepts); v != "" {
		return v
	}

	unconsolidated := make([dynamic]Ctip, 0, 4, context.temp_allocator)
	bmm_slots: [256]bool
	for tx_idx in 1 ..< len(txs) {
		tx := &txs[tx_idx]
		if v := process_tx(st, params, tx, txids[tx_idx], &unconsolidated); v != "" {
			return v
		}
		// BIP301 M8: the request must be for a commitment this block's
		// coinbase accepted, must name this block's parent, and there may be
		// only one per sidechain per block.
		if len(tx.outputs) == 0 { continue }
		req, is_m8 := parse_m8_script(tx.outputs[0].script_pubkey)
		if !is_m8 { continue }
		if !accepts.has[req.sidechain] || accepts.h_star[req.sidechain] != req.h_star {
			return "BMM request without a matching coinbase BMM accept"
		}
		if req.prev_main_block != prev_hash {
			return "BMM request does not name the previous block"
		}
		if bmm_slots[req.sidechain] {
			return "more than one BMM request for the same sidechain"
		}
		bmm_slots[req.sidechain] = true
	}

	if len(unconsolidated) > 0 {
		return "block leaves a deposit unconsolidated into its sidechain's treasury"
	}
	return ""
}
