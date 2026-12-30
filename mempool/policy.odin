package mempool

import "../consensus"
import "../script"
import "../wire"

// Relay policy constants.
MAX_STANDARD_TX_WEIGHT :: 400_000          // 100 kvB
MIN_STANDARD_TX_VERSION :: i32(1)
MAX_STANDARD_TX_VERSION :: i32(2)
MAX_STANDARD_SIGOPS :: 4000
MAX_STANDARD_TX_SIGOPS_COST :: 16_000     // MAX_BLOCK_SIGOPS_COST / 5
MIN_STANDARD_TX_NONWITNESS_SIZE :: 65      // smaller txs can be confused with a Merkle inner node
MAX_STANDARD_SCRIPTSIG_SIZE :: 1650
MAX_P2SH_SIGOPS :: 15
MAX_STANDARD_P2WSH_SCRIPT_SIZE :: 3600
MAX_STANDARD_P2WSH_STACK_ITEMS :: 100
MAX_STANDARD_P2WSH_STACK_ITEM_SIZE :: 80
MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE :: 80
BYTES_PER_SIGOP :: 20                      // -bytespersigop default
MAX_STANDARD_SCRIPTPUBKEY_SIZE :: 10_000
MAX_OP_RETURN_SIZE :: 83                   // Bitcoin Core -datacarriersize default (OP_RETURN + push + 80 bytes data)
MAX_OP_RETURN_COUNT :: 1                    // -datacarriercount default: max OP_RETURN outputs/tx (1 = pre-Core-v30; v30 relaxed to many)

// Check transaction against standard relay policy.
// The eCash node's CScript::IsDrivechain: exactly four bytes, the first being
// OP_DRIVECHAIN (0xb7). A sidechain's treasury output. Its Solver calls this
// TxoutType::DRIVECHAIN, which makes it standard both to create and to spend;
// on every Bitcoin network the same bytes are an ordinary non-standard script.
ECASH_OP_DRIVECHAIN :: 0xb7

is_ecash_drivechain_script :: proc(spk: []byte) -> bool {
	return len(spk) == 4 && spk[0] == ECASH_OP_DRIVECHAIN
}

check_tx_policy :: proc(tx: ^wire.Tx, config: ^Mempool_Config = nil) -> Mempool_Error {
	// 1. Version must be in [1, 2]
	if tx.version < MIN_STANDARD_TX_VERSION || tx.version > MAX_STANDARD_TX_VERSION {
		return .Non_Standard
	}

	// 2. Weight must not exceed limit
	weight := consensus.get_tx_weight(tx)
	if weight > MAX_STANDARD_TX_WEIGHT {
		return .Non_Standard
	}

	// 2b. Core: "tx-size-small" — the non-witness serialization must be at
	// least 65 bytes.
	{
		w := wire.writer_init(context.temp_allocator)
		wire.serialize_tx_no_witness(&w, tx)
		if wire.writer_len(&w) < MIN_STANDARD_TX_NONWITNESS_SIZE {
			return .Non_Standard
		}
	}

	// Resolve config values (use defaults if no config provided)
	datacarrier := config != nil ? config.datacarrier : true
	datacarrier_size := config != nil ? config.datacarrier_size : MAX_OP_RETURN_SIZE
	datacarrier_count := config != nil ? config.datacarrier_count : MAX_OP_RETURN_COUNT
	permit_bare_multisig := config != nil ? config.permit_bare_multisig : true
	dust_relay_fee := config != nil ? config.dust_relay_fee : DUST_RELAY_FEE_PER_KVB

	// 3. All outputs must have standard script types and not be dust
	null_data_count := 0 // number of OP_RETURN (data-carrier) outputs seen
	for i in 0 ..< len(tx.outputs) {
		spk := tx.outputs[i].script_pubkey

		// Script pubkey must not be too large
		if len(spk) > MAX_STANDARD_SCRIPTPUBKEY_SIZE {
			return .Non_Standard
		}

		// Must be a standard output type
		stype := script.classify_script(spk)
		// eCash: TxoutType::DRIVECHAIN is a standard output type there (the
		// dust and zero-value rules below still apply to it).
		is_drivechain := config != nil && config.ecash_drivechain && is_ecash_drivechain_script(spk)
		if stype == .Non_Standard && !is_drivechain {
			// Bare multisig is standard up to 3 keys (Core IsStandard), when
			// -permitbaremultisig allows it at all.
			_, n_keys, is_multisig := script.match_bare_multisig(spk)
			if !is_multisig || n_keys > 3 || !permit_bare_multisig {
				return .Non_Standard
			}
		}

		// OP_RETURN: reject if datacarrier disabled, over the size limit, or if the
		// tx has more data-carrier outputs than allowed. datacarrier_count defaults
		// to 1 (pre-Core-v30 single-OP_RETURN policy); Core v30 relaxed relay to
		// permit multiple. Raise --datacarriercount to allow more (e.g. to match the
		// permissive ecash/v30 relay policy).
		if stype == .Null_Data {
			if !datacarrier {
				return .Non_Standard
			}
			if len(spk) > datacarrier_size {
				return .Non_Standard
			}
			null_data_count += 1
			if null_data_count > datacarrier_count {
				return .Non_Standard
			}
		}

		// OP_RETURN outputs are exempt from dust check
		if stype != .Null_Data {
			if _is_dust_with_fee(&tx.outputs[i], dust_relay_fee) {
				return .Non_Standard
			}
		}

		// No null (zero) values on non-data outputs
		if stype != .Null_Data && tx.outputs[i].value == 0 {
			return .Non_Standard
		}
	}

	// 4. All scriptSig must be push-only
	for i in 0 ..< len(tx.inputs) {
		// Core: "scriptsig-size" — 1650 bytes covers a 15-of-15 P2SH multisig.
		if len(tx.inputs[i].script_sig) > MAX_STANDARD_SCRIPTSIG_SIZE {
			return .Non_Standard
		}
		if len(tx.inputs[i].script_sig) > 0 && !script.is_push_only(tx.inputs[i].script_sig) {
			return .Non_Standard
		}
	}

	// 5. Sigops check
	sigops := 0
	for i in 0 ..< len(tx.inputs) {
		sigops += consensus.count_legacy_sigops(tx.inputs[i].script_sig)
	}
	for i in 0 ..< len(tx.outputs) {
		sigops += consensus.count_legacy_sigops(tx.outputs[i].script_pubkey)
	}
	if sigops > MAX_STANDARD_SIGOPS {
		return .Too_Many_Sigops
	}

	return .None
}


// Check if an output is below the dust threshold with a custom dust relay fee.
_is_dust_with_fee :: proc(output: ^wire.Tx_Out, dust_relay_fee: i64) -> bool {
	return output.value < get_dust_threshold(output.script_pubkey, dust_relay_fee)
}

// Core's AreInputsStandard: every spent output must be a standard type that
// is spendable today, and a P2SH redeem script may hold at most 15 sigops.
// spent_outputs[i] is the output input i spends.
check_inputs_standard :: proc(tx: ^wire.Tx, spent_outputs: []wire.Tx_Out, ecash_drivechain := false) -> bool {
	for i in 0 ..< len(tx.inputs) {
		spk := spent_outputs[i].script_pubkey
		#partial switch script.classify_script(spk) {
		case .Non_Standard:
			if ecash_drivechain && is_ecash_drivechain_script(spk) {
				continue // a known type on eCash (TxoutType::DRIVECHAIN)
			}
			// Bare multisig is a known type whatever its size (TxoutType::MULTISIG).
			if _, _, ok := script.match_bare_multisig(spk); !ok {
				return false
			}
		case .Witness_Unknown:
			// Pay-to-anchor is the one known program in this class.
			if !script.is_pay_to_anchor(spk) {
				return false
			}
		case .P2SH:
			redeem, ok := consensus.p2sh_redeem_script(tx.inputs[i].script_sig)
			if !ok || len(tx.inputs[i].script_sig) == 0 {
				return false
			}
			if consensus.count_sigops_accurate(redeem) > MAX_P2SH_SIGOPS {
				return false
			}
		}
	}
	return true
}

// Core's IsWitnessStandard: limits on the witness of each input.
check_witness_standard :: proc(tx: ^wire.Tx, spent_outputs: []wire.Tx_Out) -> bool {
	for i in 0 ..< len(tx.inputs) {
		if i >= len(tx.witness) || len(tx.witness[i]) == 0 {
			continue
		}
		wit := tx.witness[i]
		prev := spent_outputs[i].script_pubkey

		// Witness stuffing on pay-to-anchor.
		if script.is_pay_to_anchor(prev) {
			return false
		}

		p2sh := false
		if script.classify_script(prev) == .P2SH {
			redeem, ok := consensus.p2sh_redeem_script(tx.inputs[i].script_sig)
			if !ok || len(tx.inputs[i].script_sig) == 0 {
				return false
			}
			prev = redeem
			p2sh = true
		}

		version, program, is_wit := script.is_witness_program(prev)
		if !is_wit {
			return false // a witness with nothing to consume it
		}

		if version == 0 && len(program) == 32 {
			if len(wit[len(wit) - 1]) > MAX_STANDARD_P2WSH_SCRIPT_SIZE {
				return false
			}
			items := len(wit) - 1
			if items > MAX_STANDARD_P2WSH_STACK_ITEMS {
				return false
			}
			for j in 0 ..< items {
				if len(wit[j]) > MAX_STANDARD_P2WSH_STACK_ITEM_SIZE {
					return false
				}
			}
		}

		if version == 1 && len(program) == 32 && !p2sh {
			stack := wit
			if len(stack) >= 2 && len(stack[len(stack) - 1]) > 0 && stack[len(stack) - 1][0] == 0x50 {
				return false // annexes are non-standard
			}
			if len(stack) >= 2 {
				control := stack[len(stack) - 1]
				stack = stack[:len(stack) - 2] // drop control block and script
				if len(control) == 0 {
					return false
				}
				if control[0] & 0xfe == 0xc0 {
					for item in stack {
						if len(item) > MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE {
							return false
						}
					}
				}
			}
		}
	}
	return true
}
