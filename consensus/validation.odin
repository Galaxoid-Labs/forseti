package consensus

import crypto "../crypto"
import "../script"
import "../wire"

WITNESS_SCALE_FACTOR :: 4
MAX_BLOCK_SIGOPS_COST :: 80_000
LOCKTIME_THRESHOLD :: u32(500_000_000)

COINBASE_WITNESS_COMMITMENT_HEADER :: [4]byte{0xaa, 0x21, 0xa9, 0xed}

Consensus_Error :: enum {
	None,
	Bad_Pow,
	Bad_Pow_Bits,
	No_Transactions,
	Bad_Coinbase_Not_First,
	Coinbase_In_Non_First,
	Bad_Merkle_Root,
	Block_Too_Large,
	Block_Sigops_Too_Many,
	Bad_Tx_Empty_Inputs,
	Bad_Tx_Empty_Outputs,
	Bad_Tx_Negative_Value,
	Bad_Tx_Too_Large_Value,
	Bad_Tx_Duplicate_Inputs,
	Bad_Tx_Prevout_Null,
	Bad_Coinbase_Length,
	Bad_Witness_Commitment,
	Bad_Witness_Nonce,
	Bad_Signet_Signature,
	// Contextual errors produced by chain/chainstate.odin during connect_block
	Duplicate_Tx,
	Bad_Merkle_Mutated,  // CVE-2012-2459: tx list has a duplicated subtree (right hash, wrong bytes)
	Unexpected_Witness,  // witness data in a block whose coinbase has no witness commitment
	Bad_Coinbase_Value,
	Inputs_Unavailable,
	Bad_Script,
}

// Verify block header proof-of-work.
check_block_header :: proc(header: ^wire.Block_Header, params: ^Chain_Params) -> Consensus_Error {
	hash := wire.block_header_hash(header)
	if !check_proof_of_work(hash, header.bits, params) {
		return .Bad_Pow
	}
	return .None
}

// Full context-free block validation.
check_block :: proc(block: ^wire.Block, height: int, params: ^Chain_Params, precomputed_txids: []crypto.Hash256 = nil) -> Consensus_Error {
	// 1. Check header PoW
	header := block.header
	err := check_block_header(&header, params)
	if err != .None {
		return err
	}

	// 2. Must have at least one transaction
	if len(block.txs) == 0 {
		return .No_Transactions
	}

	// 3. First transaction must be coinbase
	first_tx := block.txs[0]
	if !is_coinbase_tx(&first_tx) {
		return .Bad_Coinbase_Not_First
	}

	// 4. No other transaction may be coinbase
	for i in 1 ..< len(block.txs) {
		tx := block.txs[i]
		if is_coinbase_tx(&tx) {
			return .Coinbase_In_Non_First
		}
	}

	// 4b. Signet challenge validation (BIP325)
	if params.signet_challenge_len > 0 && height > 0 {
		signet_err := check_signet_block(block, params)
		if signet_err != .None {
			return signet_err
		}
	}

	// 5. Per-tx sanity checks
	for i in 0 ..< len(block.txs) {
		tx := block.txs[i]
		tx_err := check_tx_sanity(&tx)
		if tx_err != .None {
			return tx_err
		}
	}

	// 6. Verify merkle root
	tx_ids: []crypto.Hash256
	if len(precomputed_txids) > 0 && len(precomputed_txids) == len(block.txs) {
		tx_ids = precomputed_txids
	} else {
		computed_ids := make([]crypto.Hash256, len(block.txs), context.temp_allocator)
		for i in 0 ..< len(block.txs) {
			tx := block.txs[i]
			computed_ids[i] = wire.tx_id(&tx)
		}
		tx_ids = computed_ids
	}
	computed_root, mutated := crypto.merkle_root_checked(tx_ids)
	if computed_root != block.header.merkle_root {
		return .Bad_Merkle_Root
	}
	// CVE-2012-2459: a duplicated tx subtree yields the same root. Core
	// rejects these as "bad-txns-duplicate" (a mutation, not an invalid block).
	if mutated {
		return .Bad_Merkle_Mutated
	}

	// 7. Check block weight
	if get_block_weight(block) > wire.MAX_BLOCK_WEIGHT {
		return .Block_Too_Large
	}

	// 8. Check sigops
	if count_block_sigops(block) * WITNESS_SCALE_FACTOR > MAX_BLOCK_SIGOPS_COST {
		return .Block_Sigops_Too_Many
	}

	// 9. Check witness commitment (if segwit active)
	if height >= params.segwit_height {
		// Core CheckWitnessMalleation: if the coinbase carries a witness
		// commitment it MUST verify — whether or not any tx in THIS copy has
		// witness data. (Checking only "when some tx has a witness" let a peer
		// hand us a real block with the witnesses stripped: same header hash,
		// commitment check skipped, block accepted under assumevalid or wedged
		// above it.) With no commitment, no tx may carry witness data.
		if has_witness_commitment(block) {
			witness_err := check_witness_commitment(block)
			if witness_err != .None {
				return witness_err
			}
		} else {
			for i in 0 ..< len(block.txs) {
				tx := block.txs[i]
				if wire.tx_has_witness(&tx) {
					return .Unexpected_Witness
				}
			}
		}
	}

	return .None
}

// Basic transaction sanity checks (context-free).
check_tx_sanity :: proc(tx: ^wire.Tx) -> Consensus_Error {
	if len(tx.inputs) == 0 {
		return .Bad_Tx_Empty_Inputs
	}
	if len(tx.outputs) == 0 {
		return .Bad_Tx_Empty_Outputs
	}

	total_out: i64 = 0
	for i in 0 ..< len(tx.outputs) {
		if tx.outputs[i].value < 0 {
			return .Bad_Tx_Negative_Value
		}
		if tx.outputs[i].value > MAX_MONEY {
			return .Bad_Tx_Too_Large_Value
		}
		total_out += tx.outputs[i].value
		if total_out > MAX_MONEY {
			return .Bad_Tx_Too_Large_Value
		}
	}

	// Duplicate inputs (Core CheckTransaction "bad-txns-inputs-duplicate",
	// CVE-2018-17144). Must be checked HERE, context-free: the mempool sums
	// input values before anything spends them, so [A, A] would otherwise count
	// A twice and be accepted, relayed and put in a block template.
	if has_duplicate_inputs(tx) {
		return .Bad_Tx_Duplicate_Inputs
	}

	if is_coinbase_tx(tx) {
		// Core: "bad-cb-length" — coinbase scriptSig must be 2..100 bytes.
		n := len(tx.inputs[0].script_sig)
		if n < 2 || n > 100 {
			return .Bad_Coinbase_Length
		}
	} else {
		// Core: "bad-txns-prevout-null" — only a coinbase may reference the
		// null outpoint.
		for i in 0 ..< len(tx.inputs) {
			po := tx.inputs[i].previous_output
			if po.index == 0xffffffff && po.hash == wire.HASH_ZERO {
				return .Bad_Tx_Prevout_Null
			}
		}
	}

	return .None
}

// True when two inputs of `tx` spend the same outpoint. Small txs (the vast
// majority) use a quadratic scan with no allocation; larger ones use a set.
has_duplicate_inputs :: proc(tx: ^wire.Tx) -> bool {
	n := len(tx.inputs)
	if n < 2 {
		return false
	}
	if n <= 16 {
		for i in 1 ..< n {
			a := tx.inputs[i].previous_output
			for j in 0 ..< i {
				b := tx.inputs[j].previous_output
				if a.index == b.index && a.hash == b.hash {
					return true
				}
			}
		}
		return false
	}
	seen := make(map[wire.Outpoint]struct{}, n, context.temp_allocator)
	for i in 0 ..< n {
		op := tx.inputs[i].previous_output
		if op in seen {
			return true
		}
		seen[op] = {}
	}
	return false
}

// BIP34: the script prefix a coinbase scriptSig must start with at `height`,
// i.e. Bitcoin Core's `CScript() << nHeight`: OP_0 for 0, OP_1..OP_16 for
// 1..16, otherwise a minimal CScriptNum push. Returns the number of bytes
// written into `buf`.
bip34_height_script :: proc(height: int, buf: ^[9]byte) -> int {
	if height == 0 {
		buf[0] = 0x00
		return 1
	}
	if height >= 1 && height <= 16 {
		buf[0] = 0x50 + u8(height)
		return 1
	}
	n := 0
	h := height
	for h > 0 {
		buf[1 + n] = u8(h & 0xff)
		n += 1
		h >>= 8
	}
	if buf[n] & 0x80 != 0 { // top bit set -> needs a sign byte
		buf[1 + n] = 0
		n += 1
	}
	buf[0] = u8(n)
	return 1 + n
}

// BIP34 ("bad-cb-height"): from bip34_height on, the coinbase scriptSig must
// begin with the block height.
check_coinbase_height :: proc(coinbase: ^wire.Tx, height: int) -> bool {
	if len(coinbase.inputs) == 0 {
		return false
	}
	expect: [9]byte
	n := bip34_height_script(height, &expect)
	sig := coinbase.inputs[0].script_sig
	if len(sig) < n {
		return false
	}
	for i in 0 ..< n {
		if sig[i] != expect[i] {
			return false
		}
	}
	return true
}

// Check if a transaction is a coinbase transaction.
is_coinbase_tx :: proc(tx: ^wire.Tx) -> bool {
	if len(tx.inputs) != 1 {
		return false
	}
	if tx.inputs[0].previous_output.hash != wire.HASH_ZERO {
		return false
	}
	if tx.inputs[0].previous_output.index != 0xffffffff {
		return false
	}
	return true
}

// Check if a transaction is final for inclusion in a block at the given height and time.
// Implements Bitcoin Core's IsFinalTx.
// `ecash_rules`: on eCash a transaction whose nLockTime is exactly
// ECASH_REPLAY_LOCKTIME is always final (opt-in replay protection — on Bitcoin
// the same value is a block height that will never be reached).
is_tx_final :: proc(tx: ^wire.Tx, height: int, block_time: u32, ecash_rules := false) -> bool {
	if tx.locktime == 0 {
		return true
	}
	if ecash_rules && tx.locktime == ECASH_REPLAY_LOCKTIME {
		return true
	}
	// Height-based or time-based locktime
	lock_threshold: i64
	if tx.locktime < LOCKTIME_THRESHOLD {
		lock_threshold = i64(height)
	} else {
		lock_threshold = i64(block_time)
	}
	if i64(tx.locktime) < lock_threshold {
		return true
	}
	// If locktime hasn't passed, tx is still final if all inputs are final (sequence == 0xFFFFFFFF)
	for i in 0 ..< len(tx.inputs) {
		if tx.inputs[i].sequence != 0xFFFFFFFF {
			return false
		}
	}
	return true
}

// Calculate block weight: base_size * 3 + total_size.
get_block_weight :: proc(block: ^wire.Block) -> int {
	// Serialize header (always 80 bytes)
	base_size := wire.BLOCK_HEADER_SIZE
	total_size := wire.BLOCK_HEADER_SIZE

	// CompactSize for tx count
	cs_len := wire.compact_size_length(u64(len(block.txs)))
	base_size += cs_len
	total_size += cs_len

	for i in 0 ..< len(block.txs) {
		tx := block.txs[i]
		w_base := wire.writer_init(context.temp_allocator)
		wire.serialize_tx_no_witness(&w_base, &tx)
		tx_base := wire.writer_len(&w_base)

		w_total := wire.writer_init(context.temp_allocator)
		wire.serialize_tx(&w_total, &tx)
		tx_total := wire.writer_len(&w_total)

		base_size += tx_base
		total_size += tx_total
	}

	return base_size * 3 + total_size
}

// Calculate transaction weight.
get_tx_weight :: proc(tx: ^wire.Tx) -> int {
	w_base := wire.writer_init(context.temp_allocator)
	wire.serialize_tx_no_witness(&w_base, tx)
	base_size := wire.writer_len(&w_base)

	w_total := wire.writer_init(context.temp_allocator)
	wire.serialize_tx(&w_total, tx)
	total_size := wire.writer_len(&w_total)

	return base_size * 3 + total_size
}

// Calculate transaction virtual size.
get_tx_vsize :: proc(tx: ^wire.Tx) -> int {
	weight := get_tx_weight(tx)
	return (weight + 3) / 4
}

// Count legacy sigops in a script (no P2SH expansion).
count_legacy_sigops :: proc(s: []byte) -> int {
	count := 0
	i := 0
	for i < len(s) {
		op := s[i]
		i += 1

		// Skip push data
		if op <= 0x4b { // direct push (1-75 bytes)
			i += int(op)
			continue
		}
		if op == 0x4c { // OP_PUSHDATA1
			if i >= len(s) do break
			size := int(s[i])
			i += 1 + size
			continue
		}
		if op == 0x4d { // OP_PUSHDATA2
			if i + 1 >= len(s) do break
			size := int(s[i]) | (int(s[i + 1]) << 8)
			i += 2 + size
			continue
		}
		if op == 0x4e { // OP_PUSHDATA4
			if i + 3 >= len(s) do break
			size := int(s[i]) | (int(s[i + 1]) << 8) | (int(s[i + 2]) << 16) | (int(s[i + 3]) << 24)
			i += 4 + size
			continue
		}

		// Count sigops
		switch op {
		case 0xac, 0xad: // OP_CHECKSIG, OP_CHECKSIGVERIFY
			count += 1
		case 0xae, 0xaf: // OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY
			count += 20 // MAX_PUBKEYS_PER_MULTISIG
		}
	}
	return count
}

// Count total legacy sigops in a block (inputs + outputs).
count_block_sigops :: proc(block: ^wire.Block) -> int {
	count := 0
	for i in 0 ..< len(block.txs) {
		tx := block.txs[i]
		for j in 0 ..< len(tx.inputs) {
			count += count_legacy_sigops(tx.inputs[j].script_sig)
		}
		for j in 0 ..< len(tx.outputs) {
			count += count_legacy_sigops(tx.outputs[j].script_pubkey)
		}
	}
	return count
}

// Get script verification flags based on BIP activation heights.
get_script_flags :: proc(height: int, params: ^Chain_Params) -> script.Verify_Flags {
	flags := script.Verify_Flags{}

	// P2SH (BIP16)
	if height >= params.p2sh_height {
		flags += {.P2SH}
	}

	// BIP66 — strict DER. Strict_Enc (pubkey encoding) is policy-only in
	// Bitcoin Core (STRICTENC): hybrid/malformed pubkeys were mined historically.
	if height >= params.bip66_height {
		flags += {.DER_Sig}
	}

	// BIP65 — CHECKLOCKTIMEVERIFY
	if height >= params.bip65_height {
		flags += {.Check_Locktime}
	}

	// CSV — CHECKSEQUENCEVERIFY
	if height >= params.csv_height {
		flags += {.Check_Sequence}
	}

	// SegWit (BIP141) + NULLDUMMY (BIP147). Low_S, Null_Fail, and
	// Witness_Pub_Key_Compressed are policy-only in Bitcoin Core — enforcing
	// them here rejects valid blocks (e.g. signet 297396: P2SH script that
	// drops failed CHECKSIG results, tripping Null_Fail).
	if height >= params.segwit_height {
		flags += {.Witness, .Null_Dummy}
	}

	// Taproot (BIP341/342). Before activation, witness v1 (P2TR) outputs are
	// unknown-version anyone-can-spend and MUST NOT be validated as Taproot —
	// they were spent with empty witnesses historically (mainnet 692261 tx 193).
	if height >= params.taproot_height {
		flags += {.Taproot}
	}

	// eCash script rules are not height-gated in the reference (the fork's
	// interpreter applies them to every block of that chain).
	if params.ecash_rules {
		flags += {.Ecash}
	}

	return flags
}

// BIP141: Check witness commitment in coinbase.
// Index of the coinbase output holding the BIP141 witness commitment (the
// LAST matching output), or -1.
witness_commitment_index :: proc(block: ^wire.Block) -> int {
	if len(block.txs) == 0 {
		return -1
	}
	coinbase := block.txs[0]
	for i := len(coinbase.outputs) - 1; i >= 0; i -= 1 {
		spk := coinbase.outputs[i].script_pubkey
		if len(spk) >= 38 && spk[0] == 0x6a && spk[1] == 0x24 { // OP_RETURN OP_PUSH36
			if spk[2] == COINBASE_WITNESS_COMMITMENT_HEADER[0] &&
			   spk[3] == COINBASE_WITNESS_COMMITMENT_HEADER[1] &&
			   spk[4] == COINBASE_WITNESS_COMMITMENT_HEADER[2] &&
			   spk[5] == COINBASE_WITNESS_COMMITMENT_HEADER[3] {
				return i
			}
		}
	}
	return -1
}

has_witness_commitment :: proc(block: ^wire.Block) -> bool {
	return witness_commitment_index(block) >= 0
}

check_witness_commitment :: proc(block: ^wire.Block) -> Consensus_Error {
	if len(block.txs) == 0 {
		return .Bad_Witness_Commitment
	}

	coinbase := block.txs[0]

	commitment_idx := witness_commitment_index(block)

	if commitment_idx < 0 {
		return .Bad_Witness_Commitment
	}

	// Coinbase must have witness with exactly 1 item of 32 bytes (the nonce)
	if !wire.tx_has_witness(&coinbase) {
		return .Bad_Witness_Nonce
	}
	if len(coinbase.witness) == 0 || len(coinbase.witness[0]) != 1 || len(coinbase.witness[0][0]) != 32 {
		return .Bad_Witness_Nonce
	}
	nonce := coinbase.witness[0][0]

	// Compute witness merkle root
	// coinbase wtxid is all zeros, other txs use their wtxid
	wtxids := make([]crypto.Hash256, len(block.txs), context.temp_allocator)
	wtxids[0] = crypto.HASH_ZERO // coinbase
	for i in 1 ..< len(block.txs) {
		tx := block.txs[i]
		wtxids[i] = wire.tx_witness_id(&tx)
	}
	witness_root := crypto.merkle_root(wtxids)

	// commitment = SHA256d(witness_root || nonce)
	commitment_data: [64]byte
	for i in 0 ..< 32 {
		commitment_data[i] = witness_root[i]
	}
	for i in 0 ..< 32 {
		commitment_data[i + 32] = nonce[i]
	}
	computed_commitment := crypto.sha256d(commitment_data[:])

	// Compare against the stored commitment
	stored_commitment: [32]byte
	spk := coinbase.outputs[commitment_idx].script_pubkey
	for i in 0 ..< 32 {
		stored_commitment[i] = spk[6 + i]
	}

	if computed_commitment != stored_commitment {
		return .Bad_Witness_Commitment
	}

	return .None
}
