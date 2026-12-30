package consensus

import crypto "../crypto"
import "../wire"
import "core:encoding/hex"
import "core:fmt"
import "core:log"
import "core:testing"

// --- Helpers ---

hex_decode :: proc(s: string) -> []u8 {
	bytes, _ := hex.decode(transmute([]u8)s, context.temp_allocator)
	return bytes
}

hex_encode :: proc(data: []u8) -> string {
	return string(hex.encode(data, context.temp_allocator))
}

hash_to_hex :: proc(h: Hash256) -> string {
	h := h
	return hex_encode(h[:])
}

// Build a minimal coinbase transaction.
make_coinbase :: proc(height: int, allocator := context.temp_allocator, value: i64 = 50 * 100_000_000, extra_nonce: u32 = 0) -> wire.Tx {
	// Coinbase scriptSig: the BIP34 height exactly as consensus requires it
	// (CScript() << height), then a 4-byte extra-nonce push — always present so
	// the script meets the 2-byte coinbase minimum at heights 0..16 (where the
	// height is a single opcode) and fork-test branches get distinct txids.
	hbuf: [9]byte
	hn := bip34_height_script(height, &hbuf)
	script_sig := make([]byte, hn + 5, allocator)
	copy(script_sig, hbuf[:hn])
	script_sig[hn] = 0x04 // push 4 bytes
	script_sig[hn + 1] = byte(extra_nonce)
	script_sig[hn + 2] = byte(extra_nonce >> 8)
	script_sig[hn + 3] = byte(extra_nonce >> 16)
	script_sig[hn + 4] = byte(extra_nonce >> 24)

	inputs := make([]wire.Tx_In, 1, allocator)
	inputs[0] = wire.Tx_In {
		previous_output = wire.Outpoint {
			hash  = wire.HASH_ZERO,
			index = 0xffffffff,
		},
		script_sig      = script_sig,
		sequence        = 0xffffffff,
	}

	// Output: 50 BTC to a dummy P2PKH script
	script_pubkey := make([]byte, 25, allocator)
	script_pubkey[0] = 0x76 // OP_DUP
	script_pubkey[1] = 0xa9 // OP_HASH160
	script_pubkey[2] = 0x14 // push 20 bytes
	// bytes 3..22 are zero (dummy pubkey hash)
	script_pubkey[23] = 0x88 // OP_EQUALVERIFY
	script_pubkey[24] = 0xac // OP_CHECKSIG

	outputs := make([]wire.Tx_Out, 1, allocator)
	outputs[0] = wire.Tx_Out {
		value         = value,
		script_pubkey = script_pubkey,
	}

	return wire.Tx {
		version  = 1,
		inputs   = inputs,
		outputs  = outputs,
		locktime = 0,
	}
}

// Increment nonce until PoW passes (trivial for regtest).
mine_block :: proc(block: ^wire.Block, params: ^Chain_Params) {
	for nonce := u32(0); nonce < 0xffffffff; nonce += 1 {
		block.header.nonce = nonce
		hash := wire.block_header_hash(&block.header)
		if check_proof_of_work(hash, block.header.bits, params) {
			return
		}
	}
}

// --- bits_to_target / target_to_bits tests ---

@(test)
test_bits_to_target :: proc(t: ^testing.T) {
	// mainnet genesis: 0x1d00ffff -> 00000000ffff0000...0000
	target := bits_to_target(0x1d00ffff)
	testing.expect(t, target[0] == 0x00, "byte 0")
	testing.expect(t, target[1] == 0x00, "byte 1")
	testing.expect(t, target[2] == 0x00, "byte 2")
	testing.expect(t, target[3] == 0x00, "byte 3")
	testing.expect(t, target[4] == 0xff, "byte 4")
	testing.expect(t, target[5] == 0xff, "byte 5")
	testing.expect(t, target[6] == 0x00, "byte 6")

	// Round-trip
	bits_rt := target_to_bits(target)
	testing.expect_value(t, bits_rt, u32(0x1d00ffff))

	// Another known pair: block 32256 nBits = 0x1b0404cb
	target2 := bits_to_target(0x1b0404cb)
	bits_rt2 := target_to_bits(target2)
	testing.expect_value(t, bits_rt2, u32(0x1b0404cb))

	// Zero mantissa => zero target
	zero_target := bits_to_target(0x1d000000)
	testing.expect(t, u256_is_zero(zero_target), "zero mantissa should give zero target")

	// Negative mantissa (MSB set) => zero target
	neg_target := bits_to_target(0x1d800000)
	testing.expect(t, u256_is_zero(neg_target), "negative mantissa should give zero target")
}

// --- Proof of work tests ---

@(test)
test_check_proof_of_work_genesis :: proc(t: ^testing.T) {
	// Mainnet genesis header
	header_hex :=
		"01000000" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a" +
		"29ab5f49" +
		"ffff001d" +
		"1dac2b7c"
	header_bytes := hex_decode(header_hex)
	r := wire.reader_init(header_bytes)
	header, _ := wire.deserialize_block_header(&r)
	hash := wire.block_header_hash(&header)

	params := MAINNET_PARAMS
	ok := check_proof_of_work(hash, header.bits, &params)
	testing.expect(t, ok, "genesis block should pass PoW check")
}

@(test)
test_check_proof_of_work_bad :: proc(t: ^testing.T) {
	// Same genesis header but with modified nonce
	header_hex :=
		"01000000" +
		"0000000000000000000000000000000000000000000000000000000000000000" +
		"3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a" +
		"29ab5f49" +
		"ffff001d" +
		"00000000" // nonce zeroed
	header_bytes := hex_decode(header_hex)
	r := wire.reader_init(header_bytes)
	header, _ := wire.deserialize_block_header(&r)
	hash := wire.block_header_hash(&header)

	params := MAINNET_PARAMS
	ok := check_proof_of_work(hash, header.bits, &params)
	testing.expect(t, !ok, "modified nonce should fail PoW check")
}

// --- Block subsidy tests ---

@(test)
test_block_subsidy :: proc(t: ^testing.T) {
	params := MAINNET_PARAMS
	testing.expect_value(t, get_block_subsidy(0, &params), i64(50_0000_0000))
	testing.expect_value(t, get_block_subsidy(209_999, &params), i64(50_0000_0000))
	testing.expect_value(t, get_block_subsidy(210_000, &params), i64(25_0000_0000))
	testing.expect_value(t, get_block_subsidy(420_000, &params), i64(12_5000_0000))
	testing.expect_value(t, get_block_subsidy(630_000, &params), i64(6_2500_0000))
	testing.expect_value(t, get_block_subsidy(840_000, &params), i64(3_1250_0000))
}

@(test)
test_block_subsidy_halving_limit :: proc(t: ^testing.T) {
	params := MAINNET_PARAMS
	// After 64 halvings, subsidy should be 0
	testing.expect_value(t, get_block_subsidy(64 * 210_000, &params), i64(0))
}

// --- Amount validation tests ---

@(test)
test_is_valid_amount :: proc(t: ^testing.T) {
	testing.expect(t, is_valid_amount(0), "0 should be valid")
	testing.expect(t, is_valid_amount(MAX_MONEY), "MAX_MONEY should be valid")
	testing.expect(t, !is_valid_amount(-1), "-1 should be invalid")
	testing.expect(t, !is_valid_amount(MAX_MONEY + 1), "MAX_MONEY+1 should be invalid")
	testing.expect(t, is_valid_amount(1), "1 should be valid")
	testing.expect(t, is_valid_amount(COIN), "1 BTC should be valid")
}

// --- Script flags tests ---

@(test)
test_cumulative_subsidy :: proc(t: ^testing.T) {
	params := MAINNET_PARAMS
	// Genesis alone: one 50-BTC subsidy.
	testing.expect_value(t, get_cumulative_subsidy(0, &params), i64(50) * COIN)
	// Last block of the first halving epoch: 210000 blocks x 50 BTC.
	testing.expect_value(t, get_cumulative_subsidy(209_999, &params), i64(210_000) * 50 * COIN)
	// First block after the halving adds 25 BTC.
	testing.expect_value(t, get_cumulative_subsidy(210_000, &params), i64(210_000) * 50 * COIN + 25 * COIN)
	// Must never exceed the 21M cap, even far in the future.
	testing.expect(t, get_cumulative_subsidy(100_000_000, &params) <= MAX_MONEY, "cumulative supply <= MAX_MONEY")
	testing.expect(t, get_cumulative_subsidy(100_000_000, &params) > 20_900_000 * COIN, "approaches 21M")
	// Below genesis is zero.
	testing.expect_value(t, get_cumulative_subsidy(-1, &params), i64(0))
}

@(test)
test_get_script_flags :: proc(t: ^testing.T) {
	// Pre-BIP66 mainnet height (< 363725)
	params := MAINNET_PARAMS
	flags_pre := get_script_flags(363_724, &params)
	testing.expect(t, .P2SH in flags_pre, "P2SH should be active at height 363724")
	testing.expect(t, .DER_Sig not_in flags_pre, "DER_Sig should NOT be active before BIP66")
	testing.expect(t, .Witness not_in flags_pre, "Witness should NOT be active before SegWit")

	// Post-SegWit mainnet height (>= 481824)
	flags_post := get_script_flags(481_824, &params)
	testing.expect(t, .P2SH in flags_post, "P2SH should be active")
	testing.expect(t, .DER_Sig in flags_post, "DER_Sig should be active")
	testing.expect(t, .Check_Locktime in flags_post, "Check_Locktime should be active")
	testing.expect(t, .Check_Sequence in flags_post, "Check_Sequence should be active")
	testing.expect(t, .Witness in flags_post, "Witness should be active")
	testing.expect(t, .Null_Dummy in flags_post, "Null_Dummy should be active")
	// Taproot NOT active at 481824 — witness v1 is anyone-can-spend until 709632
	// (mainnet 692261 tx 193 spends pre-activation v1 outputs with empty witness).
	testing.expect(t, .Taproot not_in flags_post, "Taproot should NOT be active before height 709632")

	// Taproot gating around activation height 709632.
	testing.expect(t, .Taproot not_in get_script_flags(709_631, &params), "Taproot NOT active at 709631")
	testing.expect(t, .Taproot in get_script_flags(709_632, &params), "Taproot active at 709632")
	// Policy-only rules must never be part of consensus flags (see signet 297396).
	testing.expect(t, .Low_S not_in flags_post, "Low_S is policy, not consensus")
	testing.expect(t, .Null_Fail not_in flags_post, "Null_Fail is policy, not consensus")
	testing.expect(t, .Strict_Enc not_in flags_post, "Strict_Enc is policy, not consensus")
	testing.expect(t, .Witness_Pub_Key_Compressed not_in flags_post, "Witness_Pub_Key_Compressed is policy, not consensus")

	// Regtest: everything is active from the first block after genesis
	// (Core's regtest heights: BIP34/65/66/CSV = 1, segwit/taproot = 0).
	regtest := REGTEST_PARAMS
	flags_reg := get_script_flags(1, &regtest)
	testing.expect(t, .P2SH in flags_reg, "P2SH active at height 1 on regtest")
	testing.expect(t, .DER_Sig in flags_reg, "DER_Sig active at height 1 regtest")
	testing.expect(t, .Witness in flags_reg, "Witness active at height 1 regtest")

	// Testnet3: P2SH not active before height 514
	testnet3 := TESTNET3_PARAMS
	flags_t3_pre := get_script_flags(513, &testnet3)
	testing.expect(t, .P2SH not_in flags_t3_pre, "P2SH not active at testnet3 height 513")
	flags_t3_post := get_script_flags(514, &testnet3)
	testing.expect(t, .P2SH in flags_t3_post, "P2SH active at testnet3 height 514")
}

// --- Coinbase detection tests ---

@(test)
test_is_coinbase :: proc(t: ^testing.T) {
	// Valid coinbase
	cb := make_coinbase(0)
	testing.expect(t, is_coinbase_tx(&cb), "should detect coinbase")

	// Non-coinbase: normal prevout hash
	non_cb := cb
	inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs[0] = cb.inputs[0]
	inputs[0].previous_output.hash[0] = 0x01
	non_cb.inputs = inputs
	testing.expect(t, !is_coinbase_tx(&non_cb), "should not detect non-coinbase")

	// Non-coinbase: wrong index
	non_cb2 := cb
	inputs2 := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs2[0] = cb.inputs[0]
	inputs2[0].previous_output.index = 0
	non_cb2.inputs = inputs2
	testing.expect(t, !is_coinbase_tx(&non_cb2), "wrong index should not be coinbase")
}

// --- Legacy sigop count tests ---

@(test)
test_legacy_sigop_count :: proc(t: ^testing.T) {
	// P2PKH script: OP_DUP OP_HASH160 <20> <hash> OP_EQUALVERIFY OP_CHECKSIG
	p2pkh := hex_decode("76a914" + "0000000000000000000000000000000000000000" + "88ac")
	testing.expect_value(t, count_legacy_sigops(p2pkh), 1)

	// P2PK script: <33> <pubkey> OP_CHECKSIG
	p2pk := make([]byte, 35, context.temp_allocator)
	p2pk[0] = 0x21 // push 33 bytes
	p2pk[34] = 0xac // OP_CHECKSIG
	testing.expect_value(t, count_legacy_sigops(p2pk[:]), 1)

	// Bare multisig: OP_1 <pubkey1> <pubkey2> OP_2 OP_CHECKMULTISIG
	// OP_CHECKMULTISIG counts as 20 in legacy sigops
	multisig := []byte{0x51, 0xae} // OP_1 OP_CHECKMULTISIG (simplified)
	testing.expect_value(t, count_legacy_sigops(multisig), 20)

	// OP_CHECKSIG inside push data should NOT be counted
	// push 1 byte: 0xac (which is OP_CHECKSIG opcode value)
	inside_push := []byte{0x01, 0xac}
	testing.expect_value(t, count_legacy_sigops(inside_push), 0)
}

// --- Block weight tests ---

@(test)
test_block_weight :: proc(t: ^testing.T) {
	// Non-witness block: weight = total_size * 4
	cb := make_coinbase(0)
	txs := make([]wire.Tx, 1, context.temp_allocator)
	txs[0] = cb

	merkle := crypto.merkle_root([]crypto.Hash256{wire.tx_id(&cb)})
	block := wire.Block {
		header = wire.Block_Header {
			version    = 1,
			bits       = REGTEST_PARAMS.pow_limit_bits,
			merkle_root = merkle,
		},
		txs = txs,
	}

	weight := get_block_weight(&block)
	// For non-witness tx: base_size == total_size, so weight = size * 4
	w := wire.writer_init(context.temp_allocator)
	wire.serialize_tx_no_witness(&w, &cb)
	tx_size := wire.writer_len(&w)
	// Header (80) + compact_size(1) + tx_size
	expected_size := 80 + 1 + tx_size
	testing.expect_value(t, weight, expected_size * 4)
}

@(test)
test_block_weight_witness :: proc(t: ^testing.T) {
	// Witness block: weight = base_size * 3 + total_size
	cb := make_coinbase(0)

	// Add witness data to coinbase
	witness := make([][][]byte, 1, context.temp_allocator)
	witness_items := make([][]byte, 1, context.temp_allocator)
	nonce := make([]byte, 32, context.temp_allocator)
	witness_items[0] = nonce
	witness[0] = witness_items
	cb.witness = witness

	txs := make([]wire.Tx, 1, context.temp_allocator)
	txs[0] = cb

	merkle := crypto.merkle_root([]crypto.Hash256{wire.tx_id(&cb)})
	block := wire.Block {
		header = wire.Block_Header {
			version    = 1,
			bits       = REGTEST_PARAMS.pow_limit_bits,
		},
		txs = txs,
	}
	block.header.merkle_root = merkle

	weight := get_block_weight(&block)

	// Calculate expected
	w_base := wire.writer_init(context.temp_allocator)
	wire.serialize_tx_no_witness(&w_base, &cb)
	base_tx := wire.writer_len(&w_base)

	w_total := wire.writer_init(context.temp_allocator)
	wire.serialize_tx(&w_total, &cb)
	total_tx := wire.writer_len(&w_total)

	expected_base := 80 + 1 + base_tx
	expected_total := 80 + 1 + total_tx
	expected_weight := expected_base * 3 + expected_total

	testing.expect_value(t, weight, expected_weight)
	// Witness tx should have total > base (marker+flag+witness data)
	testing.expect(t, total_tx > base_tx, "witness tx total_size should exceed base_size")
}

// --- Difficulty adjustment tests ---

@(test)
test_difficulty_adjustment :: proc(t: ^testing.T) {
	params := MAINNET_PARAMS

	// Same timespan = same difficulty
	same := calculate_next_work_required(0, params.target_timespan, 0x1d00ffff, &params)
	testing.expect_value(t, same, u32(0x1d00ffff))

	// Use a harder starting difficulty so 4x doesn't hit the pow_limit ceiling.
	// 0x1b00ffff target is 1/65536 of pow_limit, so 4x is well below the limit.
	start_bits := u32(0x1b00ffff)
	original_target := bits_to_target(start_bits)

	// 4x timespan = 4x easier (larger target)
	four_x_time := params.target_timespan * 4
	easier := calculate_next_work_required(0, four_x_time, start_bits, &params)
	easier_target := bits_to_target(easier)
	testing.expect(t, u256_compare(easier_target, original_target) > 0, "4x timespan should yield easier target")

	// 1/4 timespan = 4x harder (smaller target)
	quarter_time := params.target_timespan / 4
	harder := calculate_next_work_required(0, quarter_time, start_bits, &params)
	harder_target := bits_to_target(harder)
	testing.expect(t, u256_compare(harder_target, original_target) < 0, "1/4 timespan should yield harder target")

	// Extreme values get clamped to 4x limits
	extreme_easy := calculate_next_work_required(0, params.target_timespan * 100, start_bits, &params)
	testing.expect_value(t, extreme_easy, easier) // clamped at 4x

	extreme_hard := calculate_next_work_required(0, 1, start_bits, &params)
	testing.expect_value(t, extreme_hard, harder) // clamped at 1/4
}

// --- Check block (regtest) tests ---

@(test)
test_check_block_regtest :: proc(t: ^testing.T) {
	params := REGTEST_PARAMS

	cb := make_coinbase(1)
	txs := make([]wire.Tx, 1, context.temp_allocator)
	txs[0] = cb

	tx_id := wire.tx_id(&cb)
	merkle := crypto.merkle_root([]crypto.Hash256{tx_id})

	block := wire.Block {
		header = wire.Block_Header {
			version     = 0x20000000,
			merkle_root = merkle,
			timestamp   = 1231006505,
			bits        = params.pow_limit_bits,
		},
		txs = txs,
	}

	// Mine valid PoW
	mine_block(&block, &params)

	err := check_block(&block, 1, &params)
	testing.expect_value(t, err, Consensus_Error.None)

	// Corrupt merkle root -> Bad_Merkle_Root
	saved_root := block.header.merkle_root
	block.header.merkle_root[0] ~= 0xff
	// Need to re-mine since header changed
	mine_block(&block, &params)
	err2 := check_block(&block, 1, &params)
	testing.expect_value(t, err2, Consensus_Error.Bad_Merkle_Root)

	// Restore and test no-tx block
	block.header.merkle_root = saved_root
	mine_block(&block, &params)
	saved_txs := block.txs
	block.txs = nil
	// Re-mine for the header that was valid
	err3 := check_block(&block, 1, &params)
	testing.expect_value(t, err3, Consensus_Error.No_Transactions)
	block.txs = saved_txs
}

// --- Witness commitment tests ---

@(test)
test_check_witness_commitment :: proc(t: ^testing.T) {
	// Build a block with witness commitment
	cb := make_coinbase(1)

	// Create a second tx with witness data
	tx2_inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	tx2_inputs[0] = wire.Tx_In {
		previous_output = wire.Outpoint{index = 0},
		script_sig      = nil,
		sequence        = 0xffffffff,
	}
	tx2_inputs[0].previous_output.hash[0] = 0x01 // non-null prevout
	tx2_outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	tx2_outputs[0] = wire.Tx_Out{value = 0, script_pubkey = make([]byte, 0, context.temp_allocator)}
	tx2_witness := make([][][]byte, 1, context.temp_allocator)
	tx2_witness_items := make([][]byte, 1, context.temp_allocator)
	tx2_witness_items[0] = make([]byte, 4, context.temp_allocator)
	tx2_witness_items[0][0] = 0x01
	tx2_witness[0] = tx2_witness_items

	tx2 := wire.Tx {
		version  = 1,
		inputs   = tx2_inputs,
		outputs  = tx2_outputs,
		witness  = tx2_witness,
		locktime = 0,
	}

	// Compute witness merkle root
	wtxids := make([]crypto.Hash256, 2, context.temp_allocator)
	wtxids[0] = crypto.HASH_ZERO // coinbase
	wtxids[1] = wire.tx_witness_id(&tx2)
	witness_root := crypto.merkle_root(wtxids)

	// Witness nonce (32 zero bytes)
	nonce := make([]byte, 32, context.temp_allocator)

	// Compute commitment = sha256d(witness_root || nonce)
	commitment_data: [64]byte
	for i in 0 ..< 32 {
		commitment_data[i] = witness_root[i]
	}
	// nonce is all zeros, commitment_data[32..63] already zero

	commitment := crypto.sha256d(commitment_data[:])

	// Build commitment output: OP_RETURN OP_PUSH36 0xaa21a9ed <commitment>
	commitment_script := make([]byte, 38, context.temp_allocator)
	commitment_script[0] = 0x6a // OP_RETURN
	commitment_script[1] = 0x24 // push 36 bytes
	commitment_script[2] = 0xaa
	commitment_script[3] = 0x21
	commitment_script[4] = 0xa9
	commitment_script[5] = 0xed
	for i in 0 ..< 32 {
		commitment_script[6 + i] = commitment[i]
	}

	// Add commitment output to coinbase
	new_outputs := make([]wire.Tx_Out, 2, context.temp_allocator)
	new_outputs[0] = cb.outputs[0]
	new_outputs[1] = wire.Tx_Out{value = 0, script_pubkey = commitment_script}
	cb.outputs = new_outputs

	// Add witness nonce to coinbase
	cb_witness := make([][][]byte, 1, context.temp_allocator)
	cb_witness_items := make([][]byte, 1, context.temp_allocator)
	cb_witness_items[0] = nonce
	cb_witness[0] = cb_witness_items
	cb.witness = cb_witness

	txs := make([]wire.Tx, 2, context.temp_allocator)
	txs[0] = cb
	txs[1] = tx2

	block := wire.Block{txs = txs}

	// Correct commitment should pass
	err := check_witness_commitment(&block)
	testing.expect_value(t, err, Consensus_Error.None)

	// Corrupt commitment -> should fail
	commitment_script[6] ~= 0xff
	err2 := check_witness_commitment(&block)
	testing.expect_value(t, err2, Consensus_Error.Bad_Witness_Commitment)
}

// --- Tx sanity tests ---

@(test)
test_check_tx_sanity :: proc(t: ^testing.T) {
	// Valid coinbase
	cb := make_coinbase(0)
	testing.expect_value(t, check_tx_sanity(&cb), Consensus_Error.None)

	// Empty inputs
	empty_in := wire.Tx{version = 1, inputs = nil, outputs = cb.outputs}
	testing.expect_value(t, check_tx_sanity(&empty_in), Consensus_Error.Bad_Tx_Empty_Inputs)

	// Empty outputs
	empty_out := wire.Tx{version = 1, inputs = cb.inputs, outputs = nil}
	testing.expect_value(t, check_tx_sanity(&empty_out), Consensus_Error.Bad_Tx_Empty_Outputs)

	// Negative output value
	neg_outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	neg_outputs[0] = wire.Tx_Out{value = -1, script_pubkey = nil}
	neg_tx := wire.Tx{version = 1, inputs = cb.inputs, outputs = neg_outputs}
	testing.expect_value(t, check_tx_sanity(&neg_tx), Consensus_Error.Bad_Tx_Negative_Value)

	// Too-large output value
	big_outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	big_outputs[0] = wire.Tx_Out{value = MAX_MONEY + 1, script_pubkey = nil}
	big_tx := wire.Tx{version = 1, inputs = cb.inputs, outputs = big_outputs}
	testing.expect_value(t, check_tx_sanity(&big_tx), Consensus_Error.Bad_Tx_Too_Large_Value)
}

// --- get_difficulty tests ---

@(test)
test_get_difficulty :: proc(t: ^testing.T) {
	// Genesis block bits (easiest difficulty) → difficulty = 1.0
	diff := get_difficulty(0x1d00ffff)
	testing.expect(t, diff >= 0.999 && diff <= 1.001, fmt.tprintf("genesis difficulty should be ~1.0, got %f", diff))

	// Higher difficulty (smaller target) → larger number
	diff2 := get_difficulty(0x1b0404cb) // Example mainnet block
	testing.expect(t, diff2 > 1.0, fmt.tprintf("higher difficulty block should be >1.0, got %f", diff2))

	// Zero mantissa → 0
	diff3 := get_difficulty(0x1d000000)
	testing.expect_value(t, diff3, f64(0.0))

	// Negative flag set → 0
	diff4 := get_difficulty(0x1d800000)
	testing.expect_value(t, diff4, f64(0.0))
}

// --- u256_compare tests ---

@(test)
test_u256_compare :: proc(t: ^testing.T) {
	a, b: [32]byte

	// Equal
	testing.expect_value(t, u256_compare(a, b), 0)

	// a < b
	b[31] = 1
	testing.expect_value(t, u256_compare(a, b), -1)

	// a > b
	a[0] = 1
	testing.expect_value(t, u256_compare(a, b), 1)
}

// --- is_tx_final tests ---

@(test)
test_is_tx_final :: proc(t: ^testing.T) {
	// Helper: make a simple tx with given locktime and sequence values
	make_tx :: proc(locktime: u32, sequences: []u32) -> wire.Tx {
		inputs := make([]wire.Tx_In, len(sequences), context.temp_allocator)
		for i in 0 ..< len(sequences) {
			inputs[i] = wire.Tx_In{
				previous_output = wire.Outpoint{index = u32(i)},
				sequence        = sequences[i],
			}
		}
		outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
		outputs[0] = wire.Tx_Out{value = 1000}
		return wire.Tx{version = 1, inputs = inputs, outputs = outputs, locktime = locktime}
	}

	// locktime=0 is always final
	tx0 := make_tx(0, []u32{0})
	testing.expect(t, is_tx_final(&tx0, 100, 1000000), "locktime=0 should be final")

	// Height-based locktime (< 500_000_000): final when height > locktime
	tx_h := make_tx(99, []u32{0})
	testing.expect(t, is_tx_final(&tx_h, 100, 0), "locktime=99 at height=100 should be final")
	testing.expect(t, !is_tx_final(&tx_h, 99, 0), "locktime=99 at height=99 should NOT be final")

	// Time-based locktime (>= 500_000_000): final when block_time > locktime
	tx_t := make_tx(500_000_100, []u32{0})
	testing.expect(t, is_tx_final(&tx_t, 100, 500_000_101), "time-based should be final when time past")
	testing.expect(t, !is_tx_final(&tx_t, 100, 500_000_100), "time-based should NOT be final at exact time")

	// All-final sequences bypass locktime check
	tx_final := make_tx(999999, []u32{0xFFFFFFFF, 0xFFFFFFFF})
	testing.expect(t, is_tx_final(&tx_final, 1, 0), "all-final sequences should bypass locktime")

	// Mixed sequences: one non-final means not final
	tx_mixed := make_tx(999999, []u32{0xFFFFFFFF, 0xFFFFFFFE})
	testing.expect(t, !is_tx_final(&tx_mixed, 1, 0), "mixed sequences should not be final")
}

// --- u256_is_zero tests ---

@(test)
test_u256_is_zero :: proc(t: ^testing.T) {
	zero: [32]byte
	testing.expect(t, u256_is_zero(zero), "zero should be zero")

	nonzero: [32]byte
	nonzero[15] = 1
	testing.expect(t, !u256_is_zero(nonzero), "non-zero should not be zero")
}

// --- hash_meets_target tests ---

@(test)
test_hash_meets_target :: proc(t: ^testing.T) {
	target := bits_to_target(0x1d00ffff) // Genesis difficulty

	// Zero hash should always meet any target
	zero_hash: Hash256
	testing.expect(t, hash_meets_target(zero_hash, target), "zero hash should meet target")

	// Max hash (all 0xFF) should NOT meet any reasonable target
	max_hash: Hash256
	for i in 0 ..< 32 { max_hash[i] = 0xFF }
	testing.expect(t, !hash_meets_target(max_hash, target), "max hash should not meet target")
}

// --- get_tx_weight / get_tx_vsize tests ---

@(test)
test_get_tx_weight_vsize :: proc(t: ^testing.T) {
	// Build a simple non-witness tx
	cb := make_coinbase(0)
	weight := get_tx_weight(&cb)
	vsize := get_tx_vsize(&cb)

	// Non-witness tx: weight = size * 4 (since base == total)
	w := wire.writer_init(context.temp_allocator)
	wire.serialize_tx(&w, &cb)
	raw_size := wire.writer_len(&w)

	testing.expect_value(t, weight, raw_size * 4)
	testing.expect_value(t, vsize, raw_size) // vsize = weight/4 for non-witness
}

// --- check_block_header tests ---

@(test)
test_check_block_header :: proc(t: ^testing.T) {
	params := REGTEST_PARAMS

	// Use regtest genesis header (known valid PoW)
	header := params.genesis_header
	err := check_block_header(&header, &params)
	testing.expect_value(t, err, Consensus_Error.None)

	// Invalid PoW: change nonce to break the hash
	bad_header := header
	bad_header.nonce = 99999999
	err2 := check_block_header(&bad_header, &params)
	testing.expect_value(t, err2, Consensus_Error.Bad_Pow)
}

@(test)
test_work_from_bits :: proc(t: ^testing.T) {
	// Genesis difficulty 0x1d00ffff: work = 2^32 / (2^32/(2^224)) — the known
	// value is 0x0000...000100010001 (4295032833).
	w := work_from_bits(0x1d00ffff)
	// Expected: 0x...000100010001
	testing.expect_value(t, w[31], 0x01)
	testing.expect_value(t, w[30], 0x00)
	testing.expect_value(t, w[29], 0x01)
	testing.expect_value(t, w[28], 0x00)
	testing.expect_value(t, w[27], 0x01)
	for i in 0 ..< 27 {
		testing.expect_value(t, w[i], 0x00)
	}

	// u256 division sanity: 100 / 7 = 14
	a, b: [32]byte
	a[31] = 100
	b[31] = 7
	q := u256_div(a, b)
	testing.expect_value(t, q[31], 14)

	// Addition with carry across bytes: 0xff + 0x01 = 0x100
	c, d: [32]byte
	c[31] = 0xff
	d[31] = 0x01
	e := u256_add(c, d)
	testing.expect_value(t, e[31], 0x00)
	testing.expect_value(t, e[30], 0x01)

	// Work is monotone in difficulty: lower target (harder) = more work.
	hard := work_from_bits(0x1b0404cb)
	easy := work_from_bits(0x1d00ffff)
	testing.expect(t, u256_compare(hard, easy) > 0, "harder target must carry more work")
}

// Regression (2026-12 audit): CVE-2012-2459. [a, b, c] and [a, b, c, c] have
// the same Merkle root; the second must be flagged as mutated so a block with
// a duplicated tail is discarded as "wrong bytes" rather than validated.
@(test)
test_merkle_mutation_detected :: proc(t: ^testing.T) {
	a, b, c: crypto.Hash256
	a[0] = 1
	b[0] = 2
	c[0] = 3
	root3, mut3 := crypto.merkle_root_checked({a, b, c})
	root4, mut4 := crypto.merkle_root_checked({a, b, c, c})
	testing.expect(t, root3 == root4, "duplicated tail must reproduce the root (that is the attack)")
	testing.expect(t, !mut3, "honest list is not mutated")
	testing.expect(t, mut4, "duplicated tail must be flagged")
	// Deeper level: [a,b,c,d,e,f] vs [a,b,c,d,e,f,e,f]
	d, e, f: crypto.Hash256
	d[0] = 4
	e[0] = 5
	f[0] = 6
	root6, mut6 := crypto.merkle_root_checked({a, b, c, d, e, f})
	root8, mut8 := crypto.merkle_root_checked({a, b, c, d, e, f, e, f})
	testing.expect(t, root6 == root8 && !mut6 && mut8, "duplicated subtree at an inner level must be flagged")
	testing.expect(t, crypto.merkle_root({a, b, c}) == root3, "plain merkle_root unchanged")
}

@(test)
test_tx_sanity_audit_rules :: proc(t: ^testing.T) {
	prev: crypto.Hash256
	prev[0] = 0x11
	mk :: proc(ins: []wire.Tx_In) -> wire.Tx {
		outs := make([]wire.Tx_Out, 1, context.temp_allocator)
		spk := make([]byte, 1, context.temp_allocator)
		spk[0] = 0x51
		outs[0] = wire.Tx_Out{value = 1, script_pubkey = spk}
		return wire.Tx{version = 2, inputs = ins, outputs = outs}
	}
	// duplicate inputs (small and large paths)
	dup := mk({{previous_output = {hash = prev, index = 0}}, {previous_output = {hash = prev, index = 0}}})
	testing.expect_value(t, check_tx_sanity(&dup), Consensus_Error.Bad_Tx_Duplicate_Inputs)
	many := make([]wire.Tx_In, 40, context.temp_allocator)
	for i in 0 ..< 40 { many[i].previous_output = {hash = prev, index = u32(i)} }
	ok_many := mk(many)
	testing.expect_value(t, check_tx_sanity(&ok_many), Consensus_Error.None)
	many[39].previous_output.index = 7
	testing.expect_value(t, check_tx_sanity(&ok_many), Consensus_Error.Bad_Tx_Duplicate_Inputs)
	// same txid, different index is fine
	two_outs := mk({{previous_output = {hash = prev, index = 0}}, {previous_output = {hash = prev, index = 1}}})
	testing.expect_value(t, check_tx_sanity(&two_outs), Consensus_Error.None)
	// null prevout in a non-coinbase
	null_in := mk({{previous_output = {hash = prev, index = 0}}, {previous_output = {index = 0xffffffff}}})
	testing.expect_value(t, check_tx_sanity(&null_in), Consensus_Error.Bad_Tx_Prevout_Null)
	// coinbase scriptSig length 2..100
	cb_short := mk({{previous_output = {index = 0xffffffff}, script_sig = []byte{0x51}}})
	testing.expect_value(t, check_tx_sanity(&cb_short), Consensus_Error.Bad_Coinbase_Length)
	long_sig := make([]byte, 101, context.temp_allocator)
	cb_long := mk({{previous_output = {index = 0xffffffff}, script_sig = long_sig}})
	testing.expect_value(t, check_tx_sanity(&cb_long), Consensus_Error.Bad_Coinbase_Length)
	cb_ok := mk({{previous_output = {index = 0xffffffff}, script_sig = long_sig[:100]}})
	testing.expect_value(t, check_tx_sanity(&cb_ok), Consensus_Error.None)
	// BIP34 height encoding matches Core's CScript() << height
	buf: [9]byte
	testing.expect(t, bip34_height_script(0, &buf) == 1 && buf[0] == 0x00, "height 0 -> OP_0")
	testing.expect(t, bip34_height_script(16, &buf) == 1 && buf[0] == 0x60, "height 16 -> OP_16")
	testing.expect(t, bip34_height_script(17, &buf) == 2 && buf[0] == 1 && buf[1] == 17, "height 17 -> push 1")
	testing.expect(t, bip34_height_script(128, &buf) == 3 && buf[0] == 2 && buf[1] == 0x80 && buf[2] == 0, "height 128 needs a sign byte")
	testing.expect(t, bip34_height_script(227_931, &buf) == 4 && buf[0] == 3 && buf[1] == 0x5b && buf[2] == 0x7a && buf[3] == 0x03, "mainnet BIP34 height")
}

// Audit regression: P2SH and witness sigops count toward the block limit.
@(test)
test_input_sigop_cost :: proc(t: ^testing.T) {
	// 2-of-3 multisig script: OP_2 <33> <33> <33> OP_3 OP_CHECKMULTISIG
	ms := make([dynamic]byte, 0, 110, context.temp_allocator)
	append(&ms, 0x52)
	for _ in 0 ..< 3 {
		append(&ms, 33)
		for _ in 0 ..< 33 { append(&ms, 0x02) }
	}
	append(&ms, 0x53, 0xae)
	testing.expect_value(t, count_sigops_accurate(ms[:]), 3)
	testing.expect_value(t, count_legacy_sigops(ms[:]), 20)
	// CHECKMULTISIG without a preceding small int counts 20; truncated push stops the count.
	testing.expect_value(t, count_sigops_accurate([]byte{0xae, 0xac}), 21)
	testing.expect_value(t, count_sigops_accurate([]byte{0xac, 0x4c}), 1)

	p2sh := []byte{0xa9, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 0x87}
	p2wpkh := []byte{0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}
	p2wsh := make([]byte, 34, context.temp_allocator)
	p2wsh[0] = 0x00
	p2wsh[1] = 0x20
	p2tr := make([]byte, 34, context.temp_allocator)
	p2tr[0] = 0x51
	p2tr[1] = 0x20

	// scriptSig for P2SH multisig: OP_0 <sig> <sig> PUSHDATA1 <redeem>
	sig_ms := make([dynamic]byte, 0, 200, context.temp_allocator)
	append(&sig_ms, 0x00, 0x01, 0xAA, 0x01, 0xBB, 0x4c, u8(len(ms)))
	append(&sig_ms, ..ms[:])
	// scriptSig for P2SH-P2WPKH: a single push of the 22-byte witness program
	sig_nested := make([dynamic]byte, 0, 24, context.temp_allocator)
	append(&sig_nested, u8(len(p2wpkh)))
	append(&sig_nested, ..p2wpkh)

	one :: proc(script_sig, spk: []byte, wit: [][]byte, p2sh_flag, wit_flag: bool) -> int {
		tx := wire.Tx {
			version = 2,
			inputs  = []wire.Tx_In{{script_sig = script_sig}},
			witness = [][][]byte{wit},
		}
		spent := []wire.Tx_Out{{value = 1, script_pubkey = spk}}
		return tx_input_sigop_cost(&tx, spent, p2sh_flag, wit_flag)
	}

	testing.expect_value(t, one(sig_ms[:], p2sh, nil, true, true), 12)       // 3 keys x4
	testing.expect_value(t, one(sig_ms[:], p2sh, nil, false, true), 0)       // before BIP16
	testing.expect_value(t, one(nil, p2wpkh, [][]byte{{1}, {2}}, true, true), 1)
	testing.expect_value(t, one(nil, p2wpkh, [][]byte{{1}, {2}}, true, false), 0) // before segwit
	testing.expect_value(t, one(nil, p2wsh, [][]byte{{}, {1}, ms[:]}, true, true), 3)
	testing.expect_value(t, one(sig_nested[:], p2sh, [][]byte{{1}, {2}}, true, true), 1)
	testing.expect_value(t, one(nil, p2tr, [][]byte{{1}}, true, true), 0)
	// A scriptSig that is not push-only yields no P2SH redeem script.
	testing.expect_value(t, one([]byte{0xac}, p2sh, nil, true, true), 0)
}

// The rebuilt genesis transaction must hash to each network's genesis merkle
// root (the builder refuses otherwise), and the mainnet-family one must give
// the BIP158 test vector's genesis filter input: Satoshi's P2PK script.
@(test)
test_genesis_coinbase_rebuilds_for_every_network :: proc(t: ^testing.T) {
	nets := [?]^Chain_Params{&MAINNET_PARAMS, &TESTNET3_PARAMS, &TESTNET4_PARAMS, &SIGNET_PARAMS, &REGTEST_PARAMS}
	for p, i in nets {
		tx, ok := genesis_coinbase_tx(p, context.temp_allocator)
		testing.expectf(t, ok, "network %d: genesis tx must rebuild", i)
		if !ok { continue }
		testing.expectf(t, wire.tx_id(&tx) == p.genesis_header.merkle_root, "network %d: txid == merkle root", i)
		hdr := p.genesis_header
		// genesis_hash is only hardcoded for mainnet and signet; the others derive it from the header.
		if p.genesis_hash != ([32]byte{}) {
			testing.expectf(t, wire.block_header_hash(&hdr) == p.genesis_hash, "network %d: header hash", i)
		}
	}
	tx, _ := genesis_coinbase_tx(&MAINNET_PARAMS, context.temp_allocator)
	testing.expect_value(t, len(tx.outputs[0].script_pubkey), 67)
	t4, _ := genesis_coinbase_tx(&TESTNET4_PARAMS, context.temp_allocator)
	testing.expect_value(t, len(t4.outputs[0].script_pubkey), 35)
}

// --- eCash (ECX) difficulty ---

// ASERT against the fork's own unit vectors (ecash-com/bitcoin
// src/test/pow_tests.cpp asert_compact_targets), which include the published
// aserti3-2d run06 rows.
@(test)
test_ecash_asert_vectors :: proc(t: ^testing.T) {
	p := &ECASH_PARAMS
	Case :: struct { anchor: u32, time_diff, height_diff: i64, want: u32 }
	cases := [?]Case{
		{0x1802aee8, 1200, 1, 0x1802aee8}, // run06 rows 1, 2, 8
		{0x1802aee8, 1310, 2, 0x1802ad91},
		{0x1802aee8, 7099, 8, 0x1802b39c},
		{0x19020000, 173400, 288, 0x19020000}, // on schedule
		{0x19020000, 600, 288, 0x19010000},    // a half-life ahead → target halves
		{0x19020000, 346200, 288, 0x19040000}, // a half-life behind → target doubles
		{0x19020000, -4_000_000_000, 0, 0x01010000}, // floor: target 1
		{0x19020000, 4_000_000_000, 0, 0x1d00ffff},  // ceiling: pow limit
		{0x1d80ffff, 600, 0, 0},                     // negative anchor → invalid
	}
	for c in cases {
		got := calculate_asert_target(c.anchor, c.time_diff, c.height_diff, p)
		testing.expectf(t, got == c.want, "asert(%08x, %d, %d) = %08x, want %08x", c.anchor, c.time_diff, c.height_diff, got, c.want)
	}
	// Fractional scaling must keep its high bits even near a 255-bit limit.
	w := &REGTEST_PARAMS
	testing.expect_value(t, calculate_asert_target(0x207fffff, 600, 0, w), u32(0x207fffff))
	testing.expect_value(t, calculate_asert_target(0x207fffff, 600, 288, w), u32(0x203fffff))
	testing.expect_value(t, calculate_asert_target(0x19020000, 600, -1, p), u32(0))
}

// The 288-block rule damps a doubled timespan to 8/7 (fork test
// asert_mainnet_activation), and the params match the reference.
@(test)
test_ecash_params_and_damped_retarget :: proc(t: ^testing.T) {
	p := &ECASH_PARAMS
	testing.expect_value(t, p.ecash_height, 973_728)
	testing.expect_value(t, p.ecash_height % 2016, 0)
	testing.expect_value(t, p.ecash_height % ECASH_RETARGET_INTERVAL, 0)
	testing.expect_value(t, p.ecash_fork_bits, u32(0x1901a6e1))
	testing.expect_value(t, p.network_magic, u32(0xB7DCA5EC))
	testing.expect(t, p.genesis_hash == MAINNET_PARAMS.genesis_hash, "eCash shares Bitcoin's genesis")
	testing.expect(t, !asert_active(p, 987_839) && asert_active(p, 987_840), "ASERT activation height")
	testing.expect_value(t, retarget_interval_at(p, 973_727), 2016)
	testing.expect_value(t, retarget_interval_at(p, 973_728), 288)
	testing.expect_value(t, coinbase_maturity(p, 987_839), 100)
	testing.expect_value(t, coinbase_maturity(p, 987_840), 4032)

	// No Bitcoin network has any of it.
	for q in ([?]^Chain_Params{&MAINNET_PARAMS, &TESTNET3_PARAMS, &TESTNET4_PARAMS, &SIGNET_PARAMS, &REGTEST_PARAMS}) {
		testing.expect(t, q.ecash_height == 0 && q.ecash_asert_height == 0 && !q.ecash_rules, "Bitcoin networks carry no eCash rules")
		testing.expect_value(t, retarget_interval_at(q, 1_000_000), q.retarget_interval)
		testing.expect_value(t, coinbase_maturity(q, 1_000_000), 100)
		testing.expect(t, !asert_active(q, 1_000_000), "no ASERT")
	}

	// 2x the target timespan → target * 8/7.
	testing.expect_value(t, calculate_next_work_required_ecash(0, 2 * 288 * 600, 0x18070000, p), u32(0x18080000))
	// On schedule → unchanged; far too fast → clamped at T/4 → * 6.25/7.
	testing.expect_value(t, calculate_next_work_required_ecash(0, 288 * 600, 0x18070000, p), u32(0x18070000))
	testing.expect_value(t, calculate_next_work_required_ecash(0, 1, 0x18070000, p), u32(0x18064000))

	// Compact encoding of tiny values follows Core's GetCompact.
	testing.expect_value(t, target_to_bits(u256_from_u64(1)), u32(0x01010000))
	testing.expect_value(t, target_to_bits(u256_from_u64(0x1234)), u32(0x02123400))
	testing.expect_value(t, target_to_bits(u256_from_u64(0x80)), u32(0x02008000))
	testing.expect_value(t, target_to_bits(bits_to_target(0x1901a6e1)), u32(0x1901a6e1))
}

// eCash transaction-level rules; each must be inert on Bitcoin networks.
@(test)
test_ecash_tx_rules :: proc(t: ^testing.T) {
	ins := []wire.Tx_In{{sequence = 0}}
	tx := wire.Tx{version = 2, inputs = ins, locktime = ECASH_REPLAY_LOCKTIME}
	testing.expect(t, !is_tx_final(&tx, 990_000, 1_800_000_000), "Bitcoin: a height lock 499 million blocks away")
	testing.expect(t, is_tx_final(&tx, 990_000, 1_800_000_000, true), "eCash: the replay-protection locktime is always final")
	tx.locktime = ECASH_REPLAY_LOCKTIME - 1
	testing.expect(t, !is_tx_final(&tx, 990_000, 1_800_000_000, true), "only the exact value")
	tx.locktime = ECASH_REPLAY_LOCKTIME + 1
	testing.expect(t, !is_tx_final(&tx, 990_000, 1_800_000_000, true), "only the exact value")

	testing.expect(t, .Ecash in get_script_flags(1, &ECASH_PARAMS), "eCash flag at every height")
	testing.expect(t, .Ecash in get_script_flags(990_000, &ECASH_PARAMS), "eCash flag at every height")
	testing.expect(t, .Ecash not_in get_script_flags(990_000, &MAINNET_PARAMS), "never on Bitcoin")

	// Repurpose set: 232 txids, consulted only on eCash.
	testing.expect_value(t, ECASH_REPURPOSE_TX_COUNT, 232)
	first: [32]byte // db6dc9c1…6460, display order reversed
	hex := "db6dc9c1931c2887481a60e5e071e8de588712e7eb4c966f5a25262dfaad6460"
	for i in 0 ..< 32 {
		first[31 - i] = _genesis_hex_byte(hex[2 * i], hex[2 * i + 1])
	}
	testing.expect(t, is_ecash_repurpose_tx(&ECASH_PARAMS, first), "listed txid")
	testing.expect(t, !is_ecash_repurpose_tx(&MAINNET_PARAMS, first), "Bitcoin never skips scripts for it")
	other := first
	other[0] ~= 1
	testing.expect(t, !is_ecash_repurpose_tx(&ECASH_PARAMS, other), "unlisted txid")
}

// Signet magic derivation (BIP325): reproduces Bitcoin signet's well-known
// magic and the public eCash Signet's published one.
@(test)
test_ecash_signet_identity :: proc(t: ^testing.T) {
	btc := &SIGNET_PARAMS
	ch := btc.signet_challenge[:btc.signet_challenge_len]
	testing.expect_value(t, signet_magic(ch), u32(0x40CF030A))
	testing.expect_value(t, signet_magic(ch), btc.network_magic)

	// The public eCash Signet: published magic 85 56 20 c3 from the published
	// challenge, by the plain BIP325 derivation; Bitcoin rules, no eCash flag.
	live := ecash_signet_params()
	live_ch := ECASH_SIGNET_CHALLENGE
	testing.expect_value(t, live.network_magic, ECASH_SIGNET_MAGIC)
	testing.expect_value(t, signet_magic(live_ch[:]), ECASH_SIGNET_MAGIC)
	testing.expect_value(t, live.signet_challenge_len, 22)
	testing.expect(t, live.genesis_hash == btc.genesis_hash, "signet genesis")
	testing.expect(t, !live.ecash_rules, "no eCash mainnet rules on the public signet")
	testing.expect(t, .Ecash not_in get_script_flags(1, &live), "no eCash script flag")
	testing.expect_value(t, live.assumevalid_height, 0)
	replay := wire.Tx{version = 2, inputs = []wire.Tx_In{{sequence = 0}}, locktime = ECASH_REPLAY_LOCKTIME}
	testing.expect(t, !is_tx_final(&replay, 6000, 1_800_000_000, live.ecash_rules), "the mainnet replay locktime is NOT final on the signet")
	main_net := &ECASH_PARAMS
	testing.expect(t, is_tx_final(&replay, 990_000, 1_800_000_000, main_net.ecash_rules), "but it is on eCash mainnet")

	// Custom challenge (OP_TRUE): a new magic, assumevalid cleared.
	custom := []byte{0x51}
	p := SIGNET_PARAMS
	testing.expect(t, set_signet_challenge(&p, custom), "custom challenge accepted")
	testing.expect_value(t, p.signet_challenge_len, 1)
	testing.expect_value(t, p.network_magic, signet_magic(custom))
	testing.expect(t, p.network_magic != SIGNET_PARAMS.network_magic && p.network_magic != ECASH_SIGNET_MAGIC, "its own network")
	testing.expect_value(t, p.assumevalid_height, 0)
	// Not a signet → refused; oversized → refused.
	m := MAINNET_PARAMS
	testing.expect(t, !set_signet_challenge(&m, custom), "mainnet has no challenge")
	big := make([]byte, 129, context.temp_allocator)
	testing.expect(t, !set_signet_challenge(&p, big), "challenge too long")
}

// Signet commitment parsing, against Core's FetchAndClearCommitmentSection.
@(test)
test_signet_fetch_and_clear :: proc(t: ^testing.T) {
	eq :: proc(a, b: []byte) -> bool {
		if len(a) != len(b) { return false }
		for x, i in a { if x != b[i] { return false } }
		return true
	}
	wc := make([dynamic]byte, context.temp_allocator) // OP_RETURN push36 aa21a9ed + 32 zero bytes
	append(&wc, 0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed)
	for _ in 0 ..< 32 { append(&wc, 0) }

	// No signet section: unchanged, not found.
	sol, rep, found := _signet_fetch_and_clear(wc[:])
	testing.expect(t, !found && eq(rep, wc[:]) && sol == nil, "no section")

	// Header + 2 solution bytes: solution extracted, push shrinks to the header.
	a := make([dynamic]byte, context.temp_allocator)
	append(&a, ..wc[:]); append(&a, 0x06, 0xec, 0xc7, 0xda, 0xa2, 0x00, 0x00)
	sol, rep, found = _signet_fetch_and_clear(a[:])
	want := make([dynamic]byte, context.temp_allocator)
	append(&want, ..wc[:]); append(&want, 0x04, 0xec, 0xc7, 0xda, 0xa2)
	testing.expect(t, found && eq(sol, []byte{0, 0}) && eq(rep, want[:]), "section stripped")

	// The header alone (no data after it) is NOT a signet section.
	b := make([dynamic]byte, context.temp_allocator)
	append(&b, ..wc[:]); append(&b, 0x04, 0xec, 0xc7, 0xda, 0xa2)
	_, rep, found = _signet_fetch_and_clear(b[:])
	testing.expect(t, !found && eq(rep, b[:]), "bare header does not count")

	// Only the first section counts; a second one stays whole.
	c := make([dynamic]byte, context.temp_allocator)
	append(&c, ..a[:]); append(&c, 0x05, 0xec, 0xc7, 0xda, 0xa2, 0x77)
	sol, rep, found = _signet_fetch_and_clear(c[:])
	want2 := make([dynamic]byte, context.temp_allocator)
	append(&want2, ..want[:]); append(&want2, 0x05, 0xec, 0xc7, 0xda, 0xa2, 0x77)
	testing.expect(t, found && eq(sol, []byte{0, 0}) && eq(rep, want2[:]), "first section only")

	// Rebuilt the way Core rebuilds it: a PUSHDATA1 push is re-encoded as a
	// direct push, an empty push keeps only its opcode, non-push ops pass
	// through, and bytes after a truncated push are dropped.
	d := []byte{0x6a, 0x4c, 0x06, 0xec, 0xc7, 0xda, 0xa2, 0xaa, 0xbb, 0x4c, 0x02, 0x11, 0x22, 0x4c, 0x00, 0x00, 0x51, 0x05, 0x01}
	sol, rep, found = _signet_fetch_and_clear(d)
	testing.expect(t, found && eq(sol, []byte{0xaa, 0xbb}), "PUSHDATA1 section")
	testing.expect(t, eq(rep, []byte{0x6a, 0x04, 0xec, 0xc7, 0xda, 0xa2, 0x02, 0x11, 0x22, 0x4c, 0x00, 0x51}), "Core's re-encoding")
}

// Block-level signet rule for blocks WITHOUT a signet section: valid only when
// the challenge accepts an empty solution (OP_TRUE), and only with a witness
// commitment output to carry it. Core allows this; Forseti used to reject it.
@(test)
test_signet_block_without_solution :: proc(t: ^testing.T) {
	context.logger = log.nil_logger()
	crypto.init_secp256k1()
	defer crypto.destroy_secp256k1()

	wc := make([]byte, 38, context.temp_allocator)
	copy(wc, []byte{0x6a, 0x24, 0xaa, 0x21, 0xa9, 0xed})
	cb := wire.Tx {
		version = 2,
		inputs  = []wire.Tx_In{{previous_output = {index = 0xffffffff}, script_sig = []byte{0x51, 0x00}, sequence = 0xffffffff}},
		outputs = []wire.Tx_Out{{value = 50, script_pubkey = []byte{0x51}}, {value = 0, script_pubkey = wc}},
	}
	block := wire.Block{header = {version = 0x20000000, timestamp = 1_700_000_000}, txs = []wire.Tx{cb}}

	trivial := SIGNET_PARAMS
	testing.expect(t, set_signet_challenge(&trivial, []byte{0x51}), "OP_TRUE challenge")
	testing.expect(t, signet_is_trivial(&trivial), "trivial")
	testing.expect_value(t, check_signet_block(&block, &trivial), Consensus_Error.None)

	// The default challenge (a 1-of-2 multisig) is not satisfied by nothing.
	signed := SIGNET_PARAMS
	testing.expect(t, !signet_is_trivial(&signed), "default challenge needs signatures")
	testing.expect_value(t, check_signet_block(&block, &signed), Consensus_Error.Bad_Signet_Signature)

	// A section holding an explicit empty solution (empty scriptSig, empty stack) is the same thing.
	wc2 := make([dynamic]byte, context.temp_allocator)
	append(&wc2, ..wc); append(&wc2, 0x06, 0xec, 0xc7, 0xda, 0xa2, 0x00, 0x00)
	cb.outputs[1].script_pubkey = wc2[:]
	testing.expect_value(t, check_signet_block(&block, &trivial), Consensus_Error.None)
	// scriptSig only, witness stack missing → unparseable. Trailing bytes → invalid.
	wc3 := make([dynamic]byte, context.temp_allocator)
	append(&wc3, ..wc); append(&wc3, 0x05, 0xec, 0xc7, 0xda, 0xa2, 0x00)
	cb.outputs[1].script_pubkey = wc3[:]
	testing.expect_value(t, check_signet_block(&block, &trivial), Consensus_Error.Bad_Signet_Signature)
	wc4 := make([dynamic]byte, context.temp_allocator)
	append(&wc4, ..wc); append(&wc4, 0x07, 0xec, 0xc7, 0xda, 0xa2, 0x00, 0x00, 0x99)
	cb.outputs[1].script_pubkey = wc4[:]
	testing.expect_value(t, check_signet_block(&block, &trivial), Consensus_Error.Bad_Signet_Signature)

	// No witness commitment output at all → invalid even for OP_TRUE.
	cb.outputs = cb.outputs[:1]
	block.txs[0] = cb
	testing.expect_value(t, check_signet_block(&block, &trivial), Consensus_Error.Bad_Signet_Signature)
}

@(test)
test_minimum_chain_work_constants :: proc(t: ^testing.T) {
	r, ok := u256_parse_hex("0x01ff")
	testing.expect(t, ok)
	testing.expect(t, r[30] == 0x01 && r[31] == 0xff && r[29] == 0)
	odd, ok2 := u256_parse_hex("abc")
	testing.expect(t, ok2 && odd[30] == 0x0a && odd[31] == 0xbc)
	_, bad := u256_parse_hex("xyz")
	testing.expect(t, !bad)
	_, long := u256_parse_hex("00000000000000000000000000000000000000000000000000000000000000001")
	testing.expect(t, !long)

	// Core v30 values; networks without a minimum stay zero.
	testing.expect(t, !u256_is_zero(MAINNET_PARAMS.minimum_chain_work))
	testing.expect_value(t, MAINNET_PARAMS.minimum_chain_work[31], u8(0x68))
	testing.expect_value(t, MAINNET_PARAMS.minimum_chain_work[20], u8(0xde))
	testing.expect(t, !u256_is_zero(TESTNET3_PARAMS.minimum_chain_work))
	testing.expect(t, !u256_is_zero(TESTNET4_PARAMS.minimum_chain_work))
	testing.expect_value(t, SIGNET_PARAMS.minimum_chain_work[31], u8(0x1a))
	testing.expect(t, u256_is_zero(REGTEST_PARAMS.minimum_chain_work))
	// eCash's is above Bitcoin's v30 value and below the work at its fork.
	testing.expect(t, u256_compare(ECASH_PARAMS.minimum_chain_work, MAINNET_PARAMS.minimum_chain_work) > 0)
	// eCash carries its own progress anchor; Bitcoin's is untouched.
	testing.expect_value(t, ECASH_PARAMS.assumed_chain_tx, i64(1_434_982_600))
	testing.expect_value(t, MAINNET_PARAMS.assumed_chain_tx, i64(1_391_821_549))
}
