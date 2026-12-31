package mempool

import "../chain"
import "../consensus"
import crypto "../crypto"
import "../script"
import "../wire"
import "core:fmt"
import "core:math/rand"
import "core:os"
import "core:testing"

// --- Test helpers ---

_make_test_dir :: proc(name: string) -> string {
	rng := rand.uint64()
	path := fmt.tprintf("%s/forseti_mempool_%s_%x", _tmp_dir(), name, rng)
	os.make_directory(path)
	return path
}

_remove_test_dir :: proc(dir: string) {
	_remove_dir_contents(dir)
	os.remove(dir)
}

_remove_dir_contents :: proc(dir: string) {
	dh, derr := os.open(dir)
	if derr != nil do return
	defer os.close(dh)

	entries, _ := os.read_dir(dh, -1, context.allocator)
	defer {
		for &entry in entries {
			delete(entry.fullpath)
		}
		delete(entries)
	}
	for entry in entries {
		if entry.type == .Directory {
			_remove_dir_contents(entry.fullpath)
			os.remove(entry.fullpath)
		} else {
			os.remove(entry.fullpath)
		}
	}
}

// Build a coinbase tx with OP_TRUE output script for easy spending in tests.
_make_test_coinbase :: proc(height: int) -> wire.Tx {
	// BIP34 coinbase script: push height
	// BIP34 height exactly as consensus requires (CScript() << height), plus a
	// zero byte so the scriptSig meets the 2-byte coinbase minimum at 0..16.
	hbuf: [9]byte
	hn := consensus.bip34_height_script(height, &hbuf)
	script_sig := make([]byte, hn + 1, context.temp_allocator)
	copy(script_sig, hbuf[:hn])

	inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs[0] = wire.Tx_In {
		previous_output = wire.Outpoint{hash = wire.HASH_ZERO, index = 0xffffffff},
		script_sig      = script_sig,
		sequence        = 0xffffffff,
	}

	// OP_TRUE (OP_1) output — trivially spendable with empty script_sig
	script_pubkey := make([]byte, 1, context.temp_allocator)
	script_pubkey[0] = 0x51 // OP_1

	outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	outputs[0] = wire.Tx_Out {
		value         = consensus.get_block_subsidy(height, &consensus.REGTEST_PARAMS),
		script_pubkey = script_pubkey,
	}

	return wire.Tx {
		version  = 1,
		inputs   = inputs,
		outputs  = outputs,
		locktime = 0,
	}
}

// Build a regtest block at a given height.
_make_test_block :: proc(height: int, prev_hash: Hash256, params: ^consensus.Chain_Params) -> wire.Block {
	cb := _make_test_coinbase(height)
	txs := make([]wire.Tx, 1, context.temp_allocator)
	txs[0] = cb

	tx_hash := wire.tx_id(&cb)
	merkle := crypto.merkle_root([]crypto.Hash256{tx_hash})

	block := wire.Block {
		header = wire.Block_Header {
			version     = 0x20000000,
			prev_hash   = prev_hash,
			merkle_root = merkle,
			timestamp   = u32(1231006505 + height),
			bits        = params.pow_limit_bits,
		},
		txs = txs,
	}

	consensus.mine_block(&block, params)
	return block
}

// Build a test chain with num_blocks blocks and return the mempool + chain state.
// Coinbase outputs use OP_TRUE scripts. Builds enough blocks for coinbase maturity.
_make_test_mempool :: proc(t: ^testing.T, name: string, num_blocks: int) -> (^Mempool, ^chain.Chain_State, ^consensus.Chain_Params, string) {
	dir := _make_test_dir(name)

	// Heap-allocate params so the pointer survives after this proc returns.
	params := new(consensus.Chain_Params)
	params^ = consensus.REGTEST_PARAMS

	cs := new(chain.Chain_State)
	err := chain.chain_state_init(cs, dir, params)
	testing.expect_value(t, err, chain.Chain_Error.None)

	prev_hash: Hash256
	for i in 0 ..< num_blocks {
		block := _make_test_block(i, prev_hash, params)
		aerr := chain.accept_block(cs, &block)
		testing.expect(t, aerr == .None, fmt.tprintf("accept block %d: %v", i, aerr))
		prev_hash = wire.block_header_hash(&block.header)
	}

	mp := new(Mempool)
	mempool_init(mp, cs, params)
	// The test chains pay to bare OP_TRUE, which is not a standard thing to spend.
	mp.config.accept_non_std = true

	return mp, cs, params, dir
}

// Build a simple spending tx: spends outpoint (OP_TRUE UTXO), sends value to P2PKH output.
_make_spend_tx :: proc(outpoint: wire.Outpoint, input_value: i64, output_value: i64) -> wire.Tx {
	inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs[0] = wire.Tx_In {
		previous_output = outpoint,
		script_sig      = make([]byte, 0, context.temp_allocator), // empty script_sig for OP_TRUE
		sequence        = 0xffffffff,
	}

	// Standard P2PKH output: OP_DUP OP_HASH160 <20 bytes> OP_EQUALVERIFY OP_CHECKSIG
	script_pubkey := make([]byte, 25, context.temp_allocator)
	script_pubkey[0] = 0x76  // OP_DUP
	script_pubkey[1] = 0xa9  // OP_HASH160
	script_pubkey[2] = 0x14  // push 20 bytes
	// bytes 3..22 are zero (dummy pubkey hash)
	script_pubkey[23] = 0x88 // OP_EQUALVERIFY
	script_pubkey[24] = 0xac // OP_CHECKSIG

	outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	outputs[0] = wire.Tx_Out{value = output_value, script_pubkey = script_pubkey}

	return wire.Tx{version = 1, inputs = inputs, outputs = outputs, locktime = 0}
}

// Get the coinbase txid for block at given height.
_get_coinbase_txid :: proc(height: int) -> Hash256 {
	cb := _make_test_coinbase(height)
	return wire.tx_id(&cb)
}

// --- Tests ---

@(test)
test_mempool_add_and_get :: proc(t: ^testing.T) {
	// Build 101 blocks so block 0's coinbase is mature (100 confirmations)
	mp, cs, params, dir := _make_test_mempool(t, "add_get", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	// Spend block 0's coinbase output
	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	tx := _make_spend_tx(outpoint, subsidy, subsidy - 1000)

	err := mempool_add(mp, &tx)
	testing.expect_value(t, err, Mempool_Error.None)

	// Verify it's retrievable
	txid := wire.tx_id(&tx)
	testing.expect(t, mempool_has(mp, txid), "tx should be in mempool")
	testing.expect_value(t, mempool_count(mp), 1)

	entry, found := mempool_get(mp, txid)
	testing.expect(t, found, "entry should exist")
	if found {
		testing.expect(t, entry.txid == txid, "txid should match")
		testing.expect(t, entry.fee == 1000, "fee should be 1000")
	}
}

@(test)
test_mempool_duplicate_tx :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "dup_tx", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	tx := _make_spend_tx(outpoint, subsidy, subsidy - 1000)

	err1 := mempool_add(mp, &tx)
	testing.expect_value(t, err1, Mempool_Error.None)

	err2 := mempool_add(mp, &tx)
	testing.expect_value(t, err2, Mempool_Error.Tx_Already_Exists)
}

@(test)
test_mempool_double_spend :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "dbl_spend", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}
	// Disable fullrbf — double-spends rejected when original doesn't signal RBF
	mp.config.fullrbf = false

	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// First tx spending the coinbase (sequence=0xffffffff, no RBF signal)
	tx1 := _make_spend_tx(outpoint, subsidy, subsidy - 1000)
	err1 := mempool_add(mp, &tx1)
	testing.expect_value(t, err1, Mempool_Error.None)

	// Second tx spending the same coinbase — rejected (original doesn't signal RBF)
	tx2 := _make_spend_tx(outpoint, subsidy, subsidy - 2000)
	err2 := mempool_add(mp, &tx2)
	testing.expect_value(t, err2, Mempool_Error.RBF_Not_Signaling)
}

@(test)
test_mempool_missing_inputs :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "miss_in", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	// Non-existent outpoint
	fake_hash: Hash256
	fake_hash[0] = 0xFF
	outpoint := wire.Outpoint{hash = fake_hash, index = 0}
	tx := _make_spend_tx(outpoint, 50 * consensus.COIN, 49 * consensus.COIN)

	err := mempool_add(mp, &tx)
	testing.expect_value(t, err, Mempool_Error.Missing_Inputs)
}

@(test)
test_mempool_coinbase_rejected :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "cb_reject", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	// Try to add a coinbase tx to mempool
	cb := _make_test_coinbase(999)
	err := mempool_add(mp, &cb)
	testing.expect_value(t, err, Mempool_Error.Coinbase_Not_Allowed)
}

@(test)
test_mempool_fee_ordering :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "fee_order", 104)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Add 3 txs with different fee rates using coinbases from blocks 0, 1, 2
	// (all matured since we built 104 blocks)
	fees := [3]i64{1000, 5000, 2000} // low, high, medium

	for i in 0 ..< 3 {
		cb_txid := _get_coinbase_txid(i)
		outpoint := wire.Outpoint{hash = cb_txid, index = 0}
		tx := _make_spend_tx(outpoint, subsidy, subsidy - fees[i])

		err := mempool_add(mp, &tx)
		testing.expect(t, err == .None, fmt.tprintf("add tx %d: %v", i, err))
	}

	testing.expect_value(t, mempool_count(mp), 3)

	// Get sorted — should be descending by fee rate
	sorted := mempool_get_sorted(mp, context.temp_allocator)
	testing.expect_value(t, len(sorted), 3)

	if len(sorted) == 3 {
		// All txs have same vsize, so fee ordering = fee rate ordering
		testing.expect(t, sorted[0].fee == 5000, fmt.tprintf("first should have highest fee, got %d", sorted[0].fee))
		testing.expect(t, sorted[1].fee == 2000, fmt.tprintf("second should have medium fee, got %d", sorted[1].fee))
		testing.expect(t, sorted[2].fee == 1000, fmt.tprintf("third should have lowest fee, got %d", sorted[2].fee))
	}
}

@(test)
test_mempool_remove_for_block :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "rm_block", 103)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Add 2 txs to mempool
	txs: [2]wire.Tx
	for i in 0 ..< 2 {
		cb_txid := _get_coinbase_txid(i)
		outpoint := wire.Outpoint{hash = cb_txid, index = 0}
		txs[i] = _make_spend_tx(outpoint, subsidy, subsidy - 1000)

		err := mempool_add(mp, &txs[i])
		testing.expect(t, err == .None, fmt.tprintf("add tx %d: %v", i, err))
	}
	testing.expect_value(t, mempool_count(mp), 2)

	// Simulate a block containing these transactions
	block_txs := make([]wire.Tx, 2, context.temp_allocator)
	block_txs[0] = txs[0]
	block_txs[1] = txs[1]
	block := wire.Block{txs = block_txs}

	mempool_remove_for_block(mp, &block)
	testing.expect_value(t, mempool_count(mp), 0)
}

@(test)
test_mempool_policy_dust :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "dust", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}

	// Create a tx with a dust output (1 satoshi to P2PKH)
	inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs[0] = wire.Tx_In {
		previous_output = outpoint,
		script_sig      = make([]byte, 0, context.temp_allocator),
		sequence        = 0xffffffff,
	}

	// Standard P2PKH output with dust value
	script_pubkey := make([]byte, 25, context.temp_allocator)
	script_pubkey[0] = 0x76  // OP_DUP
	script_pubkey[1] = 0xa9  // OP_HASH160
	script_pubkey[2] = 0x14  // push 20 bytes
	script_pubkey[23] = 0x88 // OP_EQUALVERIFY
	script_pubkey[24] = 0xac // OP_CHECKSIG

	outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	outputs[0] = wire.Tx_Out{value = 1, script_pubkey = script_pubkey} // 1 satoshi = dust

	tx := wire.Tx{version = 1, inputs = inputs, outputs = outputs, locktime = 0}

	mp.config.accept_non_std = false // the output policy is what is under test
	err := mempool_add(mp, &tx)
	testing.expect_value(t, err, Mempool_Error.Non_Standard)
}

@(test)
test_fee_rate_comparison :: proc(t: ^testing.T) {
	// 10 sat / 100 vbytes vs 20 sat / 100 vbytes
	a := fee_rate(10, 100)
	b := fee_rate(20, 100)
	testing.expect(t, fee_rate_less(a, b), "10/100 should be less than 20/100")
	testing.expect(t, !fee_rate_less(b, a), "20/100 should not be less than 10/100")

	// 10 sat / 50 vbytes vs 10 sat / 100 vbytes (same fee, smaller tx = higher rate)
	c := fee_rate(10, 50)
	d := fee_rate(10, 100)
	testing.expect(t, fee_rate_less(d, c), "10/100 should be less than 10/50")
	testing.expect(t, !fee_rate_less(c, d), "10/50 should not be less than 10/100")

	// Per kVB conversion
	e := fee_rate(1000, 1000) // 1 sat/vB = 1000 sat/kvB
	testing.expect_value(t, fee_rate_per_kvb(e), i64(1000))
}

// --- RBF (BIP125) Tests ---

// Build a spending tx with configurable sequence for RBF signaling.
_make_spend_tx_seq :: proc(outpoint: wire.Outpoint, input_value: i64, output_value: i64, seq: u32) -> wire.Tx {
	inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs[0] = wire.Tx_In {
		previous_output = outpoint,
		script_sig      = make([]byte, 0, context.temp_allocator),
		sequence        = seq,
	}

	script_pubkey := make([]byte, 25, context.temp_allocator)
	script_pubkey[0] = 0x76  // OP_DUP
	script_pubkey[1] = 0xa9  // OP_HASH160
	script_pubkey[2] = 0x14  // push 20 bytes
	script_pubkey[23] = 0x88 // OP_EQUALVERIFY
	script_pubkey[24] = 0xac // OP_CHECKSIG

	outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	outputs[0] = wire.Tx_Out{value = output_value, script_pubkey = script_pubkey}

	return wire.Tx{version = 1, inputs = inputs, outputs = outputs, locktime = 0}
}

// Build a spending tx with two inputs.
_make_spend_tx_2in :: proc(
	outpoint1: wire.Outpoint, outpoint2: wire.Outpoint,
	input_value: i64, output_value: i64, seq: u32,
) -> wire.Tx {
	inputs := make([]wire.Tx_In, 2, context.temp_allocator)
	inputs[0] = wire.Tx_In {
		previous_output = outpoint1,
		script_sig      = make([]byte, 0, context.temp_allocator),
		sequence        = seq,
	}
	inputs[1] = wire.Tx_In {
		previous_output = outpoint2,
		script_sig      = make([]byte, 0, context.temp_allocator),
		sequence        = seq,
	}

	script_pubkey := make([]byte, 25, context.temp_allocator)
	script_pubkey[0] = 0x76
	script_pubkey[1] = 0xa9
	script_pubkey[2] = 0x14
	script_pubkey[23] = 0x88
	script_pubkey[24] = 0xac

	outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	outputs[0] = wire.Tx_Out{value = output_value, script_pubkey = script_pubkey}

	return wire.Tx{version = 1, inputs = inputs, outputs = outputs, locktime = 0}
}

@(test)
test_rbf_basic_replacement :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "rbf_basic", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Tx1: spends coinbase with 1000 sat fee
	tx1 := _make_spend_tx(outpoint, subsidy, subsidy - 1000)
	err1 := mempool_add(mp, &tx1)
	testing.expect_value(t, err1, Mempool_Error.None)

	tx1_id := wire.tx_id(&tx1)
	testing.expect(t, mempool_has(mp, tx1_id), "tx1 should be in mempool")

	// Tx2: replacement with 5000 sat fee (higher)
	tx2 := _make_spend_tx(outpoint, subsidy, subsidy - 5000)
	err2 := mempool_add(mp, &tx2)
	testing.expect_value(t, err2, Mempool_Error.None)

	tx2_id := wire.tx_id(&tx2)
	testing.expect(t, !mempool_has(mp, tx1_id), "tx1 should be evicted")
	testing.expect(t, mempool_has(mp, tx2_id), "tx2 should be in mempool")
	testing.expect_value(t, mempool_count(mp), 1)
}

@(test)
test_rbf_insufficient_fee :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "rbf_low_fee", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Tx1: 5000 sat fee
	tx1 := _make_spend_tx(outpoint, subsidy, subsidy - 5000)
	err1 := mempool_add(mp, &tx1)
	testing.expect_value(t, err1, Mempool_Error.None)

	// Tx2: only 1000 sat fee — less than tx1, should fail
	tx2 := _make_spend_tx(outpoint, subsidy, subsidy - 1000)
	err2 := mempool_add(mp, &tx2)
	testing.expect_value(t, err2, Mempool_Error.RBF_Insufficient_Fee)
}

@(test)
test_rbf_fee_too_low_bandwidth :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "rbf_bw_fee", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Tx1: 1000 sat fee
	tx1 := _make_spend_tx(outpoint, subsidy, subsidy - 1000)
	err1 := mempool_add(mp, &tx1)
	testing.expect_value(t, err1, Mempool_Error.None)

	// Tx2: 1001 sat fee — pays more, but only 1 sat additional.
	// For our ~85-byte tx, min_additional = (1000 * ~85) / 1000 = ~85 sat.
	// So 1 sat additional is not enough.
	tx2 := _make_spend_tx(outpoint, subsidy, subsidy - 1001)
	err2 := mempool_add(mp, &tx2)
	testing.expect_value(t, err2, Mempool_Error.RBF_Fee_Too_Low)
}

@(test)
test_rbf_optin_signaling :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "rbf_optin", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}
	// Disable fullrbf for opt-in testing
	mp.config.fullrbf = false

	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Tx1: sequence=0xffffffff (NOT signaling RBF)
	tx1 := _make_spend_tx_seq(outpoint, subsidy, subsidy - 1000, 0xffffffff)
	err1 := mempool_add(mp, &tx1)
	testing.expect_value(t, err1, Mempool_Error.None)

	// Tx2: tries to replace — should fail because tx1 doesn't signal
	tx2 := _make_spend_tx_seq(outpoint, subsidy, subsidy - 5000, 0xffffffff)
	err2 := mempool_add(mp, &tx2)
	testing.expect_value(t, err2, Mempool_Error.RBF_Not_Signaling)
}

@(test)
test_rbf_fullrbf_overrides_signaling :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "rbf_fullrbf", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}
	// fullrbf=true (default)
	testing.expect(t, mp.config.fullrbf, "fullrbf should default to true")

	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Tx1: sequence=0xffffffff (NOT signaling) — should still be replaceable with fullrbf
	tx1 := _make_spend_tx_seq(outpoint, subsidy, subsidy - 1000, 0xffffffff)
	err1 := mempool_add(mp, &tx1)
	testing.expect_value(t, err1, Mempool_Error.None)

	// Tx2: replacement with higher fee — succeeds despite tx1 not signaling
	tx2 := _make_spend_tx_seq(outpoint, subsidy, subsidy - 5000, 0xffffffff)
	err2 := mempool_add(mp, &tx2)
	testing.expect_value(t, err2, Mempool_Error.None)

	tx1_id := wire.tx_id(&tx1)
	tx2_id := wire.tx_id(&tx2)
	testing.expect(t, !mempool_has(mp, tx1_id), "tx1 should be evicted")
	testing.expect(t, mempool_has(mp, tx2_id), "tx2 should be in mempool")
}

@(test)
test_rbf_evicts_descendants :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "rbf_desc", 103)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Tx1 (parent): spends block 0 coinbase, creates standard P2PKH output
	cb0_txid := _get_coinbase_txid(0)
	outpoint0 := wire.Outpoint{hash = cb0_txid, index = 0}
	tx1 := _make_spend_tx(outpoint0, subsidy, subsidy - 1000)
	err1 := mempool_add(mp, &tx1)
	testing.expect_value(t, err1, Mempool_Error.None)
	tx1_id := wire.tx_id(&tx1)

	// Tx2 (child): spends block 1 coinbase (passes script verification)
	// but we manually wire it as a descendant by also recording a spent_outpoints
	// entry for tx1's output. Simulates a child that also spends tx1's output.
	cb1_txid := _get_coinbase_txid(1)
	outpoint1 := wire.Outpoint{hash = cb1_txid, index = 0}
	tx2 := _make_spend_tx(outpoint1, subsidy, subsidy - 1000)
	err2 := mempool_add(mp, &tx2)
	testing.expect_value(t, err2, Mempool_Error.None)
	tx2_id := wire.tx_id(&tx2)

	// Manually add a spent_outpoints entry linking tx2 to tx1's output (descendant link)
	tx1_out0 := wire.Outpoint{hash = tx1_id, index = 0}
	mp.spent_outpoints[tx1_out0] = tx2_id

	testing.expect_value(t, mempool_count(mp), 2)

	// Tx3: replacement for Tx1 with higher fee — should evict both Tx1 and Tx2 (descendant)
	cb2_txid := _get_coinbase_txid(2)
	outpoint2 := wire.Outpoint{hash = cb2_txid, index = 0}
	// Tx3 spends same UTXO as Tx1 (block 0 coinbase) + block 2 coinbase for extra fee
	tx3 := _make_spend_tx(outpoint0, subsidy, subsidy - 5000)
	_ = outpoint2
	err3 := mempool_add(mp, &tx3)
	testing.expect_value(t, err3, Mempool_Error.None)

	tx3_id := wire.tx_id(&tx3)
	testing.expect(t, !mempool_has(mp, tx1_id), "tx1 should be evicted")
	testing.expect(t, !mempool_has(mp, tx2_id), "tx2 (descendant) should be evicted")
	testing.expect(t, mempool_has(mp, tx3_id), "tx3 should be in mempool")
	testing.expect_value(t, mempool_count(mp), 1)
}

@(test)
test_rbf_new_unconfirmed_parent :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "rbf_unconf", 103)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Add a parent tx to mempool (from block 0's coinbase) with standard P2PKH output
	cb0_txid := _get_coinbase_txid(0)
	parent_tx := _make_spend_tx(wire.Outpoint{hash = cb0_txid, index = 0}, subsidy, subsidy - 1000)
	perr := mempool_add(mp, &parent_tx)
	testing.expect_value(t, perr, Mempool_Error.None)
	parent_txid := wire.tx_id(&parent_tx)

	// Tx1: spends block 1's coinbase
	cb1_txid := _get_coinbase_txid(1)
	outpoint1 := wire.Outpoint{hash = cb1_txid, index = 0}
	tx1 := _make_spend_tx(outpoint1, subsidy, subsidy - 1000)
	err1 := mempool_add(mp, &tx1)
	testing.expect_value(t, err1, Mempool_Error.None)

	// Manually insert a fake mempool output for the parent so the replacement
	// can find it during input resolution. The parent's P2PKH output has a dummy
	// pubkey hash, but we only need it to exist for the RBF "new unconfirmed" check.
	// The replacement will be rejected at the RBF check before script verification.
	unconf_outpoint := wire.Outpoint{hash = parent_txid, index = 0}

	// Tx2: replacement that spends same UTXO as tx1 PLUS parent's unconfirmed output
	// This introduces a new unconfirmed input not in tx1's inputs — should fail rule 2
	tx2 := _make_spend_tx_2in(outpoint1, unconf_outpoint, subsidy * 2, subsidy * 2 - 10000, 0xfffffffd)
	err2 := mempool_add(mp, &tx2)
	testing.expect_value(t, err2, Mempool_Error.RBF_New_Unconfirmed)
}

@(test)
test_rbf_double_spend_rejected_without_rbf :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "rbf_no_rbf", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}
	// Disable fullrbf
	mp.config.fullrbf = false

	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Tx1: sequence=0xffffffff (no RBF signal)
	tx1 := _make_spend_tx_seq(outpoint, subsidy, subsidy - 1000, 0xffffffff)
	err1 := mempool_add(mp, &tx1)
	testing.expect_value(t, err1, Mempool_Error.None)

	// Tx2: tries to replace with higher fee — rejected because tx1 doesn't signal
	tx2 := _make_spend_tx_seq(outpoint, subsidy, subsidy - 10000, 0xfffffffd)
	err2 := mempool_add(mp, &tx2)
	testing.expect_value(t, err2, Mempool_Error.RBF_Not_Signaling)

	// Original tx still in mempool
	tx1_id := wire.tx_id(&tx1)
	testing.expect(t, mempool_has(mp, tx1_id), "tx1 should still be in mempool")
	testing.expect_value(t, mempool_count(mp), 1)
}

// --- Policy: datacarrier size limit ---

@(test)
test_mempool_policy_datacarrier :: proc(t: ^testing.T) {
	// OP_RETURN with 80 bytes of data (within limit)
	script_ok := make([]byte, 83, context.temp_allocator) // OP_RETURN + OP_PUSHDATA1 + len + 80 bytes = 83
	script_ok[0] = 0x6a // OP_RETURN
	script_ok[1] = 0x4c // OP_PUSHDATA1
	script_ok[2] = 80   // 80 bytes
	// rest is zeros (valid data)

	inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs[0] = wire.Tx_In{
		previous_output = wire.Outpoint{hash = wire.HASH_ZERO, index = 0},
		sequence = 0xffffffff,
	}

	// Tx with valid-size OP_RETURN
	outputs_ok := make([]wire.Tx_Out, 1, context.temp_allocator)
	outputs_ok[0] = wire.Tx_Out{value = 0, script_pubkey = script_ok}
	tx_ok := wire.Tx{version = 1, inputs = inputs, outputs = outputs_ok}
	testing.expect_value(t, check_tx_policy(&tx_ok), Mempool_Error.None)

	// OP_RETURN with 81 bytes of data (exceeds 83-byte total limit)
	script_big := make([]byte, 84, context.temp_allocator) // 84 > MAX_OP_RETURN_SIZE(83)
	script_big[0] = 0x6a // OP_RETURN
	script_big[1] = 0x4c // OP_PUSHDATA1
	script_big[2] = 81   // 81 bytes

	outputs_big := make([]wire.Tx_Out, 1, context.temp_allocator)
	outputs_big[0] = wire.Tx_Out{value = 0, script_pubkey = script_big}
	tx_big := wire.Tx{version = 1, inputs = inputs, outputs = outputs_big}
	testing.expect_value(t, check_tx_policy(&tx_big), Mempool_Error.Non_Standard)
}

// --- Policy: datacarrier COUNT limit (multiple OP_RETURN outputs) ---

@(test)
test_mempool_policy_datacarrier_count :: proc(t: ^testing.T) {
	// Two valid (<=83-byte) OP_RETURN outputs.
	s0 := make([]byte, 83, context.temp_allocator); s0[0] = 0x6a; s0[1] = 0x4c; s0[2] = 80
	s1 := make([]byte, 83, context.temp_allocator); s1[0] = 0x6a; s1[1] = 0x4c; s1[2] = 80

	inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs[0] = wire.Tx_In{
		previous_output = wire.Outpoint{hash = wire.HASH_ZERO, index = 0},
		sequence = 0xffffffff,
	}
	outputs := make([]wire.Tx_Out, 2, context.temp_allocator)
	outputs[0] = wire.Tx_Out{value = 0, script_pubkey = s0}
	outputs[1] = wire.Tx_Out{value = 0, script_pubkey = s1}
	tx := wire.Tx{version = 1, inputs = inputs, outputs = outputs}

	// Default policy (datacarrier_count = 1) rejects a 2nd OP_RETURN output.
	testing.expect_value(t, check_tx_policy(&tx), Mempool_Error.Non_Standard)

	// Raising the count (v30 / ecash-style permissive relay) allows multiple.
	cfg := mempool_config_default()
	cfg.datacarrier_count = 2
	testing.expect_value(t, check_tx_policy(&tx, &cfg), Mempool_Error.None)
}

// --- Policy: tx version ---

@(test)
test_mempool_policy_version :: proc(t: ^testing.T) {
	inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs[0] = wire.Tx_In{
		previous_output = wire.Outpoint{hash = wire.HASH_ZERO, index = 0},
		sequence = 0xffffffff,
	}
	// P2PKH output (standard, above dust)
	script_pubkey := make([]byte, 25, context.temp_allocator)
	script_pubkey[0] = 0x76 // OP_DUP
	script_pubkey[1] = 0xa9 // OP_HASH160
	script_pubkey[2] = 0x14 // push 20 bytes
	script_pubkey[23] = 0x88 // OP_EQUALVERIFY
	script_pubkey[24] = 0xac // OP_CHECKSIG
	outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	outputs[0] = wire.Tx_Out{value = 100_000, script_pubkey = script_pubkey}

	// Version 0 is non-standard
	tx_v0 := wire.Tx{version = 0, inputs = inputs, outputs = outputs}
	testing.expect_value(t, check_tx_policy(&tx_v0), Mempool_Error.Non_Standard)

	// Version 1 is standard
	tx_v1 := wire.Tx{version = 1, inputs = inputs, outputs = outputs}
	testing.expect_value(t, check_tx_policy(&tx_v1), Mempool_Error.None)

	// Version 2 is standard
	tx_v2 := wire.Tx{version = 2, inputs = inputs, outputs = outputs}
	testing.expect_value(t, check_tx_policy(&tx_v2), Mempool_Error.None)

	// Version 3 is non-standard
	tx_v3 := wire.Tx{version = 3, inputs = inputs, outputs = outputs}
	testing.expect_value(t, check_tx_policy(&tx_v3), Mempool_Error.Non_Standard)
}

// --- Fee rate tests ---

@(test)
test_fee_rate_creation :: proc(t: ^testing.T) {
	// 1000 sats for 250 vbytes = 4 sat/vB = 4000 sat/kvB
	fr := fee_rate(1000, 250)
	testing.expect_value(t, fee_rate_per_kvb(fr), i64(4000))

	// Zero vbytes is clamped to 1 by max(vsize,1)
	fr_min := fee_rate(1000, 0)
	testing.expect_value(t, fee_rate_per_kvb(fr_min), i64(1000000))

	// Comparison
	fr_low := fee_rate(100, 250)
	fr_high := fee_rate(500, 250)
	testing.expect(t, fee_rate_less(fr_low, fr_high), "lower fee rate should be less")
	testing.expect(t, !fee_rate_less(fr_high, fr_low), "higher fee rate should not be less")
	testing.expect(t, !fee_rate_less(fr_low, fr_low), "equal fee rates should not be less")
}

// --- Dust threshold ---

@(test)
test_dust_threshold :: proc(t: ^testing.T) {
	// P2PKH: output_size=8+1+25=34, input_size=148, total=182
	// dust = 182 * 3000 / 1000 = 546 (Bitcoin Core's well-known P2PKH dust limit)
	p2pkh_spk := make([]byte, 25, context.temp_allocator)
	p2pkh_spk[0] = 0x76; p2pkh_spk[1] = 0xa9; p2pkh_spk[2] = 0x14
	p2pkh_spk[23] = 0x88; p2pkh_spk[24] = 0xac
	dust := get_dust_threshold(p2pkh_spk)
	testing.expect(t, dust > 0, fmt.tprintf("P2PKH dust threshold should be >0, got %d", dust))
	testing.expect_value(t, dust, i64(546))

	// The other Core reference values (2026-12 audit: the old formula applied
	// the 3x factor twice — 1638/891/909 — and rejected normal small outputs).
	p2wpkh_spk := make([]byte, 22, context.temp_allocator)
	p2wpkh_spk[0] = 0x00; p2wpkh_spk[1] = 0x14
	testing.expect_value(t, get_dust_threshold(p2wpkh_spk), i64(294))

	p2sh_spk := make([]byte, 23, context.temp_allocator)
	p2sh_spk[0] = 0xa9; p2sh_spk[1] = 0x14; p2sh_spk[22] = 0x87
	testing.expect_value(t, get_dust_threshold(p2sh_spk), i64(540))

	p2wsh_spk := make([]byte, 34, context.temp_allocator)
	p2wsh_spk[0] = 0x00; p2wsh_spk[1] = 0x20
	testing.expect_value(t, get_dust_threshold(p2wsh_spk), i64(330))

	p2tr_spk := make([]byte, 34, context.temp_allocator)
	p2tr_spk[0] = 0x51; p2tr_spk[1] = 0x20
	testing.expect_value(t, get_dust_threshold(p2tr_spk), i64(330))

	// OP_RETURN outputs are unspendable and never dust.
	op_return := make([]byte, 10, context.temp_allocator)
	op_return[0] = 0x6a
	testing.expect_value(t, get_dust_threshold(op_return), i64(0))
}

// --- Mempool config tests ---

@(test)
test_mempool_size_limit_eviction :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "size_lim", 106)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Add 3 txs with different fees
	fees := [3]i64{1000, 5000, 2000}
	for i in 0 ..< 3 {
		cb_txid := _get_coinbase_txid(i)
		outpoint := wire.Outpoint{hash = cb_txid, index = 0}
		tx := _make_spend_tx(outpoint, subsidy, subsidy - fees[i])
		err := mempool_add(mp, &tx)
		testing.expect(t, err == .None, fmt.tprintf("add tx %d: %v", i, err))
	}

	testing.expect_value(t, mempool_count(mp), 3)
	testing.expect(t, mp.usage > 0, "usage should be > 0")

	// Track the low-fee tx for later
	cb_txid0 := _get_coinbase_txid(0)
	tx0 := _make_spend_tx(wire.Outpoint{hash = cb_txid0, index = 0}, subsidy, subsidy - 1000)
	tx0_id := wire.tx_id(&tx0)
	testing.expect(t, mempool_has(mp, tx0_id), "tx0 should exist before eviction")

	// Set max_mempool_mb=1 and inflate usage so adding one more tx triggers eviction.
	// Each real tx is ~85 vbytes. We inflate so that after adding tx3 we exceed 1MB,
	// and removing one entry (~85 bytes) brings us back under.
	mp.config.max_mempool_mb = 1
	mp.mem_usage = 1_000_000  // exactly at limit; adding tx3 will push over

	// Add tx3 with highest fee — should succeed and evict the lowest fee-rate tx
	cb_txid3 := _get_coinbase_txid(3)
	tx3 := _make_spend_tx(wire.Outpoint{hash = cb_txid3, index = 0}, subsidy, subsidy - 10000)
	err3 := mempool_add(mp, &tx3)
	testing.expect_value(t, err3, Mempool_Error.None)

	// The lowest fee-rate tx (1000 sat) should have been evicted
	testing.expect(t, !mempool_has(mp, tx0_id), "lowest fee tx should be evicted")

	// min_fee should be raised
	testing.expect(t, mp.min_fee >= mp.config.min_relay_tx_fee, "min_fee should be at least min_relay_tx_fee")
}

@(test)
test_mempool_expiry :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "expiry", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	tx := _make_spend_tx(outpoint, subsidy, subsidy - 1000)

	err := mempool_add(mp, &tx)
	testing.expect_value(t, err, Mempool_Error.None)
	testing.expect_value(t, mempool_count(mp), 1)

	// Set expiry to 1 hour and backdate the entry to 2 hours ago
	mp.config.mempool_expiry_hours = 1
	txid := wire.tx_id(&tx)
	entry, found := mempool_get(mp, txid)
	testing.expect(t, found, "entry should exist")
	if found {
		entry.time -= 7200 // 2 hours ago
	}

	removed := mempool_expire(mp)
	testing.expect_value(t, removed, 1)
	testing.expect_value(t, mempool_count(mp), 0)
}

@(test)
test_mempool_ancestor_limit :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "anc_lim", 130)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	// Set ancestor limit to 3 for testing
	mp.config.limit_ancestor_count = 3

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Build a chain using mempool_add for the first tx, then manually insert
	// subsequent chain entries to avoid script verification issues.
	// tx0: spends block 0's coinbase (OP_TRUE input, P2PKH output)
	cb0 := _get_coinbase_txid(0)
	tx0 := _make_spend_tx(wire.Outpoint{hash = cb0, index = 0}, subsidy, subsidy - 1000)
	err0 := mempool_add(mp, &tx0)
	testing.expect_value(t, err0, Mempool_Error.None)
	tx0_id := wire.tx_id(&tx0)

	// tx1, tx2: manually insert as if they spend the previous tx's output.
	// We create fake entries and wire the spent_outpoints to form a chain.
	_add_fake_chain_entry :: proc(mp: ^Mempool, prev_txid: Hash256, fee: i64, value: i64) -> Hash256 {
		// Build a tx that appears to spend prev_txid:0
		inputs := make([]wire.Tx_In, 1)
		inputs[0] = wire.Tx_In{
			previous_output = wire.Outpoint{hash = prev_txid, index = 0},
			sequence = 0xffffffff,
		}
		// Use P2PKH output
		spk := make([]byte, 25)
		spk[0] = 0x76; spk[1] = 0xa9; spk[2] = 0x14
		spk[23] = 0x88; spk[24] = 0xac
		outputs := make([]wire.Tx_Out, 1)
		outputs[0] = wire.Tx_Out{value = value, script_pubkey = spk}
		tx := wire.Tx{version = 1, inputs = inputs, outputs = outputs}
		txid := wire.tx_id(&tx)

		entry := new(Mempool_Entry)
		entry.tx = tx
		entry.txid = txid
		entry.fee = fee
		entry.vsize = 85
		entry.fee_rate = fee_rate(fee, 85)
		mp.entries[txid] = entry
		mp.usage += 85
		mp.spent_outpoints[wire.Outpoint{hash = prev_txid, index = 0}] = txid
		return txid
	}

	tx1_id := _add_fake_chain_entry(mp, tx0_id, 1000, subsidy - 2000)
	tx2_id := _add_fake_chain_entry(mp, tx1_id, 1000, subsidy - 3000)

	testing.expect_value(t, mempool_count(mp), 3)

	// tx3: tries to spend tx2's output via mempool_add — should fail chain limit
	// The chain limit check (step 5c) runs before script verification (step 8),
	// so we'll hit Chain_Limit_Exceeded first.
	tx3 := _make_spend_tx(wire.Outpoint{hash = tx2_id, index = 0}, subsidy - 3000, subsidy - 4000)
	err3 := mempool_add(mp, &tx3)
	testing.expect_value(t, err3, Mempool_Error.Chain_Limit_Exceeded)
}

@(test)
test_mempool_descendant_limit :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "desc_lim", 130)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	// Set descendant limit to 2 for testing
	mp.config.limit_descendant_count = 2

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// tx0: spends block 0's coinbase (real mempool_add works since coinbase has OP_TRUE)
	cb0 := _get_coinbase_txid(0)
	tx0 := _make_spend_tx(wire.Outpoint{hash = cb0, index = 0}, subsidy, subsidy - 1000)
	err0 := mempool_add(mp, &tx0)
	testing.expect_value(t, err0, Mempool_Error.None)
	tx0_id := wire.tx_id(&tx0)

	// Manually insert two descendants of tx0
	_add_fake_desc_entry :: proc(mp: ^Mempool, prev_txid: Hash256, prev_idx: u32, fee: i64, value: i64) -> Hash256 {
		inputs := make([]wire.Tx_In, 1)
		inputs[0] = wire.Tx_In{
			previous_output = wire.Outpoint{hash = prev_txid, index = prev_idx},
			sequence = 0xffffffff,
		}
		spk := make([]byte, 25)
		spk[0] = 0x76; spk[1] = 0xa9; spk[2] = 0x14
		spk[23] = 0x88; spk[24] = 0xac
		outputs := make([]wire.Tx_Out, 1)
		outputs[0] = wire.Tx_Out{value = value, script_pubkey = spk}
		tx := wire.Tx{version = 1, inputs = inputs, outputs = outputs}
		txid := wire.tx_id(&tx)

		entry := new(Mempool_Entry)
		entry.tx = tx
		entry.txid = txid
		entry.fee = fee
		entry.vsize = 85
		entry.fee_rate = fee_rate(fee, 85)
		mp.entries[txid] = entry
		mp.usage += 85
		mp.spent_outpoints[wire.Outpoint{hash = prev_txid, index = prev_idx}] = txid
		return txid
	}

	// tx1: child of tx0 (descendant 1)
	tx1_id := _add_fake_desc_entry(mp, tx0_id, 0, 1000, subsidy - 2000)
	// tx2: child of tx1 (descendant 2 of tx0 via tx1)
	_ = _add_fake_desc_entry(mp, tx1_id, 0, 1000, subsidy - 3000)

	testing.expect_value(t, mempool_count(mp), 3)

	// tx3 tries to spend tx0's... but output 0 is already spent by tx1.
	// Instead, tx3 spends a separate coinbase but references tx1 as a parent.
	// Actually, for the descendant check, the new tx must have a PARENT in mempool.
	// tx3 spends block 1's coinbase but also tx1's output 0 (already spent).
	// Simpler: manually add an output to tx0 to have a second one.
	// Better: just test via tx1 — adding a child of tx1 would make tx1 have 2 descendants
	// (the existing one + the new one's child), but more importantly tx0 would have
	// 3 descendants (tx1 + tx1_child + new_tx), exceeding limit of 2.

	// tx3: spends block 1's coinbase, but ALSO needs a mempool parent to trigger desc check.
	// The desc check only triggers for inputs that reference mempool parents.
	// So let's have tx3 reference tx1 output 0.
	// But that's already spent by tx2. The check is on the parent's descendants.
	// Actually wait — the descendant check iterates over all inputs. For each input
	// whose prev_txid is in mp.entries, it computes descendants of that parent.
	// We need a tx that spends an unspent output of a mempool tx.
	// Let me give tx1 a second output.

	// Modify tx1 to have 2 outputs so we can spend the second one.
	if entry, found := mp.entries[tx1_id]; found {
		spk2 := make([]byte, 25)
		spk2[0] = 0x76; spk2[1] = 0xa9; spk2[2] = 0x14
		spk2[23] = 0x88; spk2[24] = 0xac
		old_outputs := entry.tx.outputs
		new_outputs := make([]wire.Tx_Out, 2)
		new_outputs[0] = old_outputs[0]
		new_outputs[1] = wire.Tx_Out{value = 100000, script_pubkey = spk2}
		delete(old_outputs)
		entry.tx.outputs = new_outputs
	}

	// tx3: spends tx1 output 1 — tx1 already has 1 descendant (tx2).
	// Adding tx3 makes tx1 have 2 descendants. But tx0 has descendants {tx1, tx2, tx3} = 3.
	// With limit=2, this should exceed the descendant limit for tx1's parent chain.
	tx3 := _make_spend_tx(wire.Outpoint{hash = tx1_id, index = 1}, 100000, 99000)
	err3 := mempool_add(mp, &tx3)
	testing.expect_value(t, err3, Mempool_Error.Chain_Limit_Exceeded)
}

@(test)
test_mempool_config_min_relay_fee :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "min_fee", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	// Set a high min relay fee: 10000 sat/kvB
	mp.config.min_relay_tx_fee = 10000

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}

	// tx with only 1000 sat fee (~85 vbytes → fee rate ~11765 sat/kvB)
	// min_fee = (10000 * 85) / 1000 = 850 sat. Our fee of 1000 > 850, so it should pass.
	tx1 := _make_spend_tx(outpoint, subsidy, subsidy - 1000)
	err1 := mempool_add(mp, &tx1)
	testing.expect_value(t, err1, Mempool_Error.None)

	// Now set min relay fee very high: 100000 sat/kvB
	// Reset to test rejection
	mempool_remove(mp, wire.tx_id(&tx1))
	mp.config.min_relay_tx_fee = 100000

	// Same tx: fee=1000, min_fee=(100000*85)/1000=8500. 1000 < 8500, should fail.
	tx2 := _make_spend_tx(outpoint, subsidy, subsidy - 1000)
	err2 := mempool_add(mp, &tx2)
	testing.expect_value(t, err2, Mempool_Error.Insufficient_Fee)
}

@(test)
test_mempool_datacarrier_disabled :: proc(t: ^testing.T) {
	// Test that datacarrier=false rejects OP_RETURN
	config := mempool_config_default()
	config.datacarrier = false

	// Valid OP_RETURN script (within size limit)
	script_ok := make([]byte, 10, context.temp_allocator)
	script_ok[0] = 0x6a // OP_RETURN
	script_ok[1] = 0x08 // push 8 bytes

	inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs[0] = wire.Tx_In{
		previous_output = wire.Outpoint{hash = wire.HASH_ZERO, index = 0},
		sequence = 0xffffffff,
	}
	outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	outputs[0] = wire.Tx_Out{value = 0, script_pubkey = script_ok}
	tx := wire.Tx{version = 1, inputs = inputs, outputs = outputs}

	// With datacarrier=false, should reject
	err := check_tx_policy(&tx, &config)
	testing.expect_value(t, err, Mempool_Error.Non_Standard)

	// With datacarrier=true, should accept
	config.datacarrier = true
	err2 := check_tx_policy(&tx, &config)
	testing.expect_value(t, err2, Mempool_Error.None)
}

@(test)
test_mempool_dust_relay_fee :: proc(t: ^testing.T) {
	// Test that custom dust_relay_fee changes the threshold
	// Default: 3000 sat/kvB → P2PKH dust = 546
	p2pkh_spk := make([]byte, 25, context.temp_allocator)
	p2pkh_spk[0] = 0x76; p2pkh_spk[1] = 0xa9; p2pkh_spk[2] = 0x14
	p2pkh_spk[23] = 0x88; p2pkh_spk[24] = 0xac

	dust_default := get_dust_threshold(p2pkh_spk, 3000)
	testing.expect_value(t, dust_default, i64(546))

	// With higher dust relay fee: 6000 sat/kvB → dust should double
	dust_high := get_dust_threshold(p2pkh_spk, 6000)
	testing.expect_value(t, dust_high, i64(1092))

	// With lower dust relay fee: 1000 sat/kvB → dust should be lower
	dust_low := get_dust_threshold(p2pkh_spk, 1000)
	testing.expect_value(t, dust_low, i64(182))
}

// --- BIP339 wtxid index tests ---

@(test)
test_mempool_wtxid_index :: proc(t: ^testing.T) {
	// Verify that mempool_add populates the wtxid index and that
	// mempool_has_wtxid / mempool_get_by_wtxid work correctly.
	mp, cs, params, dir := _make_test_mempool(t, "wtxid_idx", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	tx := _make_spend_tx(outpoint, subsidy, subsidy - 1000)

	err := mempool_add(mp, &tx)
	testing.expect_value(t, err, Mempool_Error.None)

	txid := wire.tx_id(&tx)
	wtxid := wire.tx_witness_id(&tx)

	// wtxid index should find the tx
	testing.expect(t, mempool_has_wtxid(mp, wtxid), "wtxid should be in index")

	entry, found := mempool_get_by_wtxid(mp, wtxid)
	testing.expect(t, found, "should find entry by wtxid")
	if found {
		testing.expect(t, entry.txid == txid, "txid should match")
		testing.expect(t, entry.wtxid == wtxid, "entry wtxid should match")
	}

	// Random hash should not be found
	fake_hash: Hash256
	fake_hash[0] = 0xff
	testing.expect(t, !mempool_has_wtxid(mp, fake_hash), "random hash should not match")

	// After removal, wtxid index should be cleaned up
	mempool_remove(mp, txid)
	testing.expect(t, !mempool_has_wtxid(mp, wtxid), "wtxid should be gone after remove")
	_, found2 := mempool_get_by_wtxid(mp, wtxid)
	testing.expect(t, !found2, "get_by_wtxid should return false after remove")
}

// Audit regression: a mempool tx that conflicts with a connected block leaves
// the mempool together with its descendants. They used to stay behind as
// orphans — still relayed, still selected into block templates.
@(test)
test_block_conflict_removes_descendants :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "conflict_desc", 103)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Parent spends coinbase 0.
	op0 := wire.Outpoint{hash = _get_coinbase_txid(0), index = 0}
	parent := _make_spend_tx(op0, subsidy, subsidy - 1000)
	testing.expect_value(t, mempool_add(mp, &parent), Mempool_Error.None)
	parent_id := wire.tx_id(&parent)

	// Child: spends coinbase 1 (so it passes script checks) and is wired as a
	// spender of the parent's output, as in test_rbf_evicts_descendants.
	op1 := wire.Outpoint{hash = _get_coinbase_txid(1), index = 0}
	child := _make_spend_tx(op1, subsidy, subsidy - 1000)
	testing.expect_value(t, mempool_add(mp, &child), Mempool_Error.None)
	child_id := wire.tx_id(&child)
	mp.spent_outpoints[wire.Outpoint{hash = parent_id, index = 0}] = child_id

	// Unrelated tx stays.
	op2 := wire.Outpoint{hash = _get_coinbase_txid(2), index = 0}
	other := _make_spend_tx(op2, subsidy, subsidy - 1000)
	testing.expect_value(t, mempool_add(mp, &other), Mempool_Error.None)
	testing.expect_value(t, mempool_count(mp), 3)

	// A block confirms a DIFFERENT spend of coinbase 0.
	rival := _make_spend_tx(op0, subsidy, subsidy - 5000)
	block_txs := make([]wire.Tx, 2, context.temp_allocator)
	block_txs[0] = _make_test_coinbase(103)
	block_txs[1] = rival
	block := wire.Block{txs = block_txs}
	mempool_remove_for_block(mp, &block)

	_, parent_left := mempool_get(mp, parent_id)
	_, child_left := mempool_get(mp, child_id)
	testing.expect(t, !parent_left, "conflicting tx must be removed")
	testing.expect(t, !child_left, "its descendant must be removed with it")
	testing.expect_value(t, mempool_count(mp), 1)
	delete_key(&mp.spent_outpoints, wire.Outpoint{hash = parent_id, index = 0})
}

// The mempool sequence starts at 1 and advances on every add and removal.
// Adds and non-block removals are reported with the value they consumed;
// a removal caused by a block advances the sequence silently (Core's rules —
// subscribers such as the CUSF enforcer check these numbers for gaps).
_Seq_Event :: struct {
	txid:  Hash256,
	added: bool,
	seq:   u64,
}

@(test)
test_mempool_sequence_and_events :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "mp_sequence", 102)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	events := make([dynamic]_Seq_Event, 0, 8, context.temp_allocator)
	mp.tx_event_user = &events
	mp.tx_event = proc(user: rawptr, entry: ^Mempool_Entry, added: bool, seq: u64) {
		ev := cast(^[dynamic]_Seq_Event)user
		append(ev, _Seq_Event{entry.txid, added, seq})
	}
	testing.expect_value(t, mp.sequence, u64(1))

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	op0 := wire.Outpoint{hash = _get_coinbase_txid(0), index = 0}
	op1 := wire.Outpoint{hash = _get_coinbase_txid(1), index = 0}

	// Add tx1 (seq 1), replace it with tx2 (R = 2, A = 3).
	tx1 := _make_spend_tx(op0, subsidy, subsidy - 1000)
	tx2 := _make_spend_tx(op0, subsidy, subsidy - 5000)
	testing.expect_value(t, mempool_add(mp, &tx1), Mempool_Error.None)
	testing.expect_value(t, mempool_add(mp, &tx2), Mempool_Error.None)
	testing.expect_value(t, len(events), 3)
	testing.expect_value(t, events[0], _Seq_Event{wire.tx_id(&tx1), true, 1})
	testing.expect_value(t, events[1], _Seq_Event{wire.tx_id(&tx1), false, 2})
	testing.expect_value(t, events[2], _Seq_Event{wire.tx_id(&tx2), true, 3})
	testing.expect_value(t, mp.sequence, u64(4))

	// tx3 (seq 4) is then confirmed: sequence advances, nothing reported.
	tx3 := _make_spend_tx(op1, subsidy, subsidy - 2000)
	testing.expect_value(t, mempool_add(mp, &tx3), Mempool_Error.None)
	mempool_remove(mp, wire.tx_id(&tx3), for_block = true)
	testing.expect_value(t, len(events), 4)
	testing.expect_value(t, mp.sequence, u64(6))

	// A block spending tx2's input with a different transaction: tx2 is a
	// conflict and is reported removed (seq 6).
	other := _make_spend_tx(op0, subsidy, subsidy - 9000)
	block: wire.Block
	block.txs = make([]wire.Tx, 2, context.temp_allocator)
	block.txs[1] = other
	mempool_on_block_event(mp, &block, true)
	testing.expect_value(t, len(events), 5)
	testing.expect_value(t, events[4], _Seq_Event{wire.tx_id(&tx2), false, 6})
	testing.expect_value(t, mempool_count(mp), 0)

	// A block carrying a mempool transaction itself confirms it: gone, and
	// nothing reported.
	testing.expect_value(t, mempool_add(mp, &tx3), Mempool_Error.None)
	block.txs[1] = tx3
	mempool_on_block_event(mp, &block, true)
	testing.expect_value(t, mempool_count(mp), 0)
	testing.expect_value(t, len(events), 6) // only tx3's add
}

// A reorg keeps the mempool in step with the chain, like Core: a disconnected
// block's transactions come back (unless the mempool now holds a conflict),
// a reconnected block confirms them again, and anything the new chain made
// unspendable — a vanished coin, a coinbase no longer mature — is removed.
@(test)
test_mempool_follows_reorg :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "mp_reorg", 103)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}
	cs.block_event_user = mp
	cs.block_event = proc(user: rawptr, hash: Hash256, block: ^wire.Block, connected: bool) {
		mempool_on_block_event(cast(^Mempool)user, block, connected)
	}
	events := make([dynamic]_Seq_Event, 0, 16, context.temp_allocator)
	mp.tx_event_user = &events
	mp.tx_event = proc(user: rawptr, entry: ^Mempool_Entry, added: bool, seq: u64) {
		append(cast(^[dynamic]_Seq_Event)user, _Seq_Event{entry.txid, added, seq})
	}

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	op0 := wire.Outpoint{hash = _get_coinbase_txid(0), index = 0}

	// tx1 is mined: the block event takes it out of the mempool, silently.
	tx1 := _make_spend_tx(op0, subsidy, subsidy - 1000)
	tx1_id := wire.tx_id(&tx1)
	testing.expect_value(t, mempool_add(mp, &tx1), Mempool_Error.None)
	mined := []chain.Mine_Tx{{tx = tx1, txid = tx1_id, wtxid = wire.tx_witness_id(&tx1)}}
	block_hash, merr := chain.mine_block(cs, mined, 1000, []byte{0x51}, 1_000_000)
	testing.expect_value(t, merr, chain.Chain_Error.None)
	testing.expect_value(t, mempool_count(mp), 0)
	testing.expect_value(t, len(events), 1)

	// The block is disconnected: tx1 returns once the chain has settled.
	entry := cs.block_index.entries[block_hash]
	testing.expect_value(t, chain.invalidate_block(cs, entry), chain.Chain_Error.None)
	testing.expect_value(t, mempool_count(mp), 0)
	mempool_update_tip(mp)
	testing.expect(t, mempool_has(mp, tx1_id), "disconnected transaction returned to the mempool")
	testing.expect_value(t, len(events), 2)
	testing.expect(t, events[1].added && events[1].txid == tx1_id, "reported as added")

	// Reconnected: confirmed again, nothing reported.
	testing.expect_value(t, chain.reconsider_block(cs, entry), chain.Chain_Error.None)
	mempool_update_tip(mp)
	testing.expect_value(t, mempool_count(mp), 0)
	testing.expect_value(t, len(events), 2)

	// Disconnected again, but a conflicting spend reached the mempool first:
	// tx1 does not displace it (lower fee).
	testing.expect_value(t, chain.invalidate_block(cs, entry), chain.Chain_Error.None)
	rival := _make_spend_tx(op0, subsidy, subsidy - 50_000)
	testing.expect_value(t, mempool_add(mp, &rival), Mempool_Error.None)
	mempool_update_tip(mp)
	testing.expect(t, !mempool_has(mp, tx1_id), "conflicting transaction not returned")
	testing.expect(t, mempool_has(mp, wire.tx_id(&rival)), "the mempool's own spend stays")

	// A deep rollback to block 1: the rival's coinbase (block 0) is no longer
	// mature and tx_b's coin (block 2's coinbase) no longer exists.
	op2 := wire.Outpoint{hash = _get_coinbase_txid(2), index = 0}
	tx_b := _make_spend_tx(op2, subsidy, subsidy - 2000)
	testing.expect_value(t, mempool_add(mp, &tx_b), Mempool_Error.None)
	testing.expect_value(t, mempool_count(mp), 2)
	before := len(events)
	block2 := cs.block_index.entries[cs.active_chain[2]]
	testing.expect_value(t, chain.invalidate_block(cs, block2), chain.Chain_Error.None)
	mempool_update_tip(mp)
	testing.expect_value(t, chain.chain_height(cs), 1)
	testing.expect_value(t, mempool_count(mp), 0)
	testing.expect_value(t, len(events) - before, 2)
	testing.expect(t, !events[before].added && !events[before + 1].added, "both reported removed")
}

// --- 2026-12-30: Core policy parity ---

// A transaction paying `n_out` bare OP_TRUE outputs (spendable with an empty
// scriptSig; the test mempool accepts non-standard transactions).
_make_true_tx :: proc(prevs: []wire.Outpoint, in_value: i64, fee: i64, n_out: int, seq: u32 = 0xffffffff) -> wire.Tx {
	inputs := make([]wire.Tx_In, len(prevs), context.temp_allocator)
	for p, i in prevs {
		inputs[i] = wire.Tx_In{previous_output = p, sequence = seq}
	}
	outputs := make([]wire.Tx_Out, n_out, context.temp_allocator)
	each := (in_value - fee) / i64(n_out)
	for i in 0 ..< n_out {
		spk := make([]byte, 1, context.temp_allocator)
		spk[0] = 0x51
		outputs[i] = wire.Tx_Out{value = each, script_pubkey = spk}
	}
	return wire.Tx{version = 2, inputs = inputs, outputs = outputs}
}

@(test)
test_descendant_limit_includes_the_ancestor :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "desc_incl", 101)
	defer {
		mempool_destroy(mp); free(mp)
		chain.chain_state_destroy(cs); free(cs)
		free(params); _remove_test_dir(dir)
	}
	mp.config.limit_descendant_count = 3
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	tx0 := _make_true_tx({{hash = _get_coinbase_txid(0), index = 0}}, subsidy, 10_000, 2)
	testing.expect_value(t, mempool_add(mp, &tx0), Mempool_Error.None)
	id0 := wire.tx_id(&tx0)
	half := (subsidy - 10_000) / 2

	a := _make_true_tx({{hash = id0, index = 0}}, half, 10_000, 1)
	testing.expect_value(t, mempool_add(mp, &a), Mempool_Error.None)
	b := _make_true_tx({{hash = id0, index = 1}}, half, 10_000, 1)
	// tx0 + a + b = 3: exactly at the limit.
	testing.expect_value(t, mempool_add(mp, &b), Mempool_Error.None)

	// A fourth member of tx0's family. The old check left tx0 itself out of
	// the count and let this through.
	c := _make_true_tx({{hash = wire.tx_id(&a), index = 0}}, half - 10_000, 10_000, 1)
	testing.expect_value(t, mempool_add(mp, &c), Mempool_Error.Chain_Limit_Exceeded)
}

@(test)
test_rbf_replacement_may_not_spend_what_it_evicts :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "rbf_selfspend", 102)
	defer {
		mempool_destroy(mp); free(mp)
		chain.chain_state_destroy(cs); free(cs)
		free(params); _remove_test_dir(dir)
	}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	cb0 := wire.Outpoint{hash = _get_coinbase_txid(0), index = 0}

	// A spends the coinbase; P spends A; B spends P.
	a := _make_true_tx({cb0}, subsidy, 1000, 1)
	testing.expect_value(t, mempool_add(mp, &a), Mempool_Error.None)
	p := _make_true_tx({{hash = wire.tx_id(&a), index = 0}}, subsidy - 1000, 1000, 1)
	testing.expect_value(t, mempool_add(mp, &p), Mempool_Error.None)
	p_out := wire.Outpoint{hash = wire.tx_id(&p), index = 0}
	b := _make_true_tx({p_out}, subsidy - 2000, 1000, 1)
	testing.expect_value(t, mempool_add(mp, &b), Mempool_Error.None)

	// The replacement conflicts with A (same coinbase) and with B (same P
	// output) — but P is a descendant of A, so evicting A removes the very
	// output the replacement spends.
	r := _make_true_tx({cb0, p_out}, 2 * subsidy - 2000, 1_000_000, 1)
	testing.expect_value(t, mempool_add(mp, &r), Mempool_Error.RBF_Spends_Conflict)
	testing.expect_value(t, mempool_count(mp), 3)
}

@(test)
test_rbf_needs_higher_feerate_than_direct_conflicts :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "rbf_rate", 101)
	defer {
		mempool_destroy(mp); free(mp)
		chain.chain_state_destroy(cs); free(cs)
		free(params); _remove_test_dir(dir)
	}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	cb0 := wire.Outpoint{hash = _get_coinbase_txid(0), index = 0}

	small := _make_true_tx({cb0}, subsidy, 10_000, 1)
	testing.expect_value(t, mempool_add(mp, &small), Mempool_Error.None)

	// Twice the fee, but spread over 40 outputs: a lower feerate.
	big := _make_true_tx({cb0}, subsidy, 20_000, 40)
	testing.expect_value(t, mempool_add(mp, &big), Mempool_Error.RBF_Insufficient_Fee)

	// Same size as the original with a higher fee replaces it.
	better := _make_true_tx({cb0}, subsidy, 20_000, 1)
	testing.expect_value(t, mempool_add(mp, &better), Mempool_Error.None)
	testing.expect_value(t, mempool_count(mp), 1)
}

@(test)
test_entry_sigops_weight_and_memory :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "entry_acct", 101)
	defer {
		mempool_destroy(mp); free(mp)
		chain.chain_state_destroy(cs); free(cs)
		free(params); _remove_test_dir(dir)
	}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// One output whose script is ten OP_CHECKSIGs: 10 legacy sigops = cost 40.
	tx := _make_true_tx({{hash = _get_coinbase_txid(0), index = 0}}, subsidy, 50_000, 1)
	spk := make([]byte, 10, context.temp_allocator)
	for i in 0 ..< 10 { spk[i] = 0xac }
	tx.outputs[0].script_pubkey = spk
	testing.expect_value(t, mempool_add(mp, &tx), Mempool_Error.None)

	e, found := mempool_get(mp, wire.tx_id(&tx))
	testing.expect(t, found, "entry")
	if !found { return }
	testing.expect_value(t, e.sigop_cost, 40)
	testing.expect_value(t, e.weight, consensus.get_tx_weight(&tx))
	testing.expect(t, e.weight < 800, "the real weight is small")
	// Core charges 20 vbytes per sigop: max(weight, 40*20) / 4.
	testing.expect_value(t, e.vsize, 200)
	testing.expect(t, e.mem_usage > e.weight / 4, "memory use exceeds the serialized size")
	testing.expect_value(t, mp.mem_usage, e.mem_usage)

	mempool_remove(mp, wire.tx_id(&tx))
	testing.expect_value(t, mp.mem_usage, 0)
	testing.expect_value(t, mp.usage, 0)
}

@(test)
test_policy_matches_core_standardness :: proc(t: ^testing.T) {
	p2pkh := make([]byte, 25, context.temp_allocator)
	p2pkh[0] = 0x76; p2pkh[1] = 0xa9; p2pkh[2] = 0x14; p2pkh[23] = 0x88; p2pkh[24] = 0xac

	base :: proc(spk: []byte, script_sig: []byte = nil) -> wire.Tx {
		inputs := make([]wire.Tx_In, 1, context.temp_allocator)
		inputs[0] = wire.Tx_In{previous_output = {index = 0}, script_sig = script_sig, sequence = 0xffffffff}
		inputs[0].previous_output.hash[0] = 1
		outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
		outputs[0] = wire.Tx_Out{value = 100_000, script_pubkey = spk}
		return wire.Tx{version = 2, inputs = inputs, outputs = outputs}
	}

	// --- outputs / whole tx ---
	ok_tx := base(p2pkh)
	testing.expect_value(t, check_tx_policy(&ok_tx), Mempool_Error.None)

	// 4+1+41+1+(8+1+4)+4 = 64 bytes without witness: one short of the minimum.
	tiny := base([]byte{0x51, 0x02, 0x4e, 0x73})
	testing.expect_value(t, check_tx_policy(&tiny), Mempool_Error.Non_Standard)

	big_sig := make([]byte, 1651, context.temp_allocator) // 1651 OP_0s: push-only but too long
	long_sig := base(p2pkh, big_sig)
	testing.expect_value(t, check_tx_policy(&long_sig), Mempool_Error.Non_Standard)

	multisig :: proc(m, n: int) -> []byte {
		s := make([dynamic]byte, context.temp_allocator)
		append(&s, u8(0x50 + m))
		for _ in 0 ..< n {
			append(&s, 33, 0x02)
			for _ in 0 ..< 32 { append(&s, 0x11) }
		}
		append(&s, u8(0x50 + n), 0xae)
		return s[:]
	}
	ms3 := base(multisig(1, 3))
	testing.expect_value(t, check_tx_policy(&ms3), Mempool_Error.None)
	ms4 := base(multisig(1, 4))
	testing.expect_value(t, check_tx_policy(&ms4), Mempool_Error.Non_Standard)
	no_bare := mempool_config_default()
	no_bare.permit_bare_multisig = false
	testing.expect_value(t, check_tx_policy(&ms3, &no_bare), Mempool_Error.Non_Standard)
	m, n, is_ms := script.match_bare_multisig(multisig(2, 3))
	testing.expect(t, is_ms && m == 2 && n == 3, "match_bare_multisig 2-of-3")
	_, _, bad_ms := script.match_bare_multisig(multisig(4, 3))
	testing.expect(t, !bad_ms, "m > n is not multisig")

	// --- inputs ---
	spend := base(p2pkh)
	inputs_ok :: proc(tx: ^wire.Tx, spk: []byte) -> bool {
		spent := []wire.Tx_Out{{value = 200_000, script_pubkey = spk}}
		return check_inputs_standard(tx, spent)
	}
	testing.expect(t, inputs_ok(&spend, p2pkh), "P2PKH input")
	testing.expect(t, !inputs_ok(&spend, []byte{0x51}), "bare OP_TRUE input is non-standard")
	testing.expect(t, inputs_ok(&spend, multisig(1, 4)), "bare multisig is a known type to spend")
	testing.expect(t, inputs_ok(&spend, []byte{0x51, 0x02, 0x4e, 0x73}), "pay-to-anchor")
	testing.expect(t, !inputs_ok(&spend, []byte{0x52, 0x02, 0x4e, 0x73}), "unknown witness version")

	p2sh := make([]byte, 23, context.temp_allocator)
	p2sh[0] = 0xa9; p2sh[1] = 0x14; p2sh[22] = 0x87
	redeem_spend :: proc(sigops: int) -> wire.Tx {
		sig := make([dynamic]byte, context.temp_allocator)
		append(&sig, u8(sigops))
		for _ in 0 ..< sigops { append(&sig, 0xac) }
		p := make([]byte, 25, context.temp_allocator)
		p[0] = 0x76; p[1] = 0xa9; p[2] = 0x14; p[23] = 0x88; p[24] = 0xac
		inputs := make([]wire.Tx_In, 1, context.temp_allocator)
		inputs[0] = wire.Tx_In{script_sig = sig[:], sequence = 0xffffffff}
		outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
		outputs[0] = wire.Tx_Out{value = 1, script_pubkey = p}
		return wire.Tx{version = 2, inputs = inputs, outputs = outputs}
	}
	r15 := redeem_spend(15)
	testing.expect(t, inputs_ok(&r15, p2sh), "15 sigops in a redeem script")
	r16 := redeem_spend(16)
	testing.expect(t, !inputs_ok(&r16, p2sh), "16 sigops in a redeem script")
	testing.expect(t, !inputs_ok(&spend, p2sh), "P2SH spend with an empty scriptSig")

	// --- witnesses ---
	wit_ok :: proc(spk: []byte, items: [][]byte) -> bool {
		inputs := make([]wire.Tx_In, 1, context.temp_allocator)
		inputs[0] = wire.Tx_In{sequence = 0xffffffff}
		outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
		wit := make([][][]byte, 1, context.temp_allocator)
		wit[0] = items
		tx := wire.Tx{version = 2, inputs = inputs, outputs = outputs, witness = wit}
		spent := []wire.Tx_Out{{value = 1, script_pubkey = spk}}
		return check_witness_standard(&tx, spent)
	}
	blob :: proc(n: int, first: u8 = 0) -> []byte {
		b := make([]byte, n, context.temp_allocator)
		if n > 0 { b[0] = first }
		return b
	}
	p2wsh := blob(34); p2wsh[1] = 0x20
	p2tr := blob(34, 0x51); p2tr[1] = 0x20

	testing.expect(t, wit_ok(p2pkh, nil), "no witness is fine")
	testing.expect(t, !wit_ok(p2pkh, {blob(1)}), "witness on a non-witness output")
	testing.expect(t, !wit_ok([]byte{0x51, 0x02, 0x4e, 0x73}, {blob(1)}), "witness on pay-to-anchor")
	testing.expect(t, wit_ok(p2wsh, {blob(80), blob(3600)}), "P2WSH at the limits")
	testing.expect(t, !wit_ok(p2wsh, {blob(81), blob(10)}), "P2WSH stack item over 80 bytes")
	testing.expect(t, !wit_ok(p2wsh, {blob(1), blob(3601)}), "P2WSH script over 3600 bytes")
	many := make([][]byte, 102, context.temp_allocator)
	for i in 0 ..< 102 { many[i] = blob(1) }
	testing.expect(t, !wit_ok(p2wsh, many), "P2WSH with 101 stack items")
	testing.expect(t, wit_ok(p2tr, {blob(64)}), "taproot key path")
	testing.expect(t, !wit_ok(p2tr, {blob(64), blob(5, 0x50)}), "taproot annex")
	testing.expect(t, wit_ok(p2tr, {blob(80), blob(10), blob(33, 0xc0)}), "tapscript item at 80 bytes")
	testing.expect(t, !wit_ok(p2tr, {blob(81), blob(10), blob(33, 0xc0)}), "tapscript item over 80 bytes")
	testing.expect(t, wit_ok(p2tr, {blob(81), blob(10), blob(33, 0xc2)}), "other leaf versions are not limited")
}

// eCash: a 4-byte OP_DRIVECHAIN script is a standard output and a standard
// thing to spend (the eCash node's TxoutType::DRIVECHAIN). Nowhere else.
@(test)
test_ecash_drivechain_output_is_standard_only_on_ecash :: proc(t: ^testing.T) {
	spk := []byte{0xb7, 0x01, 0x00, 0x51}
	testing.expect(t, is_ecash_drivechain_script(spk))
	testing.expect(t, !is_ecash_drivechain_script([]byte{0xb7, 0x01, 0x00}))
	testing.expect(t, !is_ecash_drivechain_script([]byte{0xb4, 0x01, 0x00, 0x51}))

	tx := _make_spend_tx(wire.Outpoint{index = 0}, 100_000, 90_000)
	tx.inputs[0].previous_output.hash[0] = 1
	// A second, ordinary output keeps the transaction above the minimum size.
	outs := make([]wire.Tx_Out, 2, context.temp_allocator)
	outs[0] = wire.Tx_Out{value = 50_000, script_pubkey = spk}
	outs[1] = tx.outputs[0]
	tx.outputs = outs

	bitcoin := mempool_config_default()
	testing.expect_value(t, check_tx_policy(&tx, &bitcoin), Mempool_Error.Non_Standard)
	ecash := mempool_config_default()
	ecash.ecash_drivechain = true
	testing.expect_value(t, check_tx_policy(&tx, &ecash), Mempool_Error.None)

	// Dust still applies to it.
	outs[0].value = 100
	testing.expect_value(t, check_tx_policy(&tx, &ecash), Mempool_Error.Non_Standard)

	// Spending one.
	spent := []wire.Tx_Out{{value = 50_000, script_pubkey = spk}}
	testing.expect(t, !check_inputs_standard(&tx, spent))
	testing.expect(t, check_inputs_standard(&tx, spent, true))
}

// Where tests put their scratch directories.
_tmp_dir :: proc() -> string {
	when ODIN_OS == .Windows {
		dir, _ := os.temp_directory(context.temp_allocator)
		return dir
	} else {
		return "/tmp"
	}
}
