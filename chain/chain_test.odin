package chain

import "../consensus"
import crypto "../crypto"
import "../drivechain"
import "../storage"
import "../wire"
import "core:fmt"
import "core:encoding/json"
import "core:slice"
import "core:strings"
import "core:math/rand"
import "core:os"
import "core:log"
import "core:time"
import "core:testing"

import "core:mem"

// --- Test helpers ---

make_test_dir :: proc(name: string) -> string {
	rng := rand.uint64()
	path := fmt.tprintf("%s/forseti_chain_%s_%x", _tmp_dir(), name, rng)
	os.make_directory(path)
	return path
}

remove_test_dir :: proc(dir: string) {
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

// Build a regtest block at a given height with prev_hash linkage.
make_chain_block :: proc(height: int, prev_hash: Hash256, params: ^consensus.Chain_Params, t_off: u32 = 0, cb_value: i64 = -1) -> wire.Block {
	// Pay the real subsidy — regtest halves every 150 blocks, and long test
	// chains (e.g. pruning needs 288+) hit Bad_Coinbase_Value otherwise.
	// t_off perturbs the timestamp so competing fork branches at the same
	// height produce distinct blocks; cb_value >= 0 overrides the coinbase
	// amount (for invalid-branch tests).
	value := cb_value >= 0 ? cb_value : consensus.get_block_subsidy(height, params)
	cb := consensus.make_coinbase(height, value = value, extra_nonce = t_off)
	txs := make([]wire.Tx, 1, context.temp_allocator)
	txs[0] = cb

	tx_id := wire.tx_id(&cb)
	merkle := crypto.merkle_root([]crypto.Hash256{tx_id})

	block := wire.Block {
		header = wire.Block_Header {
			version     = 0x20000000,
			prev_hash   = prev_hash,
			merkle_root = merkle,
			timestamp   = u32(1231006505 + height) + t_off,
			bits        = params.pow_limit_bits,
		},
		txs = txs,
	}

	consensus.mine_block(&block, params)
	return block
}

// --- Tests ---

@(test)
test_connect_chain :: proc(t: ^testing.T) {
	dir := make_test_dir("connect_chain")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Build and connect 10 blocks
	NUM_BLOCKS :: 10
	prev_hash := HASH_ZERO

	for i in 0 ..< NUM_BLOCKS {
		block := make_chain_block(i, prev_hash, &params)
		aerr := accept_block(&cs, &block)
		testing.expect(t, aerr == .None, fmt.tprintf("accept block %d: %v", i, aerr))
		prev_hash = wire.block_header_hash(&block.header)
	}

	// Verify height and tip
	tip_hash, tip_height := chain_tip(&cs)
	testing.expect_value(t, tip_height, NUM_BLOCKS - 1)
	testing.expect(t, tip_hash == prev_hash, "tip hash should match last block")
	testing.expect_value(t, chain_height(&cs), NUM_BLOCKS - 1)

	// Verify coinbase UTXOs exist for each block
	for i in 0 ..< NUM_BLOCKS {
		block := make_chain_block(i, HASH_ZERO, &params) // reconstruct to get txid
		cb := block.txs[0]
		txid := wire.tx_id(&cb)
		op := wire.Outpoint{hash = txid, index = 0}
		coin, found := coins_cache_get(&cs.coins, op)
		testing.expect(t, found, fmt.tprintf("coinbase UTXO at height %d should exist", i))
		if found {
			testing.expect_value(t, coin.height, u32(i))
			testing.expect(t, coin.is_coinbase, "should be coinbase")
			testing.expect_value(t, coin.amount, consensus.get_block_subsidy(i, &params))
		}
	}
}

@(test)
test_bad_coinbase_value :: proc(t: ^testing.T) {
	dir := make_test_dir("bad_cb_value")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Create block 0 with inflated coinbase
	cb := consensus.make_coinbase(0)
	cb.outputs[0].value = 100 * consensus.COIN // 100 BTC instead of 50

	txs := make([]wire.Tx, 1, context.temp_allocator)
	txs[0] = cb
	tx_id := wire.tx_id(&cb)
	merkle := crypto.merkle_root([]crypto.Hash256{tx_id})

	block := wire.Block {
		header = wire.Block_Header {
			version     = 0x20000000,
			prev_hash   = HASH_ZERO,
			merkle_root = merkle,
			timestamp   = 1231006505,
			bits        = params.pow_limit_bits,
		},
		txs = txs,
	}
	consensus.mine_block(&block, &params)

	aerr := accept_block(&cs, &block)
	testing.expect_value(t, aerr, Chain_Error.Bad_Coinbase_Value)
}

@(test)
test_inputs_unavailable :: proc(t: ^testing.T) {
	dir := make_test_dir("inputs_unavail")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Accept genesis block
	block0 := make_chain_block(0, HASH_ZERO, &params)
	accept_block(&cs, &block0)
	prev_hash := wire.block_header_hash(&block0.header)

	// Create block 1 with a tx spending a nonexistent UTXO
	cb := consensus.make_coinbase(1)

	// Fake tx spending nonexistent output
	fake_hash: Hash256
	fake_hash[0] = 0xFF
	fake_inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	fake_inputs[0] = wire.Tx_In {
		previous_output = wire.Outpoint{hash = fake_hash, index = 0},
		script_sig      = make([]byte, 0, context.temp_allocator),
		sequence        = 0xffffffff,
	}
	fake_outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	fake_outputs[0] = wire.Tx_Out{value = 1000, script_pubkey = make([]byte, 0, context.temp_allocator)}
	fake_tx := wire.Tx{version = 1, inputs = fake_inputs, outputs = fake_outputs, locktime = 0}

	txs := make([]wire.Tx, 2, context.temp_allocator)
	txs[0] = cb
	txs[1] = fake_tx

	tx_ids := make([]crypto.Hash256, 2, context.temp_allocator)
	tx_ids[0] = wire.tx_id(&cb)
	tx_ids[1] = wire.tx_id(&fake_tx)
	merkle := crypto.merkle_root(tx_ids)

	block := wire.Block {
		header = wire.Block_Header {
			version     = 0x20000000,
			prev_hash   = prev_hash,
			merkle_root = merkle,
			timestamp   = u32(1231006506),
			bits        = params.pow_limit_bits,
		},
		txs = txs,
	}
	consensus.mine_block(&block, &params)

	aerr := accept_block(&cs, &block)
	testing.expect_value(t, aerr, Chain_Error.Inputs_Unavailable)
}

@(test)
test_coinbase_maturity :: proc(t: ^testing.T) {
	dir := make_test_dir("cb_maturity")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Build block 0
	block0 := make_chain_block(0, HASH_ZERO, &params)
	accept_block(&cs, &block0)

	// Get coinbase txid from block 0
	cb0 := block0.txs[0]
	cb0_txid := wire.tx_id(&cb0)

	prev_hash := wire.block_header_hash(&block0.header)

	// Try to spend coinbase at block 1 (only 1 confirmation, need 100)
	cb1 := consensus.make_coinbase(1)

	spend_inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	spend_inputs[0] = wire.Tx_In {
		previous_output = wire.Outpoint{hash = cb0_txid, index = 0},
		script_sig      = make([]byte, 0, context.temp_allocator),
		sequence        = 0xffffffff,
	}
	spend_outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	spend_outputs[0] = wire.Tx_Out{value = 50 * consensus.COIN, script_pubkey = make([]byte, 0, context.temp_allocator)}
	spend_tx := wire.Tx{version = 1, inputs = spend_inputs, outputs = spend_outputs, locktime = 0}

	txs := make([]wire.Tx, 2, context.temp_allocator)
	txs[0] = cb1
	txs[1] = spend_tx

	tx_ids := make([]crypto.Hash256, 2, context.temp_allocator)
	tx_ids[0] = wire.tx_id(&cb1)
	tx_ids[1] = wire.tx_id(&spend_tx)
	merkle := crypto.merkle_root(tx_ids)

	block1 := wire.Block {
		header = wire.Block_Header {
			version     = 0x20000000,
			prev_hash   = prev_hash,
			merkle_root = merkle,
			timestamp   = u32(1231006506),
			bits        = params.pow_limit_bits,
		},
		txs = txs,
	}
	consensus.mine_block(&block1, &params)

	aerr := accept_block(&cs, &block1)
	testing.expect_value(t, aerr, Chain_Error.Coinbase_Not_Mature)
}

@(test)
test_disconnect_block :: proc(t: ^testing.T) {
	dir := make_test_dir("disconnect")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Build 5 blocks
	NUM_BLOCKS :: 5
	blocks: [NUM_BLOCKS]wire.Block
	prev_hash := HASH_ZERO

	for i in 0 ..< NUM_BLOCKS {
		blocks[i] = make_chain_block(i, prev_hash, &params)
		aerr := accept_block(&cs, &blocks[i])
		testing.expect(t, aerr == .None, fmt.tprintf("accept block %d: %v", i, aerr))
		prev_hash = wire.block_header_hash(&blocks[i].header)
	}

	testing.expect_value(t, chain_height(&cs), NUM_BLOCKS - 1)

	// Disconnect the last block
	last_hash := wire.block_header_hash(&blocks[NUM_BLOCKS - 1].header)
	last_entry, found := cs.block_index.entries[last_hash]
	testing.expect(t, found, "last block entry should exist")

	derr := disconnect_block(&cs, &blocks[NUM_BLOCKS - 1], last_entry)
	testing.expect_value(t, derr, Chain_Error.None)

	// Height should be one less
	testing.expect_value(t, chain_height(&cs), NUM_BLOCKS - 2)

	// Last block's coinbase UTXO should be gone
	last_cb := blocks[NUM_BLOCKS - 1].txs[0]
	last_cb_txid := wire.tx_id(&last_cb)
	_, utxo_found := coins_cache_get(&cs.coins, wire.Outpoint{hash = last_cb_txid, index = 0})
	testing.expect(t, !utxo_found, "disconnected block's UTXO should be gone")

	// Previous block's coinbase UTXO should still exist
	prev_cb := blocks[NUM_BLOCKS - 2].txs[0]
	prev_cb_txid := wire.tx_id(&prev_cb)
	_, prev_found := coins_cache_get(&cs.coins, wire.Outpoint{hash = prev_cb_txid, index = 0})
	testing.expect(t, prev_found, "previous block's UTXO should still exist")
}

@(test)
test_duplicate_tx :: proc(t: ^testing.T) {
	dir := make_test_dir("dup_tx")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Create block with two identical non-coinbase txs
	// Since we can't easily make identical coinbase txs, we'll test the
	// duplicate txid check with identical txid entries in the seen map
	cb := consensus.make_coinbase(0)

	// Two identical transactions (same inputs/outputs = same txid)
	dup_inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	dup_inputs[0] = wire.Tx_In {
		previous_output = wire.Outpoint{index = 0},
		script_sig      = []byte{0x01, 0x00},
		sequence        = 0xffffffff,
	}
	dup_outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	dup_outputs[0] = wire.Tx_Out{value = 0, script_pubkey = make([]byte, 0, context.temp_allocator)}

	tx1 := wire.Tx{version = 1, inputs = dup_inputs, outputs = dup_outputs, locktime = 0}
	tx2 := wire.Tx{version = 1, inputs = dup_inputs, outputs = dup_outputs, locktime = 0}

	txs := make([]wire.Tx, 3, context.temp_allocator)
	txs[0] = cb
	txs[1] = tx1
	txs[2] = tx2

	tx_ids := make([]crypto.Hash256, 3, context.temp_allocator)
	tx_ids[0] = wire.tx_id(&cb)
	tx_ids[1] = wire.tx_id(&tx1)
	tx_ids[2] = wire.tx_id(&tx2)
	merkle := crypto.merkle_root(tx_ids)

	block := wire.Block {
		header = wire.Block_Header {
			version     = 0x20000000,
			prev_hash   = HASH_ZERO,
			merkle_root = merkle,
			timestamp   = 1231006505,
			bits        = params.pow_limit_bits,
		},
		txs = txs,
	}
	consensus.mine_block(&block, &params)

	aerr := accept_block(&cs, &block)
	testing.expect_value(t, aerr, Chain_Error.Duplicate_Tx)
}

@(test)
test_chain_tip_tracking :: proc(t: ^testing.T) {
	dir := make_test_dir("tip_track")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Initially empty
	_, init_height := chain_tip(&cs)
	testing.expect_value(t, init_height, -1)

	// Add 3 blocks
	prev_hash := HASH_ZERO
	blocks: [3]wire.Block

	for i in 0 ..< 3 {
		blocks[i] = make_chain_block(i, prev_hash, &params)
		accept_block(&cs, &blocks[i])
		prev_hash = wire.block_header_hash(&blocks[i].header)

		tip_hash, tip_h := chain_tip(&cs)
		testing.expect_value(t, tip_h, i)
		testing.expect(t, tip_hash == prev_hash, fmt.tprintf("tip hash mismatch at height %d", i))
	}

	// Disconnect block 2
	hash2 := wire.block_header_hash(&blocks[2].header)
	entry2 := cs.block_index.entries[hash2]
	disconnect_block(&cs, &blocks[2], entry2)

	tip_hash, tip_h := chain_tip(&cs)
	testing.expect_value(t, tip_h, 1)
	expected_tip := wire.block_header_hash(&blocks[1].header)
	testing.expect(t, tip_hash == expected_tip, "tip should be block 1 after disconnect")
}

@(test)
test_accept_block_end_to_end :: proc(t: ^testing.T) {
	dir := make_test_dir("accept_e2e")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Build and accept a single block via accept_block
	block := make_chain_block(0, HASH_ZERO, &params)
	aerr := accept_block(&cs, &block)
	testing.expect_value(t, aerr, Chain_Error.None)

	// Verify it's in the block index
	hash := wire.block_header_hash(&block.header)
	entry, found := cs.block_index.entries[hash]
	testing.expect(t, found, "block should be in index")
	testing.expect_value(t, entry.height, 0)
	testing.expect(t, .Has_Data in entry.status, "should have data")
	testing.expect(t, .Valid_Header in entry.status, "should have valid header")
	testing.expect(t, .Valid_Transactions in entry.status, "should have valid txs")
	testing.expect(t, .Valid_Chain in entry.status, "should have valid chain")
	testing.expect(t, .Has_Undo in entry.status, "should have undo data")

	// Verify it can be read back from block DB
	loc := storage.Block_Location {
		file_num    = entry.file_num,
		data_offset = entry.data_offset,
		data_size   = entry.data_size,
	}
	read_block, rerr := storage.block_db_read(&cs.block_db, loc, context.temp_allocator)
	testing.expect_value(t, rerr, storage.Storage_Error.None)
	read_hash := wire.block_header_hash(&read_block.header)
	testing.expect(t, read_hash == hash, "read block hash should match")
}

// Test that accept_block_header rejects headers with wrong difficulty bits.
@(test)
test_bad_difficulty_rejected :: proc(t: ^testing.T) {
	dir := make_test_dir("bad_diff")
	defer remove_test_dir(dir)

	// Use regtest-like params but with difficulty retargeting enabled.
	params := consensus.REGTEST_PARAMS
	params.pow_no_retargeting = false

	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Accept genesis (height 0)
	block0 := make_chain_block(0, HASH_ZERO, &params)
	aerr := accept_block(&cs, &block0)
	testing.expect(t, aerr == .None, fmt.tprintf("accept block 0: %v", aerr))
	hash0 := wire.block_header_hash(&block0.header)

	// Build a block at height 1 with wrong bits. Use a slightly harder difficulty
	// (0x207ffffe) that's still within pow_limit but != expected (0x207fffff).
	// Mine it so the hash meets the declared (harder) target.
	block1 := make_chain_block(1, hash0, &params)
	block1.header.bits = 0x207ffffe
	consensus.mine_block(&block1, &params) // Re-mine with new bits

	_, herr := accept_block_header(&cs, &block1.header)
	testing.expect_value(t, herr, Chain_Error.Bad_Difficulty)
}

// Test the testnet 20-minute minimum difficulty rule.
@(test)
test_testnet_min_difficulty :: proc(t: ^testing.T) {
	dir := make_test_dir("min_diff")
	defer remove_test_dir(dir)

	// Use regtest-like params with min difficulty enabled (like testnet).
	params := consensus.REGTEST_PARAMS
	params.pow_no_retargeting = false
	params.allow_min_difficulty = true

	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Accept genesis (height 0)
	block0 := make_chain_block(0, HASH_ZERO, &params)
	aerr := accept_block(&cs, &block0)
	testing.expect(t, aerr == .None, fmt.tprintf("accept block 0: %v", aerr))
	hash0 := wire.block_header_hash(&block0.header)

	// Build block at height 1 with timestamp > prev + 20min.
	// This should accept pow_limit_bits via the 20-minute rule.
	base_time := u32(1231006505)
	delayed_time := base_time + params.target_spacing * 2 + 1 // >20 minutes after block 0

	block1 := make_chain_block(1, hash0, &params)
	block1.header.timestamp = delayed_time
	// block already has pow_limit_bits — re-mine with new timestamp
	consensus.mine_block(&block1, &params)

	aerr1 := accept_block(&cs, &block1)
	testing.expect(t, aerr1 == .None, fmt.tprintf("accept delayed block 1: %v", aerr1))
	hash1 := wire.block_header_hash(&block1.header)

	// Now build block 2 with normal timestamp (not delayed).
	// Should still accept pow_limit_bits because parent had pow_limit_bits
	// and the walk-back finds genesis which also has pow_limit_bits.
	normal_time := delayed_time + 60 // 1 minute later, not delayed
	block2 := make_chain_block(2, hash1, &params)
	block2.header.timestamp = normal_time
	consensus.mine_block(&block2, &params)

	aerr2 := accept_block(&cs, &block2)
	testing.expect(t, aerr2 == .None, fmt.tprintf("accept normal block 2: %v", aerr2))
}

// --- Coins cache unit tests ---

// Create a coins cache backed by a real UTXO DB for testing.
_make_test_coins_cache :: proc(dir: string, budget: int = 100 * 1024 * 1024) -> (Coins_Cache, ^storage.UTXO_DB, ^storage.LDB_Store) {
	os.make_directory(dir)
	store := new(storage.LDB_Store)
	store^ , _ = storage.ldb_open(dir)
	db := new(storage.UTXO_DB)
	db^ = storage.utxo_db_init(store)
	cc := coins_cache_init(db, budget)
	return cc, db, store
}

_cleanup_test_coins :: proc(cc: ^Coins_Cache, db: ^storage.UTXO_DB, store: ^storage.LDB_Store) {
	coins_cache_destroy(cc)
	storage.utxo_db_close(db)
	storage.ldb_close(store)
	free(db)
	free(store)
}

@(test)
test_coins_cache_add_get :: proc(t: ^testing.T) {
	dir := make_test_dir("coins_ag")
	defer remove_test_dir(dir)

	cc, db, store := _make_test_coins_cache(dir)
	defer _cleanup_test_coins(&cc, db, store)

	op := wire.Outpoint{index = 0}
	op.hash[0] = 0xAA

	script := []byte{0x76, 0xa9, 0x14} // P2PKH prefix
	coin := storage.UTXO_Coin{
		height      = 100,
		is_coinbase = true,
		amount      = 50 * consensus.COIN,
		script      = script,
	}

	// Add and retrieve
	coins_cache_add(&cc, op, coin)
	got, found := coins_cache_get(&cc, op)
	testing.expect(t, found, "added coin should be found")
	testing.expect_value(t, got.height, u32(100))
	testing.expect(t, got.is_coinbase, "should be coinbase")
	testing.expect_value(t, got.amount, i64(50 * consensus.COIN))
	testing.expect_value(t, len(got.script), 3)

	// Has check
	testing.expect(t, coins_cache_has(&cc, op), "should have the coin")

	// Non-existent coin
	op2 := wire.Outpoint{index = 1}
	op2.hash[0] = 0xBB
	_, not_found := coins_cache_get(&cc, op2)
	testing.expect(t, !not_found, "non-existent coin should not be found")
	testing.expect(t, !coins_cache_has(&cc, op2), "should not have non-existent coin")
}

@(test)
test_coins_cache_spend :: proc(t: ^testing.T) {
	dir := make_test_dir("coins_sp")
	defer remove_test_dir(dir)

	cc, db, store := _make_test_coins_cache(dir)
	defer _cleanup_test_coins(&cc, db, store)

	op := wire.Outpoint{index = 0}
	op.hash[0] = 0xCC

	coin := storage.UTXO_Coin{
		height      = 50,
		is_coinbase = false,
		amount      = 1000,
		script      = []byte{0x00, 0x14},
	}

	coins_cache_add(&cc, op, coin)

	// Spend it
	spent, ok := coins_cache_spend(&cc, op)
	testing.expect(t, ok, "spend should succeed")
	testing.expect_value(t, spent.amount, i64(1000))
	testing.expect_value(t, spent.height, u32(50))

	// After spending, it should not be found (Fresh coin is fully removed)
	_, found_after := coins_cache_get(&cc, op)
	testing.expect(t, !found_after, "spent Fresh coin should be gone")

	// Double-spend should fail
	_, ok2 := coins_cache_spend(&cc, op)
	testing.expect(t, !ok2, "double-spend should fail")
}

@(test)
test_coins_cache_restore :: proc(t: ^testing.T) {
	dir := make_test_dir("coins_rst")
	defer remove_test_dir(dir)

	cc, db, store := _make_test_coins_cache(dir)
	defer _cleanup_test_coins(&cc, db, store)

	op := wire.Outpoint{index = 0}
	op.hash[0] = 0xDD

	coin := storage.UTXO_Coin{
		height      = 75,
		is_coinbase = true,
		amount      = 25 * consensus.COIN,
		script      = []byte{0x51, 0x20}, // P2TR prefix
	}

	// Add, spend, then restore
	coins_cache_add(&cc, op, coin)
	coins_cache_spend(&cc, op)

	// After spend of Fresh coin, it's fully removed
	_, gone := coins_cache_get(&cc, op)
	testing.expect(t, !gone, "should be gone after spend")

	// Restore it
	coins_cache_restore(&cc, op, coin)
	got, found := coins_cache_get(&cc, op)
	testing.expect(t, found, "restored coin should be found")
	testing.expect_value(t, got.amount, i64(25 * consensus.COIN))
	testing.expect_value(t, got.height, u32(75))
}

@(test)
test_coins_cache_memory_tracking :: proc(t: ^testing.T) {
	dir := make_test_dir("coins_mem")
	defer remove_test_dir(dir)

	cc, db, store := _make_test_coins_cache(dir, 100) // very small budget (< CACHE_ENTRY_OVERHEAD)
	defer _cleanup_test_coins(&cc, db, store)

	testing.expect_value(t, cc.mem_usage, 0)

	op := wire.Outpoint{index = 0}
	coin := storage.UTXO_Coin{amount = 100, script = []byte{0x00}}
	coins_cache_add(&cc, op, coin)

	testing.expect(t, cc.mem_usage > 0, "mem_usage should increase after add")

	// With small budget, should_flush should trigger
	testing.expect(t, coins_cache_should_flush(&cc), "should flush with small budget")
}

// --- Block index unit tests ---

@(test)
test_block_index_add_and_get :: proc(t: ^testing.T) {
	idx := block_index_init()
	defer block_index_destroy(&idx)

	// Add genesis
	genesis_hdr := wire.Block_Header{
		version   = 1,
		timestamp = 1296688602,
		bits      = 0x207fffff,
		nonce     = 2,
	}
	entry := block_index_add(&idx, &genesis_hdr, 0, {.Valid_Header})
	testing.expect(t, entry != nil, "entry should not be nil")
	testing.expect_value(t, entry.height, 0)
	testing.expect(t, idx.genesis == entry, "should be genesis")

	// Add child
	child_hdr := wire.Block_Header{
		version   = 1,
		prev_hash = entry.hash,
		timestamp = 1296689202,
		bits      = 0x207fffff,
		nonce     = 3,
	}
	child := block_index_add(&idx, &child_hdr, 1, {.Valid_Header})
	testing.expect_value(t, child.height, 1)
	testing.expect(t, child.prev == entry, "child should point to genesis")

	// Best header tracking
	testing.expect(t, idx.best_header == child, "best header should be child")

	// Duplicate add returns existing
	dup := block_index_add(&idx, &genesis_hdr, 0, {.Valid_Header})
	testing.expect(t, dup == entry, "duplicate add should return existing entry")
}

@(test)
test_block_index_skip_list :: proc(t: ^testing.T) {
	idx := block_index_init()
	defer block_index_destroy(&idx)

	// Build a chain of 100 blocks
	prev_hash := HASH_ZERO
	entries: [101]^Block_Index_Entry

	for i in 0 ..= 100 {
		hdr := wire.Block_Header{
			version   = 1,
			prev_hash = prev_hash,
			timestamp = u32(1296688602 + i * 600),
			bits      = 0x207fffff,
			nonce     = u32(i + 1),
		}
		entries[i] = block_index_add(&idx, &hdr, i, {.Valid_Header})
		prev_hash = entries[i].hash
	}

	// Test O(log n) ancestor lookup
	tip := entries[100]

	// Get genesis (height 0)
	ancestor0 := block_index_get_ancestor(tip, 0)
	testing.expect(t, ancestor0 != nil, "should find genesis")
	testing.expect_value(t, ancestor0.height, 0)
	testing.expect(t, ancestor0 == entries[0], "should be the same genesis entry")

	// Get height 50
	ancestor50 := block_index_get_ancestor(tip, 50)
	testing.expect(t, ancestor50 != nil, "should find height 50")
	testing.expect_value(t, ancestor50.height, 50)
	testing.expect(t, ancestor50 == entries[50], "should be the same entry at 50")

	// Get self
	self := block_index_get_ancestor(tip, 100)
	testing.expect(t, self == tip, "should return self at own height")

	// Out of range
	nil_result := block_index_get_ancestor(tip, 101)
	testing.expect(t, nil_result == nil, "above height should return nil")

	neg_result := block_index_get_ancestor(tip, -1)
	testing.expect(t, neg_result == nil, "negative height should return nil")

	// Nil entry
	nil_entry := block_index_get_ancestor(nil, 0)
	testing.expect(t, nil_entry == nil, "nil entry should return nil")
}

@(test)
test_block_index_to_record :: proc(t: ^testing.T) {
	idx := block_index_init()
	defer block_index_destroy(&idx)

	hdr := wire.Block_Header{
		version   = 0x20000000,
		timestamp = 1296688602,
		bits      = 0x207fffff,
		nonce     = 42,
	}
	entry := block_index_add(&idx, &hdr, 5, {.Valid_Header, .Has_Data})
	entry.file_num = 3
	entry.data_offset = 12345
	entry.data_size = 256
	entry.num_tx = 10

	rec := block_index_to_record(entry)
	testing.expect_value(t, rec.height, i32(5))
	testing.expect_value(t, rec.version, i32(0x20000000))
	testing.expect_value(t, rec.nonce, u32(42))
	testing.expect_value(t, rec.file_num, u32(3))
	testing.expect_value(t, rec.data_offset, u32(12345))
	testing.expect_value(t, rec.data_size, u32(256))
	testing.expect_value(t, rec.num_tx, u32(10))
	testing.expect(t, .Valid_Header in rec.status, "should have Valid_Header")
	testing.expect(t, .Has_Data in rec.status, "should have Has_Data")
}

// --- Median time past tests ---

@(test)
test_get_median_time_past :: proc(t: ^testing.T) {
	// Build a chain of 15 entries with known timestamps
	idx := block_index_init()
	defer block_index_destroy(&idx)

	entries: [15]^Block_Index_Entry
	prev_hash := HASH_ZERO

	// Timestamps: 100, 200, 300, ..., 1500
	for i in 0 ..< 15 {
		hdr := wire.Block_Header{
			version   = 1,
			prev_hash = prev_hash,
			timestamp = u32((i + 1) * 100),
			bits      = 0x207fffff,
			nonce     = u32(i + 1),
		}
		entries[i] = block_index_add(&idx, &hdr, i, {.Valid_Header})
		prev_hash = entries[i].hash
	}

	// MTP of entry at height 0 (only 1 block): median of [100] = 100
	testing.expect_value(t, get_median_time_past(entries[0]), u32(100))

	// MTP of entry at height 4 (5 blocks: 100,200,300,400,500): median = 300
	testing.expect_value(t, get_median_time_past(entries[4]), u32(300))

	// MTP of entry at height 10 (11 blocks: 100..1100): sorted median = 600
	testing.expect_value(t, get_median_time_past(entries[10]), u32(600))

	// MTP of entry at height 14 (11 blocks: 500..1500): sorted median = 1000
	testing.expect_value(t, get_median_time_past(entries[14]), u32(1000))
}

// --- BIP 113: is_tx_final with MTP in connect_block ---

@(test)
test_bip113_non_final_tx_rejected :: proc(t: ^testing.T) {
	dir := make_test_dir("bip113")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Build 2 blocks to establish chain (regtest csv_height=0, so BIP113 is active)
	prev_hash := HASH_ZERO
	for i in 0 ..< 2 {
		block := make_chain_block(i, prev_hash, &params)
		aerr := accept_block(&cs, &block)
		testing.expect(t, aerr == .None, fmt.tprintf("accept block %d: %v", i, aerr))
		prev_hash = wire.block_header_hash(&block.header)
	}

	// Create block 2 with a transaction that has a time-based locktime in the future.
	// The block timestamp can be anything, but MTP of the parent determines finality
	// after BIP113 activation. Use a locktime well above any possible MTP.
	cb := consensus.make_coinbase(2)
	future_locktime := u32(2_000_000_000) // far future time-based locktime

	// Non-final tx: locktime in future, non-final sequence
	nonfinal_inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	nonfinal_inputs[0] = wire.Tx_In{
		previous_output = wire.Outpoint{index = 0},
		script_sig      = []byte{0x01, 0x01},
		sequence        = 0xFFFFFFFE, // non-final
	}
	nonfinal_inputs[0].previous_output.hash[0] = 0xAA
	nonfinal_outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	nonfinal_outputs[0] = wire.Tx_Out{value = 0, script_pubkey = make([]byte, 0, context.temp_allocator)}
	nonfinal_tx := wire.Tx{version = 1, inputs = nonfinal_inputs, outputs = nonfinal_outputs, locktime = future_locktime}

	txs := make([]wire.Tx, 2, context.temp_allocator)
	txs[0] = cb
	txs[1] = nonfinal_tx

	tx_ids := make([]crypto.Hash256, 2, context.temp_allocator)
	tx_ids[0] = wire.tx_id(&cb)
	tx_ids[1] = wire.tx_id(&nonfinal_tx)
	merkle := crypto.merkle_root(tx_ids)

	block := wire.Block{
		header = wire.Block_Header{
			version     = 0x20000000,
			prev_hash   = prev_hash,
			merkle_root = merkle,
			timestamp   = u32(1231006507),
			bits        = params.pow_limit_bits,
		},
		txs = txs,
	}
	consensus.mine_block(&block, &params)

	aerr := accept_block(&cs, &block)
	testing.expect_value(t, aerr, Chain_Error.Non_Final_Tx)
}

// --- Block subsidy test ---

@(test)
test_block_subsidy :: proc(t: ^testing.T) {
	params := consensus.REGTEST_PARAMS

	// First halving interval: 50 BTC
	testing.expect_value(t, consensus.get_block_subsidy(0, &params), i64(50 * consensus.COIN))
	testing.expect_value(t, consensus.get_block_subsidy(149, &params), i64(50 * consensus.COIN))

	// Regtest halves every 150 blocks
	testing.expect_value(t, consensus.get_block_subsidy(150, &params), i64(25 * consensus.COIN))
	testing.expect_value(t, consensus.get_block_subsidy(299, &params), i64(25 * consensus.COIN))
	testing.expect_value(t, consensus.get_block_subsidy(300, &params), i64(12_5000_0000))

	// Eventually goes to zero
	testing.expect_value(t, consensus.get_block_subsidy(150 * 64, &params), i64(0))
}

// --- BIP 158 block filter tests ---

@(test)
test_build_basic_filter :: proc(t: ^testing.T) {
	// Build a block with a coinbase tx that has a P2PKH output.
	cb_script := []byte{0x76, 0xa9, 0x14, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x88, 0xac}
	cb_inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	cb_inputs[0] = wire.Tx_In{
		previous_output = wire.Outpoint{hash = HASH_ZERO, index = 0xffffffff},
		script_sig = []byte{0x04, 0xff, 0xff},
		sequence = 0xffffffff,
	}
	cb_outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	cb_outputs[0] = wire.Tx_Out{value = 50_0000_0000, script_pubkey = cb_script}

	txs := make([]wire.Tx, 1, context.temp_allocator)
	txs[0] = wire.Tx{version = 1, inputs = cb_inputs, outputs = cb_outputs, locktime = 0}

	block := wire.Block{
		header = wire.Block_Header{version = 1, timestamp = 1000, bits = 0x207fffff, nonce = 1},
		txs = txs,
	}
	block_hash := wire.block_header_hash(&block.header)

	// No spent scripts for coinbase-only block.
	filter, filter_hash, n := build_basic_filter(&block, block_hash, nil, context.temp_allocator)
	testing.expect(t, len(filter) > 0, "filter should not be empty for block with P2PKH output")
	testing.expect(t, filter_hash != HASH_ZERO, "filter hash should not be zero")
	testing.expect_value(t, n, u64(1))

	// Verify the script matches the filter.
	matched := crypto.gcs_filter_match_any(block_hash, filter, [][]byte{cb_script})
	testing.expect(t, matched, "coinbase scriptPubKey should match filter")

	// OP_RETURN should be excluded.
	op_return_script := []byte{0x6a, 0x04, 0xde, 0xad}
	txs2 := make([]wire.Tx, 2, context.temp_allocator)
	txs2[0] = txs[0]
	cb2_outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	cb2_outputs[0] = wire.Tx_Out{value = 0, script_pubkey = op_return_script}
	txs2[1] = wire.Tx{version = 1, inputs = cb_inputs, outputs = cb2_outputs, locktime = 0}
	block2 := wire.Block{
		header = wire.Block_Header{version = 1, timestamp = 1001, bits = 0x207fffff, nonce = 2},
		txs = txs2,
	}
	block_hash2 := wire.block_header_hash(&block2.header)
	filter2, _, n2 := build_basic_filter(&block2, block_hash2, nil, context.temp_allocator)
	// OP_RETURN excluded, only coinbase P2PKH output
	testing.expect_value(t, n2, u64(1))

	// OP_RETURN shouldn't match
	not_matched := crypto.gcs_filter_match_any(block_hash2, filter2, [][]byte{op_return_script})
	testing.expect(t, !not_matched, "OP_RETURN script should not match filter")
}

@(test)
test_compute_filter_header_chain :: proc(t: ^testing.T) {
	// Chain 3 filter headers: genesis → block1 → block2.
	// Genesis filter header uses zero prev.
	h0 := crypto.sha256d([]byte{0x01, 0x02}) // fake filter hash for genesis
	header0 := compute_filter_header(h0, HASH_ZERO)
	testing.expect(t, header0 != HASH_ZERO, "genesis filter header should not be zero")

	h1 := crypto.sha256d([]byte{0x03, 0x04})
	header1 := compute_filter_header(h1, header0)
	testing.expect(t, header1 != HASH_ZERO, "block1 filter header should not be zero")
	testing.expect(t, header1 != header0, "different blocks should have different headers")

	h2 := crypto.sha256d([]byte{0x05, 0x06})
	header2 := compute_filter_header(h2, header1)
	testing.expect(t, header2 != header1, "block2 filter header should differ from block1")

	// Same filter hash but different prev should give different header.
	header1_alt := compute_filter_header(h1, HASH_ZERO)
	testing.expect(t, header1_alt != header1, "same filter hash with different prev should differ")
}

@(test)
test_prune_block_files :: proc(t: ^testing.T) {
	dir := make_test_dir("prune")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params, prune_target = 1) // prune aggressively
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Connect 400 blocks (comfortably past MIN_BLOCKS_TO_KEEP = 288).
	NUM :: 400
	prev_hash := HASH_ZERO
	for i in 0 ..< NUM {
		block := make_chain_block(i, prev_hash, &params)
		aerr := accept_block(&cs, &block)
		testing.expect(t, aerr == .None, fmt.tprintf("accept block %d: %v", i, aerr))
		prev_hash = wire.block_header_hash(&block.header)
	}

	// All blocks landed in file 0 — the active write file is never pruned.
	fd0, fr0 := prune_block_files(&cs, NUM - 1)
	testing.expect_value(t, fd0, 0)
	testing.expect_value(t, fr0, 0)

	// Simulate a file rollover: heights <= 100 belong to file 0, the rest to
	// file 1 (now the active file). This mirrors a real rollover without
	// writing 128MB in a test.
	for _, entry in cs.block_index.entries {
		if .Has_Data not_in entry.status { continue }
		entry.file_num = entry.height <= 100 ? 0 : 1
	}
	cs.block_db.files.current_file = 1
	cs.undo_files.current_file = 1
	// A real rollover closes the file it leaves; Windows cannot delete a file
	// that is still open.
	storage.flat_file_close(&cs.block_db.files)
	storage.flat_file_close(&cs.undo_files)

	// prune_height = min(399-288, flushed=399) = 111 > file 0 max (100) → prunable.
	blk0 := fmt.tprintf("%s/blocks/blk00000.dat", dir)
	testing.expect(t, os.exists(blk0), "blk00000.dat should exist before prune")

	fd, freed := prune_block_files(&cs, NUM - 1)
	testing.expect_value(t, fd, 1)
	testing.expect(t, freed > 0, "should free bytes")
	testing.expect(t, !os.exists(blk0), "blk00000.dat should be deleted")
	testing.expect(t, cs.prune_height == 101, fmt.tprintf("prune_height should be 101, got %d", cs.prune_height))

	// Index: heights <= 100 lost Has_Data, everything above kept it.
	for _, entry in cs.block_index.entries {
		if entry.height <= 100 && entry.height >= 0 {
			testing.expect(t, .Has_Data not_in entry.status, fmt.tprintf("height %d should be pruned", entry.height))
		} else if entry.height > 100 {
			testing.expect(t, .Has_Data in entry.status, fmt.tprintf("height %d should keep data", entry.height))
		}
	}

	// Second call: nothing left to prune (file 1 is active).
	fd2, _ := prune_block_files(&cs, NUM - 1)
	testing.expect_value(t, fd2, 0)
}

// Build a linear branch of blocks on top of prev_hash, storing (not
// connecting) each. Returns the branch tip hash.
_store_branch :: proc(t: ^testing.T, cs: ^Chain_State, params: ^consensus.Chain_Params, start_height: int, prev: Hash256, count: int, t_off: u32, bad_at := -1) -> Hash256 {
	prev_hash := prev
	for i in 0 ..< count {
		h := start_height + i
		cb_value: i64 = -1
		if h == bad_at {
			cb_value = consensus.get_block_subsidy(h, params) + 1_000_000 // invalid: overpays
		}
		block := make_chain_block(h, prev_hash, params, t_off = t_off, cb_value = cb_value)
		serr := buffer_block(cs, &block)
		testing.expect(t, serr == .None, fmt.tprintf("buffer branch block %d: %v", h, serr))
		prev_hash = wire.block_header_hash(&block.header)
	}
	return prev_hash
}

@(test)
test_reorg_heavier_branch_wins :: proc(t: ^testing.T) {
	dir := make_test_dir("reorg_basic")
	defer remove_test_dir(dir)
	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Active chain A: 3 blocks.
	prev := HASH_ZERO
	a_cb_txids: [3]Hash256
	for i in 0 ..< 3 {
		block := make_chain_block(i, prev, &params)
		a_cb_txids[i] = wire.tx_id(&block.txs[0])
		aerr := accept_block(&cs, &block)
		testing.expect(t, aerr == .None, fmt.tprintf("accept A%d: %v", i, aerr))
		prev = wire.block_header_hash(&block.header)
	}
	_, tip_h := chain_tip(&cs)
	testing.expect_value(t, tip_h, 2)

	// Competing branch B: 4 blocks from genesis's parent line (heights 1..4
	// forking after height 0 — both share the height-0 block).
	fork_hash := cs.active_chain[0]
	b_tip := _store_branch(t, &cs, &params, 1, fork_hash, 4, t_off = 7777)

	// Nothing reorged yet by store alone; activate switches to B (more work).
	rerr := activate_best_chain(&cs)
	testing.expect_value(t, rerr, Chain_Error.None)

	new_tip, new_h := chain_tip(&cs)
	testing.expect_value(t, new_h, 4)
	testing.expect(t, new_tip == b_tip, "tip should be branch B's tip")

	// A's non-shared coinbases are gone from the UTXO set; B's exist.
	for i in 1 ..< 3 {
		op := wire.Outpoint{hash = a_cb_txids[i], index = 0}
		_, found := coins_cache_get(&cs.coins, op)
		testing.expect(t, !found, fmt.tprintf("A coinbase at height %d should be disconnected", i))
	}
}

@(test)
test_reorg_equal_work_keeps_first_seen :: proc(t: ^testing.T) {
	dir := make_test_dir("reorg_tie")
	defer remove_test_dir(dir)
	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	prev := HASH_ZERO
	for i in 0 ..< 3 {
		block := make_chain_block(i, prev, &params)
		testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
		prev = wire.block_header_hash(&block.header)
	}
	a_tip, _ := chain_tip(&cs)

	// Equal-length (equal-work on regtest) branch from the same fork point.
	fork_hash := cs.active_chain[0]
	_store_branch(t, &cs, &params, 1, fork_hash, 2, t_off = 9999)

	testing.expect_value(t, activate_best_chain(&cs), Chain_Error.None)
	tip_after, h_after := chain_tip(&cs)
	testing.expect_value(t, h_after, 2)
	testing.expect(t, tip_after == a_tip, "equal work must keep the first-seen chain")
}

@(test)
test_reorg_invalid_branch_rolls_back :: proc(t: ^testing.T) {
	dir := make_test_dir("reorg_invalid")
	defer remove_test_dir(dir)
	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	prev := HASH_ZERO
	a_cb_txids: [3]Hash256
	for i in 0 ..< 3 {
		block := make_chain_block(i, prev, &params)
		a_cb_txids[i] = wire.tx_id(&block.txs[0])
		testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
		prev = wire.block_header_hash(&block.header)
	}
	a_tip, _ := chain_tip(&cs)

	// Heavier branch B whose 3rd block overpays its coinbase (invalid).
	fork_hash := cs.active_chain[0]
	_store_branch(t, &cs, &params, 1, fork_hash, 4, t_off = 4242, bad_at = 3)

	rerr := activate_best_chain(&cs)
	testing.expect(t, rerr != .None, "reorg onto an invalid branch must fail")

	// Original chain restored, branch marked Failed, best_header off the branch.
	tip_after, h_after := chain_tip(&cs)
	testing.expect_value(t, h_after, 2)
	testing.expect(t, tip_after == a_tip, "original chain must be restored")
	// B1/B2 connected fine before the failure, so they remain valid headers
	// with work equal to A's tip — best_header may be either side of the tie.
	// What matters: it must NOT be on the failed sub-branch, and its work
	// must not exceed the restored tip's (ties never trigger a switch).
	bh := cs.block_index.best_header
	tip_entry := cs.block_index.entries[a_tip]
	testing.expect(t, bh != nil && .Failed not_in bh.status, "best_header must not be a failed block")
	testing.expect(t, consensus.u256_compare(bh.chain_work, tip_entry.chain_work) <= 0,
		"no remaining header may outweigh the restored chain")

	// A's coinbases are all live again.
	for i in 0 ..< 3 {
		op := wire.Outpoint{hash = a_cb_txids[i], index = 0}
		_, found := coins_cache_get(&cs.coins, op)
		testing.expect(t, found, fmt.tprintf("A coinbase at height %d should be restored", i))
	}

	// A second activate is a clean no-op (Failed branch never re-attempted).
	testing.expect_value(t, activate_best_chain(&cs), Chain_Error.None)
	tip_final, _ := chain_tip(&cs)
	testing.expect(t, tip_final == a_tip, "failed branch must not be retried")
}

@(test)
test_background_flush_roundtrip :: proc(t: ^testing.T) {
	dir := make_test_dir("bgflush")
	defer remove_test_dir(dir)
	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// 50 blocks -> 50 coinbase UTXOs in the active cache.
	prev := HASH_ZERO
	cb_txids: [50]Hash256
	for i in 0 ..< 50 {
		block := make_chain_block(i, prev, &params)
		cb_txids[i] = wire.tx_id(&block.txs[0])
		testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
		prev = wire.block_header_hash(&block.header)
	}
	tip_hash, tip_h := chain_tip(&cs)

	// Start the background flush: cache rotates into the frozen layer.
	began := coins_cache_flush_begin(&cs.coins, tip_hash, tip_h)
	testing.expect(t, began, "flush_begin should start")
	testing.expect(t, cs.coins.frozen != nil, "frozen layer must exist")
	testing.expect_value(t, len(cs.coins.cache), 0)

	// Layered read: frozen coins remain visible mid-flush.
	op0 := wire.Outpoint{hash = cb_txids[10], index = 0}
	_, found := coins_cache_get(&cs.coins, op0)
	testing.expect(t, found, "frozen coin must be readable during flush")

	// Spend a frozen coin mid-flush: shadows via sentinel in active.
	op_spent := wire.Outpoint{hash = cb_txids[20], index = 0}
	spent, sfound := coins_cache_spend(&cs.coins, op_spent)
	testing.expect(t, sfound, "must be able to spend a frozen coin mid-flush")
	testing.expect(t, spent.amount > 0, "spent coin should carry its value")
	_, still := coins_cache_get(&cs.coins, op_spent)
	testing.expect(t, !still, "spent frozen coin must read as gone")

	// Connect more blocks while the flush runs (writes go to the new active).
	for i in 50 ..< 55 {
		block := make_chain_block(i, prev, &params)
		testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
		prev = wire.block_header_hash(&block.header)
	}

	// Reap the flush.
	coins_cache_flush_join(&cs.coins)
	testing.expect(t, cs.coins.frozen == nil, "frozen layer released after completion")
	testing.expect(t, !coins_cache_flush_running(&cs.coins), "no worker after join")

	// Flushed coins are durably in LevelDB.
	db_coin, db_found := storage.utxo_db_get(&cs.utxo_db, op0, context.temp_allocator)
	testing.expect(t, db_found, "flushed coin must be in the DB")
	testing.expect(t, db_coin.amount > 0, "DB coin carries value")

	// The mid-flush spend shadowed the frozen entry; a follow-up (sync)
	// flush must delete it from the DB.
	terr := coins_cache_flush(&cs.coins, prev, 54)
	testing.expect_value(t, terr, Chain_Error.None)
	_, gone_found := storage.utxo_db_get(&cs.utxo_db, op_spent, context.temp_allocator)
	testing.expect(t, !gone_found, "spent-during-flush coin must be deleted by the next flush")

	// And the post-flush blocks' coinbases survive end to end.
	_, h := chain_tip(&cs)
	testing.expect_value(t, h, 54)
}

// Regression: block_index_load must build skip lists parents-first. The old
// random-map-order build let children copy from unbuilt ancestor skips,
// silently truncating them (get_ancestor degraded to a linear prev-walk).
@(test)
test_block_index_load_skip_lists :: proc(t: ^testing.T) {
	N :: 4096
	db: storage.Index_DB
	db.records = make(map[wire.Hash256]storage.Block_Index_Record, N, context.temp_allocator)
	prev: Hash256
	hashes := make([]Hash256, N, context.temp_allocator)
	for h in 0 ..< N {
		hash: Hash256
		hash[0] = byte(h)
		hash[1] = byte(h >> 8)
		hash[2] = byte(h >> 16)
		hash[3] = 0xab // avoid HASH_ZERO for h=0? genesis must have prev == zero, hash nonzero
		hashes[h] = hash
		db.records[hash] = storage.Block_Index_Record{
			prev_hash = prev,
			height    = i32(h),
			bits      = 0x1d00ffff,
			status    = {.Valid_Header},
		}
		prev = hash
	}

	idx := block_index_init(capacity = N * 2, allocator = context.temp_allocator)
	block_index_load(&idx, &db)

	testing.expect_value(t, len(idx.entries), N)
	tip := idx.entries[hashes[N - 1]]
	testing.expect(t, tip != nil, "tip present")
	testing.expect_value(t, idx.best_header.height, N - 1)

	// Every skip pointer must land exactly 2^i blocks back.
	for h in 1 ..< N {
		e := idx.entries[hashes[h]]
		for i in 0 ..< SKIP_LIST_MAX {
			if e.skip[i] == nil {
				break
			}
			testing.expect_value(t, e.skip[i].height, max(e.height - (1 << uint(i)), 0))
		}
	}

	// Ancestor lookups resolve correctly across the whole range.
	testing.expect_value(t, block_index_get_ancestor(tip, 0).height, 0)
	testing.expect_value(t, block_index_get_ancestor(tip, 1234).height, 1234)
	testing.expect_value(t, block_index_get_ancestor(tip, N - 2).height, N - 2)

	// Chainwork strictly increases along the chain (accumulated parents-first).
	testing.expect(t, consensus.u256_compare(tip.chain_work, idx.genesis.chain_work) > 0, "tip work > genesis work")
}

// Regression: the ADD twin of the restore-Fresh leak. During recovery replay,
// connect_block re-creates outputs via coins_cache_add over a DB that may still
// hold a copy from a pre-crash partial flush. coins_cache_add marks the coin
// Fresh ("provably never in the DB") — TRUE in forward sync (a txid commits to
// its inputs, so the outpoint is unique) but FALSE during replay. If that coin
// is then spent, the Fresh path drops it from the cache with no delete sentinel
// and the stale DB copy survives forever. This is exactly what inflated the
// mainnet full-validation datadir's UTXO set in the 775k-805k recovery-replay
// window (56.6M BTC where ~19.85M belong; caught by the gettxoutsetinfo audit).
@(test)
test_add_over_db_respend_deletes :: proc(t: ^testing.T) {
	dir := fmt.tprintf("%s/forseti-test-add-leak", os.temp_dir(context.temp_allocator))
	defer os.remove_all(dir)
	cc, db, store := _make_test_coins_cache(dir)
	defer _cleanup_test_coins(&cc, db, store)

	op := wire.Outpoint{index = 3}
	op.hash[0] = 0xbe
	coin := storage.UTXO_Coin{height = 785_000, amount = 12_345_6789, script = []byte{0x51}}

	// A partial-flush chunk landed this coin in the DB (recovery re-connects
	// over this dirty state); the cache knows nothing about it.
	batch := storage.ldb_batch_create()
	storage.utxo_db_batch_put(db, batch, op, coin)
	_ = storage.ldb_batch_write(store.chainstate_db, store.sync_opts, batch)
	storage.ldb_batch_destroy(batch)

	// We are inside the crash-recovery dirty region (crash tip was above this
	// coin's height), so adds here must withhold Fresh.
	cc.fresh_unsafe_at_or_below = 800_000

	// Replay re-creates the output (add), then a later block spends it, then flush.
	coins_cache_add(&cc, op, coin)
	_, spent_ok := coins_cache_spend(&cc, op)
	testing.expect(t, spent_ok, "respend of re-added coin")
	ferr := coins_cache_flush(&cc, Hash256{}, 785_000)
	testing.expect_value(t, ferr, Chain_Error.None)

	// The stale DB copy must be gone. (A Fresh add skips the delete sentinel.)
	_, still := storage.utxo_db_get(db, op, context.temp_allocator)
	testing.expect(t, !still, "re-added+respent coin must be deleted from DB (no leak)")
}

// Regression: a restored coin must NEVER be marked Fresh. Recovery rollback
// restores coins over arbitrary partial-flush DB states; a Fresh restore
// that gets re-spent is dropped from the cache with no delete sentinel, so
// a DB copy survives forever (2026-07-06: ~265M stale coins leaked into
// mainnet chainstate across two recovery cycles; caught by gettxoutsetinfo).
@(test)
test_restore_respend_deletes_from_db :: proc(t: ^testing.T) {
	dir := fmt.tprintf("%s/forseti-test-restore-leak", os.temp_dir(context.temp_allocator))
	defer os.remove_all(dir)
	cc, db, store := _make_test_coins_cache(dir)
	defer _cleanup_test_coins(&cc, db, store)

	op := wire.Outpoint{index = 7}
	op.hash[0] = 0xaa
	script := []byte{0x51}
	coin := storage.UTXO_Coin{height = 100, amount = 50_0000_0000, script = script}

	// Simulate a partial-flush chunk that landed this coin in the DB
	// (the cache knows nothing about it).
	batch := storage.ldb_batch_create()
	storage.utxo_db_batch_put(db, batch, op, coin)
	_ = storage.ldb_batch_write(store.chainstate_db, store.sync_opts, batch)
	storage.ldb_batch_destroy(batch)

	// Recovery restores it (not in cache), replay re-spends it, flush.
	coins_cache_restore(&cc, op, coin)
	_, spent_ok := coins_cache_spend(&cc, op)
	testing.expect(t, spent_ok, "respend of restored coin")
	ferr := coins_cache_flush(&cc, Hash256{}, 100)
	testing.expect_value(t, ferr, Chain_Error.None)

	// The DB copy must be gone. (Fresh-flagged restores skipped the delete.)
	_, still_there := storage.utxo_db_get(db, op, context.temp_allocator)
	testing.expect(t, !still_there, "restored+respent coin must be deleted from DB")
}

// --- Drivechain (BIP300/301) integration ---

// M1 sidechain-proposal OP_RETURN payload (short title/description so a
// single-byte push suffices).
_dc_m1_payload :: proc(sidechain: u8, allocator := context.temp_allocator) -> []byte {
	p := make([dynamic]byte, 0, 80, allocator)
	append(&p, 0xd5, 0xe0, 0xc4, 0xaf) // M1 tag
	append(&p, sidechain)
	append(&p, 0)      // declaration version
	append(&p, 1, 'T') // title length, title
	append(&p, 'd')    // description
	for _ in 0 ..< 32 { append(&p, 0xaa) } // hashID1
	for _ in 0 ..< 20 { append(&p, 0xbb) } // hashID2
	return p[:]
}

// Like make_chain_block but with extra zero-value OP_RETURN coinbase outputs.
make_dc_block :: proc(height: int, prev_hash: Hash256, params: ^consensus.Chain_Params, payloads: [][]byte) -> wire.Block {
	value := consensus.get_block_subsidy(height, params)
	cb := consensus.make_coinbase(height, value = value)

	outs := make([dynamic]wire.Tx_Out, 0, 1 + len(payloads), context.temp_allocator)
	append(&outs, ..cb.outputs)
	for p in payloads {
		spk := make([]byte, 2 + len(p), context.temp_allocator)
		spk[0] = 0x6a
		spk[1] = byte(len(p))
		copy(spk[2:], p)
		append(&outs, wire.Tx_Out{value = 0, script_pubkey = spk})
	}
	cb.outputs = outs[:]

	txs := make([]wire.Tx, 1, context.temp_allocator)
	txs[0] = cb
	tx_id := wire.tx_id(&cb)
	merkle := crypto.merkle_root([]crypto.Hash256{tx_id})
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

@(test)
test_drivechain_track_and_disconnect :: proc(t: ^testing.T) {
	dir := make_test_dir("dc_track")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params, dc_mode = .Track)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Two plain blocks, then one carrying an M1 proposal.
	prev_hash := HASH_ZERO
	for i in 0 ..< 2 {
		block := make_chain_block(i, prev_hash, &params)
		testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
		prev_hash = wire.block_header_hash(&block.header)
	}

	pre_m1 := drivechain.serialize_state(&cs.dc_state, context.temp_allocator)

	m1_block := make_dc_block(2, prev_hash, &params, [][]byte{_dc_m1_payload(3)})
	testing.expect_value(t, accept_block(&cs, &m1_block), Chain_Error.None)
	testing.expect_value(t, len(cs.dc_state.proposals), 1)
	testing.expect_value(t, cs.dc_state.proposals[0].sidechain, u8(3))
	decl, decl_ok := drivechain.parse_declaration(cs.dc_state.proposals[0].description)
	testing.expect(t, decl_ok, "declaration parses")
	testing.expect_value(t, decl.title, "T")
	testing.expect_value(t, decl.description, "d")
	testing.expect_value(t, cs.dc_state.proposals[0].proposal_height, u32(2))

	// Disconnect restores the pre-block state byte-identically.
	m1_hash := wire.block_header_hash(&m1_block.header)
	entry, found := cs.block_index.entries[m1_hash]
	testing.expect(t, found, "m1 block entry exists")
	testing.expect_value(t, disconnect_block(&cs, &m1_block, entry), Chain_Error.None)
	testing.expect_value(t, len(cs.dc_state.proposals), 0)

	post := drivechain.serialize_state(&cs.dc_state, context.temp_allocator)
	testing.expect_value(t, len(post), len(pre_m1))
	same := true
	for b, i in pre_m1 {
		if post[i] != b { same = false; break }
	}
	testing.expect(t, same, "state restored byte-identically after disconnect")

	// Reconnect and make sure the proposal comes back (dcu record rewritten).
	testing.expect_value(t, connect_block(&cs, &m1_block, entry), Chain_Error.None)
	testing.expect_value(t, len(cs.dc_state.proposals), 1)
}

@(test)
test_drivechain_state_survives_restart :: proc(t: ^testing.T) {
	dir := make_test_dir("dc_restart")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	prev_hash := HASH_ZERO
	{
		cs: Chain_State
		err := chain_state_init(&cs, dir, &params, dc_mode = .Track)
		testing.expect_value(t, err, Chain_Error.None)

		for i in 0 ..< 2 {
			block := make_chain_block(i, prev_hash, &params)
			testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
			prev_hash = wire.block_header_hash(&block.header)
		}
		m1_block := make_dc_block(2, prev_hash, &params, [][]byte{_dc_m1_payload(9)})
		testing.expect_value(t, accept_block(&cs, &m1_block), Chain_Error.None)
		testing.expect_value(t, len(cs.dc_state.proposals), 1)

		chain_state_destroy(&cs) // shutdown flush persists dcstate with the tip
	}
	{
		cs: Chain_State
		err := chain_state_init(&cs, dir, &params, dc_mode = .Track)
		testing.expect_value(t, err, Chain_Error.None)
		defer chain_state_destroy(&cs)

		testing.expect_value(t, len(cs.dc_state.proposals), 1)
		if len(cs.dc_state.proposals) == 1 {
			testing.expect_value(t, cs.dc_state.proposals[0].sidechain, u8(9))
			testing.expect_value(t, cs.dc_state.proposals[0].proposal_height, u32(2))
		}
	}
}

// Turning the flag on for a datadir that was synced without it: the state is
// rebuilt by replaying the blocks on disk, not started empty at the tip.
@(test)
test_drivechain_state_rebuilt_from_disk :: proc(t: ^testing.T) {
	dir := make_test_dir("dc_rebuild")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	prev_hash := HASH_ZERO
	{
		cs: Chain_State
		err := chain_state_init(&cs, dir, &params) // drivechain off
		testing.expect_value(t, err, Chain_Error.None)
		for i in 0 ..< 2 {
			block := make_chain_block(i, prev_hash, &params)
			testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
			prev_hash = wire.block_header_hash(&block.header)
		}
		// Proposal for slot 7 at height 2, then six acks: it activates at height 8.
		m1 := _dc_m1_payload(7)
		m1_block := make_dc_block(2, prev_hash, &params, [][]byte{m1})
		testing.expect_value(t, accept_block(&cs, &m1_block), Chain_Error.None)
		prev_hash = wire.block_header_hash(&m1_block.header)
		ack := make([]byte, 37, context.temp_allocator)
		copy(ack, []byte{0xd6, 0xe1, 0xc5, 0xdf, 7})
		desc_hash := drivechain.description_hash(m1[5:])
		copy(ack[5:], desc_hash[:])
		for h in 3 ..= 8 {
			b := make_dc_block(h, prev_hash, &params, [][]byte{ack})
			testing.expect_value(t, accept_block(&cs, &b), Chain_Error.None)
			prev_hash = wire.block_header_hash(&b.header)
		}
		testing.expect_value(t, drivechain.active_count(&cs.dc_state), 0) // off: nothing tracked
		chain_state_destroy(&cs)
	}
	{
		cs: Chain_State
		err := chain_state_init(&cs, dir, &params, dc_mode = .Track)
		testing.expect_value(t, err, Chain_Error.None)
		defer chain_state_destroy(&cs)

		testing.expect_value(t, drivechain.active_count(&cs.dc_state), 1)
		s := cs.dc_state.slots[7]
		testing.expect(t, s.active, "slot 7 active after the rebuild")
		testing.expect_value(t, s.vote_count, u16(6))
		testing.expect_value(t, s.proposal_height, u32(2))
		testing.expect_value(t, s.activation_height, u32(8))
		testing.expect_value(t, len(cs.dc_state.proposals), 0)
	}
}

@(test)
test_drivechain_enforce_rejects_bad_bmm :: proc(t: ^testing.T) {
	dir := make_test_dir("dc_enforce")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params, dc_mode = .Enforce)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	block0 := make_chain_block(0, HASH_ZERO, &params)
	testing.expect_value(t, accept_block(&cs, &block0), Chain_Error.None)
	prev_hash := wire.block_header_hash(&block0.header)

	// Block with a BMM request tx but NO matching coinbase accept → rejected
	// in enforce mode. Build: coinbase + a tx spending block0's coinbase...
	// spending immature coinbase would fail first, so give the request tx a
	// bogus input — Inputs_Unavailable would also reject, but the drivechain
	// check runs on the same block; instead craft the violation in the
	// coinbase itself: a BMM request OP_RETURN in a NON-coinbase position is
	// required. Use the state-machine check directly at block level.
	req := make([]byte, 68, context.temp_allocator)
	req[0] = 0x00; req[1] = 0xbf; req[2] = 0x00
	req[3] = 1
	for i in 4 ..< 36 { req[i] = 0x42 }
	copy(req[36:], prev_hash[:])

	txs := make([]wire.Tx, 2, context.temp_allocator)
	txs[0] = consensus.make_coinbase(1, value = consensus.get_block_subsidy(1, &params))
	spk := make([]byte, 2 + len(req), context.temp_allocator)
	spk[0] = 0x6a
	spk[1] = byte(len(req))
	copy(spk[2:], req)
	outs := make([]wire.Tx_Out, 1, context.temp_allocator)
	outs[0] = wire.Tx_Out{value = 0, script_pubkey = spk}
	ins := make([]wire.Tx_In, 1, context.temp_allocator)
	ins[0] = wire.Tx_In{previous_output = {hash = {0 = 0xee}, index = 0}, sequence = 0xffffffff}
	txs[1] = wire.Tx{version = 2, inputs = ins, outputs = outs}

	txids := []Hash256{wire.tx_id(&txs[0]), wire.tx_id(&txs[1])}
	st: drivechain.State
	drivechain.state_init(&st)
	defer drivechain.state_destroy(&st)
	dcp := drivechain.PARAMS_SHORT
	violation := drivechain.apply_full_block(&st, &dcp, txs, txids, prev_hash, 1)
	testing.expect(t, violation != "", "unmatched BMM request is a violation")
}

// --- Rolling UTXO stats ---

@(test)
test_utxo_stats_rolling :: proc(t: ^testing.T) {
	dir := make_test_dir("utxo_stats")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	expected_count, expected_amount := i64(0), i64(0)
	prev_hash := HASH_ZERO
	blocks: [6]wire.Block
	{
		cs: Chain_State
		err := chain_state_init(&cs, dir, &params)
		testing.expect_value(t, err, Chain_Error.None)
		testing.expect(t, cs.coins.stats_valid, "fresh datadir tracks stats")

		for i in 0 ..< 6 {
			blocks[i] = make_chain_block(i, prev_hash, &params)
			testing.expect_value(t, accept_block(&cs, &blocks[i]), Chain_Error.None)
			prev_hash = wire.block_header_hash(&blocks[i].header)
			expected_count += 1
			expected_amount += consensus.get_block_subsidy(i, &params)
		}
		testing.expect_value(t, cs.coins.stat_count, expected_count)
		testing.expect_value(t, cs.coins.stat_amount, expected_amount)

		// Disconnect the tip: its coinbase output leaves the set.
		last_hash := wire.block_header_hash(&blocks[5].header)
		entry, _ := cs.block_index.entries[last_hash]
		testing.expect_value(t, disconnect_block(&cs, &blocks[5], entry), Chain_Error.None)
		testing.expect_value(t, cs.coins.stat_count, expected_count - 1)
		testing.expect_value(t, cs.coins.stat_amount, expected_amount - consensus.get_block_subsidy(5, &params))

		// Reconnect for the restart half.
		testing.expect_value(t, connect_block(&cs, &blocks[5], entry), Chain_Error.None)
		chain_state_destroy(&cs)
	}
	{
		cs: Chain_State
		err := chain_state_init(&cs, dir, &params)
		testing.expect_value(t, err, Chain_Error.None)
		defer chain_state_destroy(&cs)
		testing.expect(t, cs.coins.stats_valid, "stats survive restart")
		testing.expect_value(t, cs.coins.stat_count, expected_count)
		testing.expect_value(t, cs.coins.stat_amount, expected_amount)
	}
}

@(test)
test_utxo_stats_coinbase_overwrite :: proc(t: ^testing.T) {
	dir := make_test_dir("utxo_stats_ow")
	defer remove_test_dir(dir)
	cc, db, store := _make_test_coins_cache(dir)
	defer _cleanup_test_coins(&cc, db, store)
	cc.stats_valid = true

	op := wire.Outpoint{hash = {0 = 0xab}, index = 0}
	script := []byte{0x51}
	coins_cache_add(&cc, op, storage.UTXO_Coin{height = 100, is_coinbase = true, amount = 50, script = script})
	testing.expect_value(t, cc.stat_count, i64(1))
	testing.expect_value(t, cc.stat_amount, i64(50))

	// BIP30-style duplicate coinbase: same outpoint added again REPLACES the
	// live coin — count unchanged, amount adjusted.
	coins_cache_add(&cc, op, storage.UTXO_Coin{height = 200, is_coinbase = true, amount = 40, script = script})
	testing.expect_value(t, cc.stat_count, i64(1))
	testing.expect_value(t, cc.stat_amount, i64(40))

	// Spend it: back to zero.
	_, ok := coins_cache_spend(&cc, op)
	testing.expect(t, ok, "spend succeeds")
	testing.expect_value(t, cc.stat_count, i64(0))
	testing.expect_value(t, cc.stat_amount, i64(0))

	// Restore: back to one.
	coins_cache_restore(&cc, op, storage.UTXO_Coin{height = 200, is_coinbase = true, amount = 40, script = script})
	testing.expect_value(t, cc.stat_count, i64(1))
	testing.expect_value(t, cc.stat_amount, i64(40))
}

// --- transaction index ---

// --txindex switched on for a datadir synced from peers: the genesis block
// was never downloaded, so it has no block-file record. Catch-up must skip it
// instead of refusing to build the index.
@(test)
test_tx_index_catchup_without_genesis_data :: proc(t: ^testing.T) {
	dir := make_test_dir("txindex_nogen")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	prev_hash := HASH_ZERO
	cb2: Hash256
	for i in 0 ..< 4 {
		block := make_chain_block(i, prev_hash, &params)
		testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
		prev_hash = wire.block_header_hash(&block.header)
		if i == 2 { cb2 = wire.tx_id(&block.txs[0]) }
	}
	genesis := cs.block_index.entries[cs.active_chain[0]]
	genesis.status -= {.Has_Data}

	tdb := new(storage.Tx_Index_DB)
	tdb_result, tdb_err := storage.tx_index_db_open(dir)
	testing.expect_value(t, tdb_err, storage.Storage_Error.None)
	tdb^ = tdb_result
	cs.tx_index = tdb
	testing.expect(t, tx_index_catchup(&cs), "catch-up succeeds without genesis block data")
	_, _, h, found := tx_index_lookup(&cs, cb2)
	testing.expect(t, found, "later blocks are indexed")
	testing.expect_value(t, h, 2)
}

@(test)
test_tx_index :: proc(t: ^testing.T) {
	dir := make_test_dir("txindex")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// 4 blocks WITHOUT the index, then enable + catch up.
	blocks: [6]wire.Block
	prev_hash := HASH_ZERO
	for i in 0 ..< 4 {
		blocks[i] = make_chain_block(i, prev_hash, &params)
		testing.expect_value(t, accept_block(&cs, &blocks[i]), Chain_Error.None)
		prev_hash = wire.block_header_hash(&blocks[i].header)
	}

	// Compute before catch-up: it resets the temp allocator that the
	// test's block txs live in.
	cb2 := wire.tx_id(&blocks[2].txs[0])
	blocks2_hash := wire.block_header_hash(&blocks[2].header)

	tdb := new(storage.Tx_Index_DB)
	tdb_result, tdb_err := storage.tx_index_db_open(dir)
	testing.expect_value(t, tdb_err, storage.Storage_Error.None)
	tdb^ = tdb_result
	cs.tx_index = tdb
	testing.expect(t, tx_index_catchup(&cs), "catch-up succeeds")
	tx, bh, h, found := tx_index_lookup(&cs, cb2)
	testing.expect(t, found, "historical tx found")
	testing.expect_value(t, h, 2)
	testing.expect_value(t, bh, blocks2_hash)
	testing.expect_value(t, wire.tx_id(&tx), cb2)

	// New blocks are indexed live through connect_block.
	for i in 4 ..< 6 {
		blocks[i] = make_chain_block(i, prev_hash, &params)
		testing.expect_value(t, accept_block(&cs, &blocks[i]), Chain_Error.None)
		prev_hash = wire.block_header_hash(&blocks[i].header)
	}
	cb5 := wire.tx_id(&blocks[5].txs[0])
	_, _, h5, found5 := tx_index_lookup(&cs, cb5)
	testing.expect(t, found5, "live-indexed tx found")
	testing.expect_value(t, h5, 5)

	// Disconnect unwinds the index.
	entry, _ := cs.block_index.entries[wire.block_header_hash(&blocks[5].header)]
	testing.expect_value(t, disconnect_block(&cs, &blocks[5], entry), Chain_Error.None)
	_, _, _, gone := tx_index_lookup(&cs, cb5)
	testing.expect(t, !gone, "disconnected tx no longer indexed")
	_, best_h, _ := storage.tx_index_best(cs.tx_index)
	testing.expect_value(t, best_h, 4)
}

// Helper: build a distinctive spendable scriptPubKey (P2WPKH-shaped) whose
// 20-byte program is filled with `fill`, so its scripthash is unique per test.
_addr_test_spk :: proc(fill: byte) -> []byte {
	spk := make([]byte, 22, context.temp_allocator)
	spk[0] = 0x00 // witness v0
	spk[1] = 0x14 // push 20
	for i in 2 ..< 22 {
		spk[i] = fill
	}
	return spk
}

// Live address index: fund via coinbases, spend a mature coinbase, and verify
// the H (history) / U (utxo) / T (txid-location) rows — then disconnect the
// spending block and confirm the index reverses exactly (fund-safety-critical).
@(test)
test_addr_index_spend_disconnect :: proc(t: ^testing.T) {
	dir := make_test_dir("addrindex_spend")
	defer remove_test_dir(dir)

	// Skip script verification (dummy sigs) — the index rides Phase-1 UTXO data,
	// which is independent of script checks.
	params := consensus.REGTEST_PARAMS
	params.assumevalid_height = 200

	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	adb := new(storage.Addr_Index_DB)
	adb_result, adb_err := storage.addr_index_db_open(dir)
	testing.expect_value(t, adb_err, storage.Storage_Error.None)
	adb^ = adb_result
	cs.addr_index = adb

	// Mine heights 0..99 (100 coinbase-only blocks) so block-0's coinbase matures
	// (COINBASE_MATURITY = 100 → spendable at height 100).
	prev := HASH_ZERO
	block0 := make_chain_block(0, prev, &params)
	testing.expect_value(t, accept_block(&cs, &block0), Chain_Error.None)
	cb0_txid := wire.tx_id(&block0.txs[0])
	coinbase_spk := block0.txs[0].outputs[0].script_pubkey
	coinbase_sh := crypto.sha256_hash(coinbase_spk)
	prev = wire.block_header_hash(&block0.header)

	for i in 1 ..< 100 {
		b := make_chain_block(i, prev, &params)
		testing.expect_value(t, accept_block(&cs, &b), Chain_Error.None)
		prev = wire.block_header_hash(&b.header)
	}

	// After 100 coinbases (all share the dummy P2PKH output script), the coinbase
	// scripthash owns 100 UTXOs and has 100 funding history rows.
	{
		utxos := storage.addr_index_get_utxos(adb, coinbase_sh, context.temp_allocator)
		testing.expect_value(t, len(utxos), 100)
		hist := storage.addr_index_get_history(adb, coinbase_sh, context.temp_allocator)
		testing.expect_value(t, len(hist), 100)
		// History is height-ordered.
		for i in 1 ..< len(hist) {
			testing.expect(t, hist[i].height >= hist[i - 1].height, "history must be height-ordered")
		}
	}

	// Block 100: spend block-0's coinbase to a distinctive destination.
	dest_spk := _addr_test_spk(0xAB)
	dest_sh := crypto.sha256_hash(dest_spk)
	dest_value := consensus.get_block_subsidy(0, &params)

	cb100 := consensus.make_coinbase(100, value = consensus.get_block_subsidy(100, &params))
	spend_inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	spend_inputs[0] = wire.Tx_In{
		previous_output = wire.Outpoint{hash = cb0_txid, index = 0},
		script_sig      = make([]byte, 0, context.temp_allocator),
		sequence        = 0xffffffff,
	}
	spend_outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	spend_outputs[0] = wire.Tx_Out{value = dest_value, script_pubkey = dest_spk}
	spend_tx := wire.Tx{version = 1, inputs = spend_inputs, outputs = spend_outputs, locktime = 0}
	spend_txid := wire.tx_id(&spend_tx)

	txs := make([]wire.Tx, 2, context.temp_allocator)
	txs[0] = cb100
	txs[1] = spend_tx
	tx_ids := make([]crypto.Hash256, 2, context.temp_allocator)
	tx_ids[0] = wire.tx_id(&cb100)
	tx_ids[1] = spend_txid
	block100 := wire.Block{
		header = wire.Block_Header{
			version     = 0x20000000,
			prev_hash   = prev,
			merkle_root = crypto.merkle_root(tx_ids),
			timestamp   = u32(1231006505 + 100),
			bits        = params.pow_limit_bits,
		},
		txs = txs,
	}
	consensus.mine_block(&block100, &params)
	testing.expect_value(t, accept_block(&cs, &block100), Chain_Error.None)
	block100_hash := wire.block_header_hash(&block100.header)

	// --- Funding side: destination scripthash now owns exactly one UTXO. ---
	{
		utxos := storage.addr_index_get_utxos(adb, dest_sh, context.temp_allocator)
		testing.expect_value(t, len(utxos), 1)
		if len(utxos) == 1 {
			testing.expect_value(t, utxos[0].txid, spend_txid)
			testing.expect_value(t, utxos[0].vout, u32(0))
			testing.expect_value(t, utxos[0].height, u32(100))
			testing.expect_value(t, utxos[0].value, dest_value)
		}
		hist := storage.addr_index_get_history(adb, dest_sh, context.temp_allocator)
		testing.expect_value(t, len(hist), 1)
		if len(hist) == 1 {
			testing.expect_value(t, hist[0].io, u8(0)) // funding
			testing.expect_value(t, hist[0].height, u32(100))
		}
	}

	// --- Spend side: block-0 coinbase UTXO is gone; a spending history row exists. ---
	{
		utxos := storage.addr_index_get_utxos(adb, coinbase_sh, context.temp_allocator)
		// Removed cb0, added cb100 → still 100.
		testing.expect_value(t, len(utxos), 100)
		for u in utxos {
			testing.expect(t, u.txid != cb0_txid, "spent coinbase UTXO must be gone")
		}
		hist := storage.addr_index_get_history(adb, coinbase_sh, context.temp_allocator)
		// 100 funding (heights 0..99, then cb100 at 100 → still 100 funding rows
		// since cb0 funding row stays) + 1 spending row at height 100.
		spend_rows := 0
		for h in hist {
			if h.io == 1 {
				spend_rows += 1
				testing.expect_value(t, h.height, u32(100))
				testing.expect_value(t, h.txid, spend_txid)
			}
		}
		testing.expect_value(t, spend_rows, 1)
	}

	// --- T index resolves the spend txid → (height 100, position 1). ---
	{
		loc, found := storage.addr_index_get_tx(adb, spend_txid)
		testing.expect(t, found, "spend tx must be locatable")
		testing.expect_value(t, loc.height, u32(100))
		testing.expect_value(t, loc.position, u32(1))
	}

	// Best marker at 100.
	{
		_, best_h, ok := storage.addr_index_best(adb)
		testing.expect(t, ok, "best marker present")
		testing.expect_value(t, best_h, 100)
	}

	// --- Disconnect block 100: the index must reverse exactly. ---
	entry, _ := cs.block_index.entries[block100_hash]
	testing.expect_value(t, disconnect_block(&cs, &block100, entry), Chain_Error.None)

	// Destination UTXO + history gone.
	testing.expect_value(t, len(storage.addr_index_get_utxos(adb, dest_sh, context.temp_allocator)), 0)
	testing.expect_value(t, len(storage.addr_index_get_history(adb, dest_sh, context.temp_allocator)), 0)

	// Block-0 coinbase UTXO restored.
	{
		utxos := storage.addr_index_get_utxos(adb, coinbase_sh, context.temp_allocator)
		restored := false
		for u in utxos {
			if u.txid == cb0_txid && u.vout == 0 {
				restored = true
				testing.expect_value(t, u.value, consensus.get_block_subsidy(0, &params))
			}
		}
		testing.expect(t, restored, "spent coinbase UTXO must be restored on disconnect")
		// Reverts to the pre-block-100 set: cb0 restored, cb100 removed → cb0..cb99.
		testing.expect_value(t, len(utxos), 100)
		// Spending history row for coinbase_sh gone.
		hist := storage.addr_index_get_history(adb, coinbase_sh, context.temp_allocator)
		for h in hist {
			testing.expect(t, h.io != 1, "spending history row must be removed on disconnect")
		}
	}

	// T for the spend txid gone; best back to 99.
	{
		_, found := storage.addr_index_get_tx(adb, spend_txid)
		testing.expect(t, !found, "spend tx location removed on disconnect")
		_, best_h, _ := storage.addr_index_best(adb)
		testing.expect_value(t, best_h, 99)
	}
}

// Address index catch-up: mine blocks WITHOUT the index, then enable it and
// confirm a full-chain backfill reproduces the funding rows (mirrors the
// tx-index catch-up path).
@(test)
test_addr_index_catchup :: proc(t: ^testing.T) {
	dir := make_test_dir("addrindex_catchup")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	prev := HASH_ZERO
	var_coinbase_sh: Hash256
	for i in 0 ..< 6 {
		b := make_chain_block(i, prev, &params)
		if i == 0 {
			var_coinbase_sh = crypto.sha256_hash(b.txs[0].outputs[0].script_pubkey)
		}
		testing.expect_value(t, accept_block(&cs, &b), Chain_Error.None)
		prev = wire.block_header_hash(&b.header)
	}

	// Enable the index after the fact and back-fill.
	adb := new(storage.Addr_Index_DB)
	adb_result, adb_err := storage.addr_index_db_open(dir)
	testing.expect_value(t, adb_err, storage.Storage_Error.None)
	adb^ = adb_result
	cs.addr_index = adb
	testing.expect(t, addr_index_catchup(&cs), "catch-up succeeds")

	// All 6 coinbases share the dummy output script → 6 UTXOs / 6 history rows.
	testing.expect_value(t, len(storage.addr_index_get_utxos(adb, var_coinbase_sh, context.temp_allocator)), 6)
	testing.expect_value(t, len(storage.addr_index_get_history(adb, var_coinbase_sh, context.temp_allocator)), 6)

	_, best_h, ok := storage.addr_index_best(adb)
	testing.expect(t, ok, "best marker present after catch-up")
	testing.expect_value(t, best_h, 5)
}

// Parallel catchup parity: reindex a >256-block chain (multiple parallel batches)
// with a spend spanning a batch boundary, and confirm the index is correct — the
// spent UTXO must be GONE (an out-of-order or racy apply would leave a phantom).
// script_threads=4 forces the parallel path (arenas present).
@(test)
test_addr_index_parallel_catchup :: proc(t: ^testing.T) {
	dir := make_test_dir("addrindex_par")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	params.assumevalid_height = 400 // skip scripts (dummy sigs)

	cs: Chain_State
	err := chain_state_init(&cs, dir, &params, 450, 4) // script_threads=4 -> parallel catchup
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Mine heights 0..259 (coinbase-only), NO addrindex yet — so catchup rebuilds
	// from disk. Block 0's coinbase matures (COINBASE_MATURITY=100).
	prev := HASH_ZERO
	block0 := make_chain_block(0, prev, &params)
	testing.expect_value(t, accept_block(&cs, &block0), Chain_Error.None)
	cb0_txid := wire.tx_id(&block0.txs[0])
	coinbase_sh := crypto.sha256_hash(block0.txs[0].outputs[0].script_pubkey)
	prev = wire.block_header_hash(&block0.header)
	for i in 1 ..< 260 {
		b := make_chain_block(i, prev, &params)
		testing.expect_value(t, accept_block(&cs, &b), Chain_Error.None)
		prev = wire.block_header_hash(&b.header)
	}

	// Block 260 (in the SECOND parallel batch, boundary at 256): spend block-0's
	// coinbase (funded in batch 0) to a distinctive destination.
	dest_spk := _addr_test_spk(0xC7)
	dest_sh := crypto.sha256_hash(dest_spk)
	dest_value := consensus.get_block_subsidy(0, &params)
	cb260 := consensus.make_coinbase(260, value = consensus.get_block_subsidy(260, &params))
	spend_inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	spend_inputs[0] = wire.Tx_In{previous_output = wire.Outpoint{hash = cb0_txid, index = 0}, script_sig = make([]byte, 0, context.temp_allocator), sequence = 0xffffffff}
	spend_outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	spend_outputs[0] = wire.Tx_Out{value = dest_value, script_pubkey = dest_spk}
	spend_tx := wire.Tx{version = 1, inputs = spend_inputs, outputs = spend_outputs, locktime = 0}
	spend_txid := wire.tx_id(&spend_tx)
	txs := make([]wire.Tx, 2, context.temp_allocator)
	txs[0] = cb260; txs[1] = spend_tx
	tx_ids := make([]crypto.Hash256, 2, context.temp_allocator)
	tx_ids[0] = wire.tx_id(&cb260); tx_ids[1] = spend_txid
	block260 := wire.Block{
		header = wire.Block_Header{version = 0x20000000, prev_hash = prev, merkle_root = crypto.merkle_root(tx_ids), timestamp = u32(1231006505 + 260), bits = params.pow_limit_bits},
		txs = txs,
	}
	consensus.mine_block(&block260, &params)
	testing.expect_value(t, accept_block(&cs, &block260), Chain_Error.None)

	// Enable the index and run catch-up — uses the PARALLEL path (4 arenas).
	adb := new(storage.Addr_Index_DB)
	adb_result, adb_err := storage.addr_index_db_open(dir)
	testing.expect_value(t, adb_err, storage.Storage_Error.None)
	adb^ = adb_result
	cs.addr_index = adb
	testing.expect(t, len(cs.arena_pool_arenas) >= 2, "parallel path must be active")
	testing.expect(t, addr_index_catchup(&cs), "parallel catch-up succeeds")

	// Spent block-0 coinbase must be GONE (cross-batch fund→spend applied in order).
	{
		utxos := storage.addr_index_get_utxos(adb, coinbase_sh, context.temp_allocator)
		for u in utxos {
			testing.expect(t, u.txid != cb0_txid, "spent coinbase must not be a phantom UTXO")
		}
		// 261 coinbases (0..260), cb0 spent -> 260 remain.
		testing.expect_value(t, len(utxos), 260)
		// A spending history row at height 260 must exist.
		hist := storage.addr_index_get_history(adb, coinbase_sh, context.temp_allocator)
		spend_rows := 0
		for h in hist {
			if h.io == 1 { spend_rows += 1; testing.expect_value(t, h.height, u32(260)) }
		}
		testing.expect_value(t, spend_rows, 1)
	}
	// Destination got exactly the 10 BTC.
	{
		utxos := storage.addr_index_get_utxos(adb, dest_sh, context.temp_allocator)
		testing.expect_value(t, len(utxos), 1)
		if len(utxos) == 1 {
			testing.expect_value(t, utxos[0].txid, spend_txid)
			testing.expect_value(t, utxos[0].value, dest_value)
			testing.expect_value(t, utxos[0].height, u32(260))
		}
	}
	// T index + best marker.
	{
		loc, found := storage.addr_index_get_tx(adb, spend_txid)
		testing.expect(t, found, "spend tx locatable")
		testing.expect_value(t, loc.height, u32(260))
		_, best_h, ok := storage.addr_index_best(adb)
		testing.expect(t, ok, "best present")
		testing.expect_value(t, best_h, 260)
	}
}

// --- 2026-12 audit regressions: connect_block failure atomicity + value rules ---

// Build + mine a block at `height` on `prev_hash` holding a coinbase paying
// `cb_value` plus `extra` transactions.
_audit_block :: proc(height: int, prev_hash: Hash256, params: ^consensus.Chain_Params, cb_value: i64, extra: []wire.Tx, nonce: u32) -> wire.Block {
	txs := make([]wire.Tx, 1 + len(extra), context.temp_allocator)
	txs[0] = consensus.make_coinbase(height, value = cb_value, extra_nonce = nonce)
	ids := make([]crypto.Hash256, len(txs), context.temp_allocator)
	ids[0] = wire.tx_id(&txs[0])
	for i in 0 ..< len(extra) {
		txs[1 + i] = extra[i]
		ids[1 + i] = wire.tx_id(&txs[1 + i])
	}
	block := wire.Block {
		header = wire.Block_Header {
			version     = 0x20000000,
			prev_hash   = prev_hash,
			merkle_root = crypto.merkle_root(ids),
			timestamp   = u32(1231006505 + height) + nonce,
			bits        = params.pow_limit_bits,
		},
		txs = txs,
	}
	consensus.mine_block(&block, params)
	return block
}

_audit_tx :: proc(prevouts: []wire.Outpoint, out_value: i64) -> wire.Tx {
	ins := make([]wire.Tx_In, len(prevouts), context.temp_allocator)
	for p, i in prevouts {
		ins[i] = wire.Tx_In{previous_output = p, script_sig = make([]byte, 0, context.temp_allocator), sequence = 0xffffffff}
	}
	outs := make([]wire.Tx_Out, 1, context.temp_allocator)
	spk := make([]byte, 1, context.temp_allocator) // OP_TRUE (heap: a slice literal would dangle on return)
	spk[0] = 0x51
	outs[0] = wire.Tx_Out{value = out_value, script_pubkey = spk}
	return wire.Tx{version = 2, inputs = ins, outputs = outs}
}

// accept_block with logging silenced: the test runner counts any error-level
// log line as a failure, and these blocks are SUPPOSED to be rejected loudly.
_audit_accept_quiet :: proc(cs: ^Chain_State, b: ^wire.Block) -> Chain_Error {
	context.logger = log.nil_logger()
	return accept_block(cs, b)
}

// A block that fails validation must leave the UTXO set EXACTLY as it was.
// Before the fix: (1) a tx failing partway through its inputs left its
// already-spent coins unrestored (with nothing applied yet, nothing at all was
// restored); (2) an over-claiming coinbase returned with every spend/add of the
// block still applied; (3) a tx creating more than it spent was accepted
// outright whenever the coinbase under-claimed.
@(test)
test_failed_block_leaves_utxo_set_untouched :: proc(t: ^testing.T) {
	dir := make_test_dir("audit_atomic")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	params.assumevalid_height = 1_000_000 // value/UTXO rules only; scripts are not under test
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	// Blocks 0..101: coinbases 0 and 1 are mature for a block at height 102.
	prev := HASH_ZERO
	cb_ids: [2]Hash256
	for h in 0 ..< 102 {
		b := make_chain_block(h, prev, &params)
		testing.expect_value(t, _audit_accept_quiet(&cs, &b), Chain_Error.None)
		if h < 2 {
			cb := b.txs[0]
			cb_ids[h] = wire.tx_id(&cb)
		}
		prev = wire.block_header_hash(&b.header)
		free_all(context.temp_allocator)
	}
	op0 := wire.Outpoint{hash = cb_ids[0], index = 0}
	op1 := wire.Outpoint{hash = cb_ids[1], index = 0}
	subsidy0 := consensus.get_block_subsidy(0, &params)
	subsidy1 := consensus.get_block_subsidy(1, &params)
	subsidy := consensus.get_block_subsidy(102, &params)

	expect_intact :: proc(t: ^testing.T, cs: ^Chain_State, op0, op1: wire.Outpoint, what: string) {
		c0, f0 := coins_cache_get(&cs.coins, op0)
		c1, f1 := coins_cache_get(&cs.coins, op1)
		testing.expectf(t, f0 && c0.is_coinbase && c0.height == 0, "%s: coinbase 0 must still be unspent", what)
		testing.expectf(t, f1 && c1.is_coinbase && c1.height == 1, "%s: coinbase 1 must still be unspent", what)
		_, tip_h := chain_tip(cs)
		testing.expectf(t, tip_h == 101, "%s: tip must not move (got %d)", what, tip_h)
	}

	// (1) tx fails at its THIRD input (missing) after two real coins were spent.
	{
		missing: Hash256
		missing[0] = 0xEE
		tx := _audit_tx({op0, op1, {hash = missing, index = 0}}, 1000)
		b := _audit_block(102, prev, &params, subsidy, {tx}, 1)
		testing.expect_value(t, _audit_accept_quiet(&cs, &b), Chain_Error.Inputs_Unavailable)
		expect_intact(t, &cs, op0, op1, "partial-input failure")
	}

	// (1b) same, but an APPLIED tx precedes the partial one (the old code
	// shifted every restore window by the partial count).
	{
		missing: Hash256
		missing[0] = 0xEF
		tx_a := _audit_tx({op0}, subsidy0)
		tx_b := _audit_tx({op1, {hash = missing, index = 0}}, 1000)
		b := _audit_block(102, prev, &params, subsidy, {tx_a, tx_b}, 2)
		testing.expect_value(t, _audit_accept_quiet(&cs, &b), Chain_Error.Inputs_Unavailable)
		expect_intact(t, &cs, op0, op1, "partial failure after an applied tx")
		// tx_a's output must be gone again.
		tx_a_id := wire.tx_id(&tx_a)
		_, leaked := coins_cache_get(&cs.coins, wire.Outpoint{hash = tx_a_id, index = 0})
		testing.expect(t, !leaked, "output of a rolled-back tx must not remain")
	}

	// (2) coinbase claims more than subsidy + fees.
	{
		tx := _audit_tx({op0}, subsidy0 - 1000) // fee 1000
		b := _audit_block(102, prev, &params, subsidy + 1001, {tx}, 3)
		testing.expect_value(t, _audit_accept_quiet(&cs, &b), Chain_Error.Bad_Coinbase_Value)
		expect_intact(t, &cs, op0, op1, "over-claiming coinbase")
	}

	// (3) a tx creating more than it spends, hidden behind a second tx's fee
	// and an under-claiming coinbase.
	{
		inflate := _audit_tx({op0}, subsidy0 + 10 * consensus.COIN)
		payer := _audit_tx({op1}, subsidy1 - 20 * consensus.COIN)
		b := _audit_block(102, prev, &params, subsidy, {inflate, payer}, 4)
		testing.expect_value(t, _audit_accept_quiet(&cs, &b), Chain_Error.Bad_Txns_In_Below_Out)
		expect_intact(t, &cs, op0, op1, "inputs below outputs")
	}

	// (4) the same coin spent twice by one tx.
	{
		tx := _audit_tx({op0, op0}, subsidy0 * 2)
		b := _audit_block(102, prev, &params, subsidy, {tx}, 5)
		testing.expect_value(t, _audit_accept_quiet(&cs, &b), Chain_Error.Consensus_Error)
		expect_intact(t, &cs, op0, op1, "duplicate inputs")
	}

	// After five rejected blocks, an honest block spending both coins connects.
	{
		tx := _audit_tx({op0, op1}, subsidy0 + subsidy1 - 5000)
		b := _audit_block(102, prev, &params, subsidy + 5000, {tx}, 6)
		testing.expect_value(t, _audit_accept_quiet(&cs, &b), Chain_Error.None)
		_, tip_h := chain_tip(&cs)
		testing.expect_value(t, tip_h, 102)
		_, f0 := coins_cache_get(&cs.coins, op0)
		testing.expect(t, !f0, "coin spent by the connected block must be gone")
	}
}

// Regression: serial script verification (--par=1, or auto on a 2-3 core box)
// with parallel prevout prefetch. The worker pool existed but its arenas did
// not, so every prefetch worker spun forever waiting for one and the node hung
// on the first block with uncached inputs. Also checks that completed-task
// records are discarded instead of accumulating for the life of the process.
@(test)
test_prefetch_with_serial_script_verification :: proc(t: ^testing.T) {
	dir := make_test_dir("prefetch_par1")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params, script_threads = 1, prevout_fetch_threads = 4)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	testing.expect_value(t, len(cs.arena_pool_arenas), 4)

	outpoints := make([]wire.Outpoint, 64, context.temp_allocator)
	for i in 0 ..< len(outpoints) {
		outpoints[i].hash[0] = u8(i + 1)
		outpoints[i].index = u32(i)
	}
	for _ in 0 ..< 50 {
		items := prefetch_utxos_parallel(&cs, &cs.verify_pool, outpoints, context.temp_allocator)
		testing.expect_value(t, len(items), len(outpoints))
		for it in items {
			testing.expect(t, !it.found, "no such coin exists")
		}
	}
	// 50 rounds x 4 tasks were dispatched; at most the last round's stragglers
	// may still be recorded.
	testing.expect(t, len(cs.verify_pool.tasks_done) <= 4, "completed pool tasks must not accumulate")
}

// Regression: re-adding an outpoint over a pending DB delete must not be
// Fresh. Reorg shape: a tx's output is in the DB; its block is disconnected
// (spend -> sentinel); the same tx is mined again in the new branch (add); a
// later block spends it before the next flush. With the re-add flagged Fresh
// that spend dropped the cache entry, the DB delete was lost, and the spent
// coin survived in the UTXO database.
@(test)
test_readded_coin_over_spent_sentinel_is_deleted_from_db :: proc(t: ^testing.T) {
	dir := make_test_dir("readd_sentinel")
	defer remove_test_dir(dir)
	cc, db, store := _make_test_coins_cache(dir)
	defer {
		coins_cache_destroy(&cc)
		storage.ldb_close(store)
		free(db)
		free(store)
	}

	op := wire.Outpoint{index = 3}
	op.hash[0] = 0xbb
	coin := storage.UTXO_Coin{height = 100, amount = 1_0000_0000, script = []byte{0x51}}

	// Created and flushed: the coin is in the DB.
	coins_cache_add(&cc, op, coin)
	testing.expect_value(t, coins_cache_flush(&cc, Hash256{}, 100), Chain_Error.None)
	_, in_db := storage.utxo_db_get(db, op, context.temp_allocator)
	testing.expect(t, in_db, "coin must be in the DB after the first flush")

	// Disconnect (spend), re-mine (add), spend again — all before a flush.
	_, s1 := coins_cache_spend(&cc, op)
	testing.expect(t, s1, "disconnect spends the coin")
	coins_cache_add(&cc, op, coin)
	_, s2 := coins_cache_spend(&cc, op)
	testing.expect(t, s2, "later block spends the re-added coin")

	testing.expect_value(t, coins_cache_flush(&cc, Hash256{}, 101), Chain_Error.None)
	_, still := storage.utxo_db_get(db, op, context.temp_allocator)
	testing.expect(t, !still, "a spent coin must not survive in the UTXO database")
}

// Regression: contextual header rules (Core ContextualCheckBlockHeader) were
// not enforced at all — timestamps at/before the median time past, far in the
// future, and obsolete versions were all accepted.
@(test)
test_contextual_header_rules :: proc(t: ^testing.T) {
	dir := make_test_dir("ctx_header")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	context.logger = log.nil_logger() // rejections log warnings

	prev := HASH_ZERO
	for i in 0 ..< 12 {
		block := make_chain_block(i, prev, &params)
		testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
		prev = wire.block_header_hash(&block.header)
	}
	tip := cs.block_index.entries[prev]
	mtp := get_median_time_past(tip)

	try :: proc(cs: ^Chain_State, params: ^consensus.Chain_Params, prev: Hash256, version: i32, timestamp: u32) -> Chain_Error {
		block := make_chain_block(12, prev, params)
		block.header.version = version
		block.header.timestamp = timestamp
		consensus.mine_block(&block, params)
		_, herr := accept_block_header(cs, &block.header)
		return herr
	}

	testing.expect_value(t, try(&cs, &params, prev, 0x20000000, mtp), Chain_Error.Time_Too_Old)
	testing.expect_value(t, try(&cs, &params, prev, 0x20000000, mtp - 1), Chain_Error.Time_Too_Old)
	far := u32(time.to_unix_seconds(time.now()) + MAX_FUTURE_BLOCK_TIME + 600)
	testing.expect_value(t, try(&cs, &params, prev, 0x20000000, far), Chain_Error.Time_Too_New)
	testing.expect_value(t, try(&cs, &params, prev, 1, mtp + 1), Chain_Error.Bad_Version)
	testing.expect_value(t, try(&cs, &params, prev, 3, mtp + 1), Chain_Error.Bad_Version)
	// The boundary: one second past the median time, current version.
	testing.expect_value(t, try(&cs, &params, prev, 0x20000000, mtp + 1), Chain_Error.None)
}

// --- BIP157/158 compact block filters ---

@(private = "file")
_cf_hex :: proc(s: string) -> []byte {
	out := make([]byte, len(s) / 2, context.temp_allocator)
	nib :: proc(c: u8) -> u8 {
		switch c {
		case '0' ..= '9': return c - '0'
		case 'a' ..= 'f': return c - 'a' + 10
		case 'A' ..= 'F': return c - 'A' + 10
		}
		return 0
	}
	for i in 0 ..< len(out) {
		out[i] = nib(s[2 * i]) << 4 | nib(s[2 * i + 1])
	}
	return out
}

// Display-order (big-endian) hex → internal byte order.
@(private = "file")
_cf_hash :: proc(s: string) -> Hash256 {
	b := _cf_hex(s)
	h: Hash256
	for i in 0 ..< 32 {
		h[i] = b[31 - i]
	}
	return h
}

// The official BIP158 test vectors (bips/bip-0158/testnet-19.json): for each
// block, the serialized basic filter AND the filter header must match byte for
// byte. This is what makes our filters interchangeable with every other
// implementation's — a light client cross-checks filter headers between peers.
// Before this, filters were stored without the element-count prefix, so every
// filter hash and header we produced was wrong, and blocks with no elements
// got a zero filter hash instead of sha256d(0x00).
@(test)
test_bip158_official_vectors :: proc(t: ^testing.T) {
	src := #location().file_path
	base := src[:strings.last_index(src, "/")]
	raw, rerr := os.read_entire_file(fmt.tprintf("%s/testdata/bip158_testnet-19.json", base), context.temp_allocator)
	if rerr != nil {
		testing.expect(t, false, "failed to read testdata/bip158_testnet-19.json")
		return
	}
	root, jerr := json.parse(raw, allocator = context.temp_allocator)
	testing.expect(t, jerr == nil, "vector file must parse")
	rows := root.(json.Array)
	checked := 0
	for row in rows[1:] {
		v := row.(json.Array)
		height := int(v[0].(json.Float))
		want_hash := _cf_hash(string(v[1].(json.String)))
		r := wire.reader_init(_cf_hex(string(v[2].(json.String))))
		block, berr := wire.deserialize_block(&r, context.temp_allocator)
		testing.expectf(t, berr == .None, "height %d: block must decode", height)
		block_hash := wire.block_header_hash(&block.header)
		testing.expectf(t, block_hash == want_hash, "height %d: block hash", height)

		prevs := v[3].(json.Array)
		spent := make([][]byte, len(prevs), context.temp_allocator)
		for p, i in prevs {
			spent[i] = _cf_hex(string(p.(json.String)))
		}
		want_filter := _cf_hex(string(v[5].(json.String)))
		filter, filter_hash, n := build_basic_filter(&block, block_hash, spent, context.temp_allocator)
		testing.expectf(t, slice.equal(filter, want_filter), "height %d: filter mismatch (got %x)", height, filter)
		header := compute_filter_header(filter_hash, _cf_hash(string(v[4].(json.String))))
		testing.expectf(t, header == _cf_hash(string(v[6].(json.String))), "height %d: filter header mismatch", height)

		// Every element we put in must match; N round-trips through the prefix.
		gn, _, ok := crypto.gcs_filter_split(filter)
		testing.expectf(t, ok && gn == n, "height %d: element count prefix", height)
		for s in spent {
			if len(s) > 0 {
				testing.expectf(t, crypto.gcs_filter_match_any(block_hash, filter, [][]byte{s}), "height %d: spent script must match", height)
			}
		}
		checked += 1
	}
	testing.expect_value(t, checked, 10)
}

@(private = "file")
_cf_build_chain :: proc(t: ^testing.T, cs: ^Chain_State, params: ^consensus.Chain_Params) {
	prev := HASH_ZERO
	cb0: Hash256
	for h in 0 ..< 104 {
		b: wire.Block
		if h == 102 {
			// Spend coinbase 0 → the filter must include the SPENT script,
			// which the catch-up path can only get from the undo record.
			tx := _audit_tx({{hash = cb0, index = 0}}, 1000)
			b = _audit_block(h, prev, params, consensus.get_block_subsidy(h, params), {tx}, 1)
		} else {
			b = make_chain_block(h, prev, params)
		}
		testing.expect_value(t, _audit_accept_quiet(cs, &b), Chain_Error.None)
		if h == 0 {
			cb := b.txs[0]
			cb0 = wire.tx_id(&cb)
		}
		prev = wire.block_header_hash(&b.header)
		free_all(context.temp_allocator)
	}
}

@(private = "file")
_cf_open :: proc(t: ^testing.T, cs: ^Chain_State, dir: string) {
	fdb := new(storage.Filter_DB)
	res, err := storage.filter_db_open(dir)
	testing.expect_value(t, err, storage.Storage_Error.None)
	fdb^ = res
	cs.filter_db = fdb // chain_state_destroy closes + frees it
}

// Switching --blockfilterindex on for a datadir that already has blocks must
// produce exactly the index a node that had it on from genesis has. Before the
// catch-up existed, the first block connected after enabling chained onto an
// all-zero previous header, so every filter header served from then on was
// wrong and everything below was simply missing.
@(test)
test_blockfilter_index_catchup_matches_live :: proc(t: ^testing.T) {
	params := consensus.REGTEST_PARAMS
	params.assumevalid_height = 1_000_000

	// A: index on from the start.
	dir_a := strings.clone(make_test_dir("cf_live")) // outlives the per-block free_all(temp)
	defer delete(dir_a)
	defer remove_test_dir(dir_a)
	a: Chain_State
	testing.expect_value(t, chain_state_init(&a, dir_a, &params), Chain_Error.None)
	defer chain_state_destroy(&a)
	_cf_open(t, &a, dir_a)
	testing.expect(t, blockfilter_index_catchup(&a), "empty chain: nothing to build")
	_cf_build_chain(t, &a, &params)
	testing.expect(t, a.filter_index_synced, "live index stays synced")

	// B: same chain, index enabled afterwards.
	dir_b := strings.clone(make_test_dir("cf_late")) // outlives the per-block free_all(temp)
	defer delete(dir_b)
	defer remove_test_dir(dir_b)
	b: Chain_State
	testing.expect_value(t, chain_state_init(&b, dir_b, &params), Chain_Error.None)
	defer chain_state_destroy(&b)
	_cf_build_chain(t, &b, &params)
	_cf_open(t, &b, dir_b)
	testing.expect(t, !b.filter_index_synced, "not servable before catch-up")
	testing.expect(t, blockfilter_index_catchup(&b), "catch-up must succeed")
	testing.expect(t, b.filter_index_synced, "servable after catch-up")

	testing.expect_value(t, len(b.active_chain), len(a.active_chain))
	spent_block_n: u64
	for h in 0 ..< len(a.active_chain) {
		hash := a.active_chain[h]
		testing.expectf(t, b.active_chain[h] == hash, "height %d: chains must be identical", h)
		ha, fa := storage.filter_db_get_header(a.filter_db, hash)
		hb, fb := storage.filter_db_get_header(b.filter_db, hash)
		testing.expectf(t, fa && fb && ha == hb, "height %d: filter header differs between live and catch-up", h)
		xa, xfa := storage.filter_db_get_hash(a.filter_db, hash)
		xb, xfb := storage.filter_db_get_hash(b.filter_db, hash)
		testing.expectf(t, xfa && xfb && xa == xb, "height %d: filter hash", h)
		flt, ff := storage.filter_db_get_filter(b.filter_db, hash, context.temp_allocator)
		testing.expectf(t, ff && crypto.sha256d(flt) == xb, "height %d: stored hash must be sha256d(filter)", h)
		if h == 102 {
			spent_block_n, _, _ = crypto.gcs_filter_split(flt)
		}
	}
	// Block 102: coinbase output + OP_TRUE output + the spent coinbase script.
	testing.expect(t, spent_block_n >= 2, "block with a spend must include the spent script")

	best, best_h, found := storage.filter_db_best(b.filter_db)
	testing.expect(t, found && best_h == 103 && best == b.active_chain[103], "best marker at the tip")

	// A second catch-up is a no-op; an index whose marker is gone but whose
	// records are intact rebuilds to the same headers.
	testing.expect(t, blockfilter_index_catchup(&b), "idempotent")
	tip_hdr, _ := storage.filter_db_get_header(b.filter_db, b.active_chain[103])
	tip_hdr_a, _ := storage.filter_db_get_header(a.filter_db, a.active_chain[103])
	testing.expect(t, tip_hdr == tip_hdr_a, "tip filter header")
}

// A header batch is "invalid" (proof the sender is misbehaving) only for what
// no honest node would send. Unknown parents, duplicates and timestamps in our
// future must NOT count — punishing those would cut us off from honest peers.
@(test)
test_header_batch_reports_only_provable_misbehaviour :: proc(t: ^testing.T) {
	context.logger = log.nil_logger()
	dir := strings.clone(make_test_dir("hdr_misbehave"))
	defer delete(dir)
	defer remove_test_dir(dir)
	params := consensus.REGTEST_PARAMS
	params.assumevalid_height = 1_000_000
	cs: Chain_State
	testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
	defer chain_state_destroy(&cs)

	prev := HASH_ZERO
	last: wire.Block_Header
	for h in 0 ..< 12 {
		b := make_chain_block(h, prev, &params)
		testing.expect_value(t, accept_block(&cs, &b), Chain_Error.None)
		prev = wire.block_header_hash(&b.header)
		last = b.header
	}

	good := make_chain_block(12, prev, &params).header
	{ // honest: a valid new header, then the same one again (duplicate)
		n, _, invalid := accept_block_headers_batch(&cs, {good})
		testing.expect(t, n == 1 && !invalid, "valid header")
		n, _, invalid = accept_block_headers_batch(&cs, {good})
		testing.expect(t, n == 0 && !invalid, "duplicate is not misbehaviour")
	}
	{ // honest: parent we have never heard of
		orphan := good
		orphan.prev_hash[5] ~= 0xFF
		_mine_hdr(&orphan, &params)
		_, _, invalid := accept_block_headers_batch(&cs, {orphan})
		testing.expect(t, !invalid, "unknown parent is not misbehaviour")
	}
	{ // honest (maybe our clock is wrong): three hours in the future
		future := good
		future.timestamp = u32(time.to_unix_seconds(time.now())) + 3 * 3600
		_mine_hdr(&future, &params)
		n, _, invalid := accept_block_headers_batch(&cs, {future})
		testing.expect(t, n == 0 && !invalid, "future timestamp is rejected but not misbehaviour")
	}
	{ // misbehaviour: timestamp at/below median-time-past
		old := good
		old.timestamp = last.timestamp - 100_000
		_mine_hdr(&old, &params)
		n, _, invalid := accept_block_headers_batch(&cs, {old})
		testing.expect(t, n == 0 && invalid, "time-too-old header is misbehaviour")
	}
	{ // misbehaviour: wrong difficulty bits
		bits := good
		bits.timestamp += 1
		bits.bits = 0x207ffffe
		_mine_hdr(&bits, &params)
		n, _, invalid := accept_block_headers_batch(&cs, {bits})
		testing.expect(t, n == 0 && invalid, "wrong difficulty is misbehaviour")
	}
}

@(private = "file")
_mine_hdr :: proc(hdr: ^wire.Block_Header, params: ^consensus.Chain_Params) {
	b := wire.Block{header = hdr^}
	consensus.mine_block(&b, params)
	hdr^ = b.header
}

// eCash difficulty over a synthetic header chain with the fork scaled down:
// fork reset → 288-block damped retargets with shared window endpoints →
// per-block ASERT. Mirrors the reference's asert_mainnet_activation test.
@(test)
test_ecash_next_work_required :: proc(t: ^testing.T) {
	params := consensus.MAINNET_PARAMS
	params.ecash_height = 2016
	params.ecash_fork_bits = 0x1901a6e1
	params.ecash_asert_height = 2016 + 3 * 288
	cs: Chain_State
	cs.params = &params

	N :: 2016 + 3 * 288 + 4
	entries := make([]Block_Index_Entry, N, context.temp_allocator)
	spacing := make([]u32, N, context.temp_allocator)
	for i in 0 ..< N { spacing[i] = 600 }
	// Second eCash window (blocks 2304..2591) runs at double speed.
	for i in 2305 ..= 2592 { spacing[i] = 300 }
	// The last pre-ASERT block arrives 2 days late.
	spacing[params.ecash_asert_height - 1] = 600 + 172_800

	entries[0] = {height = 0, bits = 0x1d00ffff, timestamp = 1_700_000_000}
	for h in 1 ..< N {
		e := &entries[h]
		e.height = h
		e.prev = &entries[h - 1]
		e.timestamp = entries[h - 1].timestamp + spacing[h]
		e.bits = get_next_work_required(&cs, e.prev, e.timestamp)
	}

	// Before the fork: Bitcoin's rule (on-schedule → unchanged).
	testing.expect_value(t, entries[2015].bits, u32(0x1d00ffff))
	// The fork block carries exactly the fork bits, whatever the retarget says.
	testing.expect_value(t, entries[2016].bits, u32(0x1901a6e1))
	// Inside a 288 window nothing changes.
	testing.expect_value(t, entries[2017].bits, u32(0x1901a6e1))
	testing.expect_value(t, entries[2303].bits, u32(0x1901a6e1))
	// First eCash retarget (2304): window is [2016, 2303] — it may not reach
	// before the fork — 287 intervals on schedule: target * (6T + 287*600) / 7T.
	want1 := consensus.calculate_next_work_required_ecash(entries[2016].timestamp, entries[2303].timestamp, 0x1901a6e1, &params)
	testing.expect_value(t, entries[2304].bits, want1)
	testing.expect(t, entries[2304].bits != 0x1901a6e1, "287 on-time intervals measure slightly fast")
	// Second retarget (2592): window shares the previous endpoint → [2303, 2591].
	want2 := consensus.calculate_next_work_required_ecash(entries[2303].timestamp, entries[2591].timestamp, entries[2591].bits, &params)
	testing.expect_value(t, entries[2592].bits, want2)
	t_old := consensus.bits_to_target(entries[2591].bits)
	t_new := consensus.bits_to_target(entries[2592].bits)
	testing.expect(t, consensus.u256_compare(t_new, t_old) < 0, "blocks came fast → target must drop")

	// ASERT: anchor = last pre-ASERT block; the first ASERT block sees the
	// anchor 2 days (one half-life) late → exactly double the anchor target.
	a := params.ecash_asert_height
	anchor_bits := entries[a - 1].bits
	doubled := consensus.target_to_bits(consensus.u256_shl(consensus.bits_to_target(anchor_bits), 1))
	testing.expect_value(t, entries[a].bits, doubled)
	// One on-time block later it stays doubled.
	testing.expect_value(t, entries[a + 1].bits, doubled)
	testing.expect_value(t, entries[a + 2].bits, doubled)
	// And it does not depend on the candidate's own timestamp.
	testing.expect_value(t, get_next_work_required(&cs, &entries[a], entries[a].timestamp + 999_999), doubled)

	// A branch with no anchor parent cannot produce valid bits.
	orphan := Block_Index_Entry{height = a, bits = doubled, timestamp = 1}
	testing.expect_value(t, get_next_work_required(&cs, &orphan, 2), u32(0))

	// The same heights under plain Bitcoin params: none of it applies.
	btc := consensus.MAINNET_PARAMS
	cs.params = &btc
	btc_2016 := consensus.calculate_next_work_required(entries[0].timestamp, entries[2015].timestamp, 0x1d00ffff, &btc)
	testing.expect_value(t, get_next_work_required(&cs, &entries[2015], entries[2016].timestamp), btc_2016)
	testing.expect(t, btc_2016 != 0x1901a6e1, "Bitcoin does not reset difficulty at the fork height")
	testing.expect_value(t, get_next_work_required(&cs, &entries[2303], 0), entries[2303].bits)
	testing.expect_value(t, get_next_work_required(&cs, &entries[2879], 0), entries[2879].bits) // no ASERT, no 288 retarget
}

// invalidateblock rolls the chain back to the parent and keeps the node off
// that block; reconsiderblock brings the chain back. Block events are
// reported for every disconnect and reconnect.
_Test_Events :: struct {
	connected:    int,
	disconnected: int,
}

@(test)
test_invalidate_and_reconsider_block :: proc(t: ^testing.T) {
	dir := make_test_dir("invalidate")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params, dc_mode = .Track)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	events: _Test_Events
	cs.block_event_user = &events
	cs.block_event = proc(user: rawptr, hash: Hash256, block: ^wire.Block, connected: bool) {
		ev := cast(^_Test_Events)user
		if connected { ev.connected += 1 } else { ev.disconnected += 1 }
	}

	hashes: [6]Hash256
	prev_hash := HASH_ZERO
	for i in 0 ..< 6 {
		// Block 4 carries a sidechain proposal, so the drivechain state must
		// follow the chain down and back up.
		block := i == 4 ? make_dc_block(i, prev_hash, &params, [][]byte{_dc_m1_payload(3)}) : make_chain_block(i, prev_hash, &params)
		testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
		prev_hash = wire.block_header_hash(&block.header)
		hashes[i] = prev_hash
	}
	testing.expect_value(t, events.connected, 6)
	testing.expect_value(t, len(cs.dc_state.proposals), 1)
	utxos_before := cs.coins.stat_count

	target := cs.block_index.entries[hashes[3]]
	testing.expect_value(t, invalidate_block(&cs, target), Chain_Error.None)
	tip_hash, tip_height := chain_tip(&cs)
	testing.expect_value(t, tip_height, 2)
	testing.expect_value(t, tip_hash, hashes[2])
	testing.expect_value(t, events.disconnected, 3)
	testing.expect_value(t, len(cs.dc_state.proposals), 0)
	for i in 3 ..= 5 {
		e := cs.block_index.entries[hashes[i]]
		testing.expect(t, .Failed in e.status && .Valid_Chain not_in e.status, "block and descendants marked invalid")
	}
	testing.expect(t, .Failed not_in cs.block_index.entries[hashes[2]].status, "parent untouched")
	testing.expect_value(t, cs.block_index.best_header.hash, hashes[2])
	// The invalid branch is not picked up again by the normal connect path.
	n, _ := connect_pending_blocks(&cs)
	testing.expect_value(t, n, 0)
	// Genesis cannot be invalidated.
	testing.expect(t, invalidate_block(&cs, cs.block_index.entries[hashes[0]]) != .None, "genesis refused")

	testing.expect_value(t, reconsider_block(&cs, target), Chain_Error.None)
	tip_hash, tip_height = chain_tip(&cs)
	testing.expect_value(t, tip_height, 5)
	testing.expect_value(t, tip_hash, hashes[5])
	testing.expect_value(t, events.connected, 9)
	testing.expect_value(t, len(cs.dc_state.proposals), 1)
	testing.expect_value(t, cs.coins.stat_count, utxos_before)
	for i in 3 ..= 5 {
		e := cs.block_index.entries[hashes[i]]
		testing.expect(t, .Failed not_in e.status && .Valid_Chain in e.status, "marks removed, back on the chain")
	}
}

// Rolling the chain back must leave the UTXO DATABASE exactly as it was at
// that height — including when the blocks being undone were already flushed
// and evicted from the cache.
@(test)
test_invalidate_leaves_no_ghost_coins :: proc(t: ^testing.T) {
	dir := make_test_dir("ghost_coins")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	hashes: [30]Hash256
	prev_hash := HASH_ZERO
	at_six: storage.UTXO_Set_Stats
	for i in 0 ..< 30 {
		block := make_chain_block(i, prev_hash, &params)
		testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
		prev_hash = wire.block_header_hash(&block.header)
		hashes[i] = prev_hash
		if i == 6 {
			testing.expect(t, flush_chainstate(&cs), "flush at 6")
			at_six = storage.utxo_db_scan_set(cs.coins.db, true)
		}
		if i == 20 {
			testing.expect(t, flush_chainstate(&cs), "flush at 20") // 7..20 on disk, 21..29 cache-only
		}
	}

	testing.expect_value(t, invalidate_block(&cs, cs.block_index.entries[hashes[7]]), Chain_Error.None)
	_, tip_height := chain_tip(&cs)
	testing.expect_value(t, tip_height, 6)
	after := storage.utxo_db_scan_set(cs.coins.db, true)
	testing.expect_value(t, after.txouts, at_six.txouts)
	testing.expect_value(t, after.total_amount, at_six.total_amount)
	testing.expect_value(t, after.hash, at_six.hash)
}

// Undoing a block that creates a coin and spends it again (tx2 spends tx1's
// output, both in the block) must not leave that coin behind. disconnect_block
// used to remove the block's outputs first and restore its spent inputs
// second, so the in-block coin was restored after its removal had already
// been attempted — a ghost UTXO (found on signet: 10,812 of them after a
// 3,712-block rollback, 280,032 BTC that never existed at that height).
@(test)
test_disconnect_block_with_in_block_spend :: proc(t: ^testing.T) {
	dir := make_test_dir("in_block_spend")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	params.assumevalid_height = 400 // UTXO bookkeeping only: skip scripts (dummy sigs)
	cs: Chain_State
	err := chain_state_init(&cs, dir, &params)
	testing.expect_value(t, err, Chain_Error.None)
	defer chain_state_destroy(&cs)

	prev_hash := HASH_ZERO
	cb0_txid: Hash256
	for i in 0 ..< 101 {
		block := make_chain_block(i, prev_hash, &params)
		if i == 0 {
			cb0_txid = wire.tx_id(&block.txs[0])
		}
		testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
		prev_hash = wire.block_header_hash(&block.header)
	}
	testing.expect(t, flush_chainstate(&cs), "flush at 100")
	before := storage.utxo_db_scan_set(cs.coins.db, true)
	stat_count_before := cs.coins.stat_count
	stat_amount_before := cs.coins.stat_amount

	// Block 101: coinbase, tx1 (spends block 0's coinbase), tx2 (spends tx1).
	spend :: proc(prev: wire.Outpoint, value: i64) -> wire.Tx {
		ins := make([]wire.Tx_In, 1, context.temp_allocator)
		ins[0] = wire.Tx_In{previous_output = prev, script_sig = make([]byte, 0, context.temp_allocator), sequence = 0xffffffff}
		outs := make([]wire.Tx_Out, 1, context.temp_allocator)
		spk := make([]byte, 1, context.temp_allocator)
		spk[0] = 0x51 // OP_TRUE
		outs[0] = wire.Tx_Out{value = value, script_pubkey = spk}
		return wire.Tx{version = 1, inputs = ins, outputs = outs, locktime = 0}
	}
	subsidy := consensus.get_block_subsidy(0, &params)
	tx1 := spend(wire.Outpoint{hash = cb0_txid, index = 0}, subsidy)
	tx2 := spend(wire.Outpoint{hash = wire.tx_id(&tx1), index = 0}, subsidy)
	txs := make([]wire.Tx, 3, context.temp_allocator)
	txs[0] = consensus.make_coinbase(101, value = consensus.get_block_subsidy(101, &params))
	txs[1] = tx1
	txs[2] = tx2
	ids := make([]crypto.Hash256, 3, context.temp_allocator)
	for i in 0 ..< 3 {
		ids[i] = wire.tx_id(&txs[i])
	}
	block := wire.Block {
		header = wire.Block_Header {
			version     = 0x20000000,
			prev_hash   = prev_hash,
			merkle_root = crypto.merkle_root(ids),
			timestamp   = u32(1231006505 + 101),
			bits        = params.pow_limit_bits,
		},
		txs = txs,
	}
	consensus.mine_block(&block, &params)
	testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
	testing.expect(t, flush_chainstate(&cs), "flush at 101")

	entry := cs.block_index.entries[wire.block_header_hash(&block.header)]
	testing.expect_value(t, invalidate_block(&cs, entry), Chain_Error.None)
	after := storage.utxo_db_scan_set(cs.coins.db, true)
	testing.expect_value(t, after.txouts, before.txouts)
	testing.expect_value(t, after.total_amount, before.total_amount)
	testing.expect_value(t, after.hash, before.hash)
	// The rolling statistics must agree too.
	testing.expect_value(t, cs.coins.stat_count, stat_count_before)
	testing.expect_value(t, cs.coins.stat_amount, stat_amount_before)
	_, tx1_out_exists := coins_cache_get(&cs.coins, wire.Outpoint{hash = wire.tx_id(&tx1), index = 0})
	testing.expect(t, !tx1_out_exists, "the in-block coin is gone")
}

// The coin statistics index against the UTXO database: after every step the
// index's MuHash and totals must describe the same set a full scan finds.
// (In this test chain block 0 is connected like any block, so its coinbase is
// in the database; the index follows Core and counts genesis as unspendable —
// the comparison adds that one coin back.)
@(test)
test_coin_stats_index_matches_utxo_set :: proc(t: ^testing.T) {
	dir := make_test_dir("coinstats")
	defer remove_test_dir(dir)

	params := consensus.REGTEST_PARAMS
	params.assumevalid_height = 400
	cs: Chain_State
	testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
	defer chain_state_destroy(&cs)

	ix, ix_ok := coin_stats_index_open(dir)
	testing.expect(t, ix_ok, "index opens")
	cs.coin_stats = ix
	testing.expect(t, coin_stats_index_catchup(&cs), "empty catch-up")

	subsidy := consensus.get_block_subsidy(0, &params)
	prev_hash := HASH_ZERO
	// Block 0's coinbase output, copied: catch-up frees the temp allocator.
	Genesis_Coin :: struct {
		txid:   Hash256,
		value:  i64,
		script: [dynamic]byte,
	}
	cb0: Genesis_Coin
	defer delete(cb0.script)
	cb1_txid: Hash256
	for i in 0 ..< 101 {
		block := make_chain_block(i, prev_hash, &params)
		if i == 0 {
			cb0.txid = wire.tx_id(&block.txs[0])
			cb0.value = block.txs[0].outputs[0].value
			append(&cb0.script, ..block.txs[0].outputs[0].script_pubkey)
		}
		if i == 1 { cb1_txid = wire.tx_id(&block.txs[0]) }
		testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
		prev_hash = wire.block_header_hash(&block.header)
	}

	// index == scan, once block 0's coinbase is added to the index's set.
	check :: proc(t: ^testing.T, cs: ^Chain_State, cb0: ^Genesis_Coin, what: string) {
		testing.expect(t, flush_chainstate(cs), "flush")
		scan := storage.utxo_db_scan_set(cs.coins.db, false, true)
		ix := cs.coin_stats
		testing.expectf(t, coin_stats_index_synced(cs), "%s: index synced", what)
		mu := ix.mu
		buf := make([dynamic]byte, 0, 128, context.temp_allocator)
		crypto.muhash_insert(&mu, _coin_bytes(&buf, wire.Outpoint{hash = cb0.txid, index = 0}, 0, true, cb0.value, cb0.script[:]))
		testing.expectf(t, crypto.muhash_finalize(&mu) == scan.muhash, "%s: muhash matches the scan", what)
		testing.expectf(t, ix.cur.txouts + 1 == scan.txouts, "%s: txouts %d vs scan %d", what, ix.cur.txouts, scan.txouts)
		testing.expectf(t, ix.cur.total_amount + cb0.value == scan.total_amount, "%s: total_amount", what)
		testing.expectf(t, ix.cur.bogosize + u64(50 + len(cb0.script)) == scan.bogosize, "%s: bogosize", what)
		// Every satoshi of subsidy is either in the set or accounted unspendable.
		r := ix.cur
		unspendable := r.unspendables_genesis + r.unspendables_bip30 + r.unspendables_scripts + r.unspendables_unclaimed
		testing.expectf(t, r.total_amount + unspendable == r.total_subsidy, "%s: amount + unspendable == subsidy", what)
	}
	check(t, &cs, &cb0, "height 100")
	at_100 := ix.cur
	testing.expect_value(t, ix.best_height, 100)
	testing.expect_value(t, at_100.unspendables_genesis, subsidy)

	// Block 101: tx1 spends block 1's coinbase; tx2 spends tx1 (in-block
	// spend), burns 600 in an OP_RETURN and pays a 400 fee the coinbase does
	// not claim.
	mk :: proc(prev: wire.Outpoint, values: []i64, scripts: [][]byte) -> wire.Tx {
		ins := make([]wire.Tx_In, 1, context.temp_allocator)
		ins[0] = wire.Tx_In{previous_output = prev, script_sig = make([]byte, 0, context.temp_allocator), sequence = 0xffffffff}
		outs := make([]wire.Tx_Out, len(values), context.temp_allocator)
		for v, i in values {
			outs[i] = wire.Tx_Out{value = v, script_pubkey = scripts[i]}
		}
		return wire.Tx{version = 1, inputs = ins, outputs = outs, locktime = 0}
	}
	op_true := []byte{0x51}
	op_return := []byte{0x6a}
	tx1 := mk(wire.Outpoint{hash = cb1_txid, index = 0}, {subsidy}, {op_true})
	tx2 := mk(wire.Outpoint{hash = wire.tx_id(&tx1), index = 0}, {subsidy - 1000, 600}, {op_true, op_return})
	txs := make([]wire.Tx, 3, context.temp_allocator)
	txs[0] = consensus.make_coinbase(101, value = consensus.get_block_subsidy(101, &params))
	txs[1] = tx1
	txs[2] = tx2
	ids := make([]crypto.Hash256, 3, context.temp_allocator)
	for i in 0 ..< 3 {
		ids[i] = wire.tx_id(&txs[i])
	}
	block := wire.Block {
		header = wire.Block_Header {
			version     = 0x20000000,
			prev_hash   = prev_hash,
			merkle_root = crypto.merkle_root(ids),
			timestamp   = u32(1231006505 + 101),
			bits        = params.pow_limit_bits,
		},
		txs = txs,
	}
	consensus.mine_block(&block, &params)
	testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
	block_hash := wire.block_header_hash(&block.header) // `block` itself is temp memory
	check(t, &cs, &cb0, "height 101")
	at_101 := ix.cur
	testing.expect_value(t, at_101.unspendables_scripts - at_100.unspendables_scripts, i64(600))
	testing.expect_value(t, at_101.unspendables_unclaimed - at_100.unspendables_unclaimed, i64(400))
	testing.expect_value(t, at_101.prevout_spent - at_100.prevout_spent, u128(2 * subsidy))
	testing.expect_value(t, at_101.new_outputs_ex_coinbase - at_100.new_outputs_ex_coinbase, u128(2 * subsidy - 1000))
	testing.expect_value(t, at_101.txouts, at_100.txouts + 1) // +coinbase +tx2 -cb1 (tx1's output came and went)

	// Historical lookup, and a restart that finds the index already current.
	rec, found := coin_stats_index_lookup(&cs, cs.active_chain[100], 100)
	testing.expect(t, found && rec == at_100, "record for height 100")
	testing.expect(t, coin_stats_index_catchup(&cs), "catch-up with nothing to do")
	testing.expect(t, ix.cur == at_101 && ix.best_height == 101, "state reloaded from disk")

	// Rebuilding from the block files gives the same records as the hooks did.
	testing.expect_value(t, storage.coin_stats_db_reset(&ix.db), storage.Storage_Error.None)
	testing.expect(t, coin_stats_index_catchup(&cs), "rebuild from block files")
	testing.expect(t, ix.cur == at_101, "rebuilt record equals the incremental one")
	rec, found = coin_stats_index_lookup(&cs, cs.active_chain[100], 100)
	testing.expect(t, found && rec == at_100, "rebuilt record for height 100")

	// Disconnect: back to exactly the height-100 state; the block's record
	// stays reachable by hash.
	entry := cs.block_index.entries[block_hash]
	testing.expect_value(t, invalidate_block(&cs, entry), Chain_Error.None)
	testing.expect(t, ix.cur == at_100 && ix.best_height == 100, "reverted to height 100")
	check(t, &cs, &cb0, "after disconnect")
	rec, found = coin_stats_index_lookup(&cs, entry.hash, 101)
	testing.expect(t, found && rec == at_101, "reorged-out block still answers by hash")

	// The chain moved while the index was off: catch-up rewinds it.
	testing.expect_value(t, reconsider_block(&cs, entry), Chain_Error.None)
	testing.expect(t, ix.cur == at_101, "reconnected")
	cs.coin_stats = nil
	testing.expect_value(t, invalidate_block(&cs, entry), Chain_Error.None)
	cs.coin_stats = ix
	testing.expect(t, coin_stats_index_catchup(&cs), "catch-up rewinds")
	testing.expect(t, ix.cur == at_100 && ix.best_height == 100, "rewound to height 100")
	check(t, &cs, &cb0, "after rewind")
}

// --- 2026-12-30: forks, off-tip blocks and recovery ---

// NOTE: test blocks live in the temp allocator, which a restart's recovery
// resets — take the txids BEFORE reopening the chain state.
_coin_exists :: proc(cs: ^Chain_State, txid: Hash256) -> bool {
	_, found := coins_cache_get(&cs.coins, wire.Outpoint{hash = txid, index = 0})
	return found
}

_cb_exists :: proc(cs: ^Chain_State, block: ^wire.Block) -> bool {
	_, found := coins_cache_get(&cs.coins, wire.Outpoint{hash = wire.tx_id(&block.txs[0]), index = 0})
	return found
}

// A block handed to accept_block that does not extend the tip (submitblock
// with a competing block) must be stored, not applied on top of the tip.
@(test)
test_accept_block_off_tip_is_stored_then_reorged :: proc(t: ^testing.T) {
	dir := make_test_dir("offtip")
	defer remove_test_dir(dir)
	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
	defer chain_state_destroy(&cs)

	prev := HASH_ZERO
	a: [3]wire.Block
	for i in 0 ..< 3 {
		a[i] = make_chain_block(i, prev, &params)
		testing.expect_value(t, accept_block(&cs, &a[i]), Chain_Error.None)
		prev = wire.block_header_hash(&a[i].header)
	}
	a_tip, _ := chain_tip(&cs)
	fork := cs.active_chain[0]

	// A competing block at height 1: same work as A1, so no reorg.
	s1 := make_chain_block(1, fork, &params, t_off = 4242)
	testing.expect_value(t, accept_block(&cs, &s1), Chain_Error.None)
	tip, h := chain_tip(&cs)
	testing.expect_value(t, h, 2)
	testing.expect(t, tip == a_tip, "tip must not move for a side-branch block")
	testing.expect(t, !_cb_exists(&cs, &s1), "side-branch coinbase must not enter the UTXO set")
	testing.expect(t, _cb_exists(&cs, &a[2]), "active chain untouched")
	testing.expect_value(t, accept_block(&cs, &s1), Chain_Error.Block_Already_Known)

	// Extend the side branch past A: the third block makes it heavier.
	s2 := make_chain_block(2, wire.block_header_hash(&s1.header), &params, t_off = 4242)
	testing.expect_value(t, accept_block(&cs, &s2), Chain_Error.None)
	_, h = chain_tip(&cs)
	testing.expect_value(t, h, 2)
	testing.expect(t, !_cb_exists(&cs, &s2), "equal work: still not connected")
	s3 := make_chain_block(3, wire.block_header_hash(&s2.header), &params, t_off = 4242)
	testing.expect_value(t, accept_block(&cs, &s3), Chain_Error.None)
	tip, h = chain_tip(&cs)
	testing.expect_value(t, h, 3)
	testing.expect(t, tip == wire.block_header_hash(&s3.header), "heavier side branch becomes the chain")
	testing.expect(t, _cb_exists(&cs, &s1) && _cb_exists(&cs, &s3), "side branch connected")
	testing.expect(t, !_cb_exists(&cs, &a[1]) && !_cb_exists(&cs, &a[2]), "old branch disconnected")

	// connect_block itself refuses a block that is not the tip's child.
	stray := make_chain_block(2, wire.block_header_hash(&a[1].header), &params, t_off = 99)
	e, herr := accept_block_header(&cs, &stray.header)
	testing.expect_value(t, herr, Chain_Error.None)
	testing.expect_value(t, connect_block(&cs, &stray, e), Chain_Error.Invalid_Prev_Block)
}

// After a reorg and a restart the node must be on the branch its UTXO set
// belongs to, with the old branch no longer marked connected.
@(test)
test_restart_after_reorg :: proc(t: ^testing.T) {
	dir := make_test_dir("reorg_restart")
	defer remove_test_dir(dir)
	params := consensus.REGTEST_PARAMS

	a: [3]wire.Block
	a_txid: [3]Hash256
	b_tip: Hash256
	old_hashes: [2]Hash256
	{
		cs: Chain_State
		testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
		prev := HASH_ZERO
		for i in 0 ..< 3 {
			a[i] = make_chain_block(i, prev, &params)
			a_txid[i] = wire.tx_id(&a[i].txs[0])
			testing.expect_value(t, accept_block(&cs, &a[i]), Chain_Error.None)
			prev = wire.block_header_hash(&a[i].header)
		}
		old_hashes = {wire.block_header_hash(&a[1].header), wire.block_header_hash(&a[2].header)}
		b_tip = _store_branch(t, &cs, &params, 1, cs.active_chain[0], 3, t_off = 5151)
		testing.expect_value(t, activate_best_chain(&cs), Chain_Error.None)
		tip, _ := chain_tip(&cs)
		testing.expect(t, tip == b_tip, "reorged to B")

		// What an older version left behind: the old branch still marked.
		for hsh in old_hashes {
			e := cs.block_index.entries[hsh]
			e.status += {.Valid_Chain}
			storage.index_db_put(&cs.index_db, block_index_to_record(e))
		}
		chain_state_destroy(&cs)
	}
	{
		cs: Chain_State
		testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
		defer chain_state_destroy(&cs)
		tip, h := chain_tip(&cs)
		testing.expect_value(t, h, 3)
		testing.expect(t, tip == b_tip, "restart stays on the reorged branch")
		for hsh in old_hashes {
			testing.expect(t, .Valid_Chain not_in cs.block_index.entries[hsh].status, "old branch no longer marked connected")
		}
		testing.expect(t, !_coin_exists(&cs, a_txid[2]), "old branch coin absent")
		testing.expect(t, _coin_exists(&cs, a_txid[0]), "shared coin present")
	}
}

// Killed before the first UTXO flush: the index says blocks are connected,
// the UTXO database is empty. The chain must be replayed from the block files.
@(test)
test_recovery_when_nothing_was_ever_flushed :: proc(t: ^testing.T) {
	dir := make_test_dir("noflush")
	defer remove_test_dir(dir)
	params := consensus.REGTEST_PARAMS

	blocks: [5]wire.Block
	txids: [5]Hash256
	{
		cs: Chain_State
		testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
		prev := HASH_ZERO
		for i in 0 ..< 5 {
			blocks[i] = make_chain_block(i, prev, &params)
			txids[i] = wire.tx_id(&blocks[i].txs[0])
			testing.expect_value(t, accept_block(&cs, &blocks[i]), Chain_Error.None)
			prev = wire.block_header_hash(&blocks[i].header)
		}
		cs.abandon_on_destroy = true
		chain_state_destroy(&cs)
	}
	{
		cs: Chain_State
		testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
		defer chain_state_destroy(&cs)
		_, h := chain_tip(&cs)
		testing.expect_value(t, h, 4)
		for i in 1 ..< 5 {
			testing.expect(t, _coin_exists(&cs, txids[i]), fmt.tprintf("coinbase %d is back after the replay", i))
		}
	}
}

// Killed after a reorg but before the next flush: the UTXO database is at the
// OLD tip, the index is on the new branch. Both are rolled back to the fork
// and the new branch is replayed.
@(test)
test_recovery_after_unflushed_reorg :: proc(t: ^testing.T) {
	dir := make_test_dir("reorg_crash")
	defer remove_test_dir(dir)
	params := consensus.REGTEST_PARAMS

	a: [5]wire.Block
	a_txid: [5]Hash256
	b_tip: Hash256
	{
		cs: Chain_State
		testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
		prev := HASH_ZERO
		for i in 0 ..< 5 {
			a[i] = make_chain_block(i, prev, &params)
			a_txid[i] = wire.tx_id(&a[i].txs[0])
			testing.expect_value(t, accept_block(&cs, &a[i]), Chain_Error.None)
			prev = wire.block_header_hash(&a[i].header)
		}
		testing.expect(t, flush_chainstate(&cs), "flush at the old tip")

		b_tip = _store_branch(t, &cs, &params, 2, cs.active_chain[1], 5, t_off = 6161)
		testing.expect_value(t, activate_best_chain(&cs), Chain_Error.None)
		tip, h := chain_tip(&cs)
		testing.expect_value(t, h, 6)
		testing.expect(t, tip == b_tip, "reorged to B")
		cs.abandon_on_destroy = true
		chain_state_destroy(&cs)
	}
	{
		cs: Chain_State
		testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
		defer chain_state_destroy(&cs)
		tip, h := chain_tip(&cs)
		testing.expect_value(t, h, 6)
		testing.expect(t, tip == b_tip, "recovered onto the new branch")
		testing.expect(t, _coin_exists(&cs, a_txid[1]), "shared block's coin kept")
		for i in 2 ..< 5 {
			testing.expect(t, !_coin_exists(&cs, a_txid[i]), fmt.tprintf("old-branch coin %d removed", i))
		}
		testing.expect(t, check_utxo_consistency(&cs), "UTXO set is consistent after recovery")
	}
}

// At a fork, the child that has block data must be found even when another
// child (headers only) was seen first.
@(test)
test_next_block_prefers_the_sibling_with_data :: proc(t: ^testing.T) {
	dir := make_test_dir("fork_next")
	defer remove_test_dir(dir)
	params := consensus.REGTEST_PARAMS
	cs: Chain_State
	testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
	defer chain_state_destroy(&cs)

	prev := HASH_ZERO
	for i in 0 ..< 3 {
		block := make_chain_block(i, prev, &params)
		testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
		prev = wire.block_header_hash(&block.header)
	}

	// Header only, seen first (so it is the best header and the by_prev child).
	x := make_chain_block(3, prev, &params, t_off = 1)
	_, herr := accept_block_header(&cs, &x.header)
	testing.expect_value(t, herr, Chain_Error.None)
	// The block that actually arrives.
	y := make_chain_block(3, prev, &params, t_off = 2)
	testing.expect_value(t, buffer_block(&cs, &y), Chain_Error.None)

	n, cerr := connect_pending_blocks(&cs)
	testing.expect_value(t, cerr, Chain_Error.None)
	testing.expect_value(t, n, 1)
	tip, h := chain_tip(&cs)
	testing.expect_value(t, h, 3)
	testing.expect(t, tip == wire.block_header_hash(&y.header), "connected the sibling that has data")
}

// Crash recovery used to delete the rolling UTXO counters (its flushes ran
// before they were loaded), turning gettxoutsetinfo into a full scan forever.
@(test)
test_recovery_keeps_rolling_utxo_stats :: proc(t: ^testing.T) {
	dir := make_test_dir("stats_crash")
	defer remove_test_dir(dir)
	params := consensus.REGTEST_PARAMS
	want_count, want_amount: i64
	{
		cs: Chain_State
		testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
		prev := HASH_ZERO
		for i in 0 ..< 8 {
			block := make_chain_block(i, prev, &params)
			testing.expect_value(t, accept_block(&cs, &block), Chain_Error.None)
			prev = wire.block_header_hash(&block.header)
			if i == 4 {
				testing.expect(t, flush_chainstate(&cs), "flush at height 4")
			}
		}
		testing.expect(t, cs.coins.stats_valid, "stats tracked from genesis")
		want_count, want_amount = cs.coins.stat_count, cs.coins.stat_amount
		cs.abandon_on_destroy = true
		chain_state_destroy(&cs)
	}
	{
		cs: Chain_State
		testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
		defer chain_state_destroy(&cs)
		_, h := chain_tip(&cs)
		testing.expect_value(t, h, 7)
		testing.expect(t, cs.coins.stats_valid, "stats still valid after crash recovery")
		testing.expect_value(t, cs.coins.stat_count, want_count)
		testing.expect_value(t, cs.coins.stat_amount, want_amount)
	}
}

// A node starts AT its genesis block (Core): before this a fresh node had no
// tip until block 1 arrived (getblockcount -1, best block hash all zeros).
@(test)
test_connect_genesis_gives_a_fresh_node_a_tip :: proc(t: ^testing.T) {
	dir := make_test_dir("genesis_tip")
	defer remove_test_dir(dir)
	params := consensus.REGTEST_PARAMS
	{
		cs: Chain_State
		testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
		_, h0 := chain_tip(&cs)
		testing.expect_value(t, h0, -1)
		testing.expect(t, connect_genesis(&cs), "connected")
		testing.expect(t, !connect_genesis(&cs), "only once")
		tip, h := chain_tip(&cs)
		testing.expect_value(t, h, 0)
		testing.expect(t, tip == cs.block_index.genesis.hash, "tip is the genesis block")
		testing.expect_value(t, cs.block_index.genesis.chain_tx, i64(1))
		testing.expect_value(t, len(cs.coins.cache), 0) // nothing enters the UTXO set

		// Mining continues from it.
		spk := []byte{0x51}
		_, merr := mine_block(&cs, nil, 0, spk, 1_000_000)
		testing.expect_value(t, merr, Chain_Error.None)
		_, h = chain_tip(&cs)
		testing.expect_value(t, h, 1)
		chain_state_destroy(&cs)
	}
	{
		cs: Chain_State
		testing.expect_value(t, chain_state_init(&cs, dir, &params), Chain_Error.None)
		defer chain_state_destroy(&cs)
		_, h := chain_tip(&cs)
		testing.expect_value(t, h, 1)
		testing.expect(t, cs.active_chain[0] == cs.block_index.genesis.hash)
	}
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
