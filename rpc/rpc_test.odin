package rpc

import "core:encoding/json"
import "core:fmt"
import "core:math/rand"
import "core:os"
import "core:strings"
import "core:sync"
import "core:testing"
import "core:thread"
import "core:time"
import tcp "core:net"

import "../chain"
import "../consensus"
import crypto "../crypto"
import "../mempool"
import "../script"
import "../psbt"
import "../wire"

// --- Test helpers ---

_make_test_dir :: proc(name: string) -> string {
	rng := rand.uint64()
	path := fmt.tprintf("%s/forseti_rpc_%s_%x", _tmp_dir(), name, rng)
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

_make_test_coinbase :: proc(height: int) -> wire.Tx {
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

_make_test_rpc_server :: proc(
	t: ^testing.T,
	name: string,
	num_blocks: int,
) -> (^RPC_Server, ^chain.Chain_State, ^mempool.Mempool, ^consensus.Chain_Params, string) {
	dir := _make_test_dir(name)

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

	mp := new(mempool.Mempool)
	mempool.mempool_init(mp, cs, params)
	// The test chains pay to bare OP_TRUE, which is not a standard thing to spend.
	mp.config.accept_non_std = true

	srv := new(RPC_Server)
	rpc_server_init(srv, cs, mp, params, 0)

	return srv, cs, mp, params, dir
}

_cleanup_test :: proc(srv: ^RPC_Server, cs: ^chain.Chain_State, mp: ^mempool.Mempool, params: ^consensus.Chain_Params, dir: string) {
	mempool.mempool_destroy(mp)
	free(mp)
	chain.chain_state_destroy(cs)
	free(cs)
	free(params)
	free(srv)
	_remove_test_dir(dir)
}

_make_spend_tx :: proc(outpoint: wire.Outpoint, input_value: i64, output_value: i64) -> wire.Tx {
	inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs[0] = wire.Tx_In {
		previous_output = outpoint,
		script_sig      = make([]byte, 0, context.temp_allocator),
		sequence        = 0xffffffff,
	}

	// Standard P2PKH output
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

// Like _make_spend_tx but with OP_1 output script (trivially spendable).
// Allows building mempool chains without real signatures.
_make_spend_tx_op1 :: proc(outpoint: wire.Outpoint, input_value: i64, output_value: i64) -> wire.Tx {
	inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs[0] = wire.Tx_In {
		previous_output = outpoint,
		script_sig      = make([]byte, 0, context.temp_allocator),
		sequence        = 0xffffffff,
	}

	// OP_1 output (trivially spendable)
	script_pubkey := make([]byte, 1, context.temp_allocator)
	script_pubkey[0] = 0x51 // OP_1

	outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	outputs[0] = wire.Tx_Out{value = output_value, script_pubkey = script_pubkey}

	return wire.Tx{version = 1, inputs = inputs, outputs = outputs, locktime = 0}
}

_get_coinbase_txid :: proc(height: int) -> Hash256 {
	cb := _make_test_coinbase(height)
	return wire.tx_id(&cb)
}

// Helper to build JSON params array.
_make_params :: proc(args: ..json.Value) -> json.Value {
	arr := make(json.Array, len(args), context.temp_allocator)
	for i in 0 ..< len(args) {
		arr[i] = args[i]
	}
	return json.Value(arr)
}

// --- Tests ---

@(test)
test_getblockcount :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "blkcnt", 10)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_getblockcount(srv, nil)

	err_val, has_err := resp.error.?
	testing.expect(t, !has_err, fmt.tprintf("unexpected error: %v", err_val))

	result, ok := resp.result.(json.Integer)
	testing.expect(t, ok, "result should be integer")
	testing.expect_value(t, int(result), 9) // 10 blocks = height 9
}

// The RPC warmup gate (Bitcoin Core's RPC_IN_WARMUP): while the node is booting,
// every method returns In_Warmup (-28) except the boot-status whitelist, and
// getnodestatus answers from the chain.Boot_* globals. Cleared by set_ready.
@(test)
test_rpc_warmup_gate :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "warmup_gate", 3)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv.warmup = true
	srv.dbcache_mb = 450
	srv._current_id = json.Value(json.Integer(1))

	// A normal method is gated with In_Warmup (-28) during warmup.
	{
		resp := _dispatch(srv, RPC_Request{method = "getblockcount", params = json.Value(nil), id = json.Value(json.Integer(1))})
		err_val, has_err := resp.error.?
		testing.expect(t, has_err, "getblockcount must be gated during warmup")
		testing.expect_value(t, err_val.code, RPC_Error_Code.In_Warmup)
	}

	// getnodestatus is whitelisted and reports boot progress from the globals.
	chain.Boot_Stage = "Recovering from unclean shutdown (rolling back blocks)"
	chain.Boot_Height = 123
	chain.Boot_Target = 456
	chain.Boot_Rollback_Done = 5
	chain.Boot_Rollback_Total = 10
	{
		resp := _dispatch(srv, RPC_Request{method = "getnodestatus", params = json.Value(nil), id = json.Value(json.Integer(1))})
		_, has_err := resp.error.?
		testing.expect(t, !has_err, "getnodestatus must be allowed during warmup")
		obj, ok := resp.result.(json.Object)
		testing.expect(t, ok, "getnodestatus result should be an object")
		su, su_ok := obj["starting_up"].(json.Boolean)
		testing.expect(t, su_ok && bool(su), "starting_up should be true")
		bh, bh_ok := obj["boot_height"].(json.Integer)
		testing.expect(t, bh_ok && int(bh) == 123, "boot_height should be 123")
		rt, rt_ok := obj["rollback_total"].(json.Integer)
		testing.expect(t, rt_ok && int(rt) == 10, "rollback_total should be 10")
	}

	// After set_ready the gate is gone and normal dispatch resumes.
	rpc_server_set_ready(srv)
	{
		resp := _dispatch(srv, RPC_Request{method = "getblockcount", params = json.Value(nil), id = json.Value(json.Integer(1))})
		err_val, has_err := resp.error.?
		testing.expect(t, !has_err, fmt.tprintf("getblockcount should work after ready: %v", err_val))
		result, ok := resp.result.(json.Integer)
		testing.expect(t, ok && int(result) == 2, "height should be 2 (3 blocks)")
	}

	// Reset globals so other serial tests see a clean slate.
	chain.Boot_Stage = ""
	chain.Boot_Height = 0
	chain.Boot_Target = 0
	chain.Boot_Rollback_Done = 0
	chain.Boot_Rollback_Total = 0
}

@(test)
test_getblockhash :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "blkhash", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Get genesis hash (height 0)
	p := _make_params(json.Value(json.Integer(0)))
	resp := _handle_getblockhash(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error for valid height")

	result, ok := resp.result.(json.String)
	testing.expect(t, ok, "result should be string")
	testing.expect(t, len(result) == 64, fmt.tprintf("hash should be 64 hex chars, got %d", len(result)))

	// Verify it matches the genesis in active_chain
	expected := _hash_to_hex(cs.active_chain[0])
	testing.expect(t, result == expected, fmt.tprintf("hash mismatch: got %s, expected %s", result, expected))
}

@(test)
test_getblockhash_invalid :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "blkhash_inv", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Out of range height
	p := _make_params(json.Value(json.Integer(999)))
	resp := _handle_getblockhash(srv, p)

	err_val, has_err := resp.error.?
	testing.expect(t, has_err, "should error for out-of-range height")
	if has_err {
		testing.expect_value(t, err_val.code, RPC_Error_Code.Invalid_Parameter)
	}
}

@(test)
test_getbestblockhash :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "besthash", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_getbestblockhash(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	result, ok := resp.result.(json.String)
	testing.expect(t, ok, "result should be string")

	// Should match the tip hash
	tip_hash, _ := chain.chain_tip(cs)
	expected := _hash_to_hex(tip_hash)
	testing.expect(t, result == expected, fmt.tprintf("tip hash mismatch: got %s, expected %s", result, expected))
}

@(test)
test_getblockchaininfo :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "chaininfo", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_getblockchaininfo(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	// Check chain name
	chain_name, name_ok := obj["chain"].(json.String)
	testing.expect(t, name_ok, "chain should be string")
	testing.expect(t, chain_name == "regtest", fmt.tprintf("chain name should be regtest, got %s", chain_name))

	// Check height
	blocks, blocks_ok := obj["blocks"].(json.Integer)
	testing.expect(t, blocks_ok, "blocks should be integer")
	testing.expect_value(t, int(blocks), 4)

	// Check headers >= blocks
	headers, headers_ok := obj["headers"].(json.Integer)
	testing.expect(t, headers_ok, "headers should be integer")
	testing.expect(t, headers >= blocks, fmt.tprintf("headers (%d) should be >= blocks (%d)", headers, blocks))

	// Check best block hash present
	_, hash_ok := obj["bestblockhash"].(json.String)
	testing.expect(t, hash_ok, "bestblockhash should be string")

	// Check difficulty present and positive
	diff, diff_ok := _double_of(obj["difficulty"])
	testing.expect(t, diff_ok, "difficulty should be float")
	testing.expect(t, diff > 0, "difficulty should be positive")

	// Check time present
	_, time_ok := obj["time"].(json.Integer)
	testing.expect(t, time_ok, "time should be integer")

	// Check mediantime present
	_, mt_ok := obj["mediantime"].(json.Integer)
	testing.expect(t, mt_ok, "mediantime should be integer")

	// Check verificationprogress present
	vp, vp_ok := _double_of(obj["verificationprogress"])
	testing.expect(t, vp_ok, "verificationprogress should be float")
	testing.expect(t, vp > 0.0 && vp <= 1.0, fmt.tprintf("verificationprogress should be 0..1, got %f", vp))

	// Check initialblockdownload present (should be false for regtest with 5 blocks)
	ibd, ibd_ok := obj["initialblockdownload"].(json.Boolean)
	testing.expect(t, ibd_ok, "initialblockdownload should be boolean")
	testing.expect(t, !ibd, "should not be in IBD for regtest with 5 blocks")

	// Check pruned present
	pruned, pruned_ok := obj["pruned"].(json.Boolean)
	testing.expect(t, pruned_ok, "pruned should be boolean")
	testing.expect(t, !pruned, "should not be pruned")

	// Core removed "softforks" from getblockchaininfo in v24 (getdeploymentinfo
	// replaces it).
	_, has_softforks := obj["softforks"]
	testing.expect(t, !has_softforks, "softforks is no longer part of getblockchaininfo")
}

@(test)
test_getblock_verbose :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "blk_verbose", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Get block at height 2
	block_hash_hex := _hash_to_hex(cs.active_chain[2])
	p := _make_params(json.Value(json.String(block_hash_hex)), json.Value(json.Integer(1)))
	resp := _handle_getblock(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	// Check hash
	hash_str, hash_ok := obj["hash"].(json.String)
	testing.expect(t, hash_ok, "hash should be string")
	testing.expect(t, hash_str == block_hash_hex, "hash should match requested")

	// Check height
	height, height_ok := obj["height"].(json.Integer)
	testing.expect(t, height_ok, "height should be integer")
	testing.expect_value(t, int(height), 2)

	// Check tx list
	tx_arr, tx_ok := obj["tx"].(json.Array)
	testing.expect(t, tx_ok, "tx should be array")
	if tx_ok {
		testing.expect(t, len(tx_arr) >= 1, "block should have at least 1 tx")
	}

	// Check confirmations (tip=4, block=2, confirmations=3)
	conf, conf_ok := obj["confirmations"].(json.Integer)
	testing.expect(t, conf_ok, "confirmations should be integer")
	testing.expect_value(t, int(conf), 3)

	// Check nTx
	ntx, ntx_ok := obj["nTx"].(json.Integer)
	testing.expect(t, ntx_ok, "nTx should be integer")
	testing.expect_value(t, int(ntx), 1) // just coinbase

	// Check new fields
	_, vh_ok := obj["versionHex"].(json.String)
	testing.expect(t, vh_ok, "versionHex should be string")

	_, diff_ok := _double_of(obj["difficulty"])
	testing.expect(t, diff_ok, "difficulty should be float")

	_, mt_ok := obj["mediantime"].(json.Integer)
	testing.expect(t, mt_ok, "mediantime should be integer")

	ss, ss_ok := obj["strippedsize"].(json.Integer)
	testing.expect(t, ss_ok, "strippedsize should be integer")
	testing.expect(t, ss > 0, "strippedsize should be positive")
}

@(test)
test_getblock_raw :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "blk_raw", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Get block at height 0 with verbosity=0
	block_hash_hex := _hash_to_hex(cs.active_chain[0])
	p := _make_params(json.Value(json.String(block_hash_hex)), json.Value(json.Integer(0)))
	resp := _handle_getblock(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	result, ok := resp.result.(json.String)
	testing.expect(t, ok, "result should be hex string")
	testing.expect(t, len(result) > 0, "raw block hex should not be empty")

	// Verify it's valid hex (even length, all hex chars)
	testing.expect(t, len(result) % 2 == 0, "hex should be even length")
}

@(test)
test_sendrawtransaction :: proc(t: ^testing.T) {
	// Build 101 blocks for coinbase maturity
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "sendtx", 101)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Build a spending transaction
	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	tx := _make_spend_tx(outpoint, subsidy, subsidy - 1000)

	// Serialize to hex
	w := wire.writer_init(context.temp_allocator)
	wire.serialize_tx(&w, &tx)
	raw := wire.writer_bytes(&w)
	hex_str := _bytes_to_hex(raw)

	p := _make_params(json.Value(json.String(hex_str)))
	resp := _handle_sendrawtransaction(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error on valid tx")

	// Result should be the txid
	txid_hex, ok := resp.result.(json.String)
	testing.expect(t, ok, "result should be txid hex string")
	testing.expect(t, len(txid_hex) == 64, "txid should be 64 hex chars")

	// Verify tx is in mempool
	testing.expect_value(t, mempool.mempool_count(mp), 1)
}

@(test)
test_sendrawtransaction_invalid :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "sendtx_inv", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Bad hex
	p := _make_params(json.Value(json.String("not_valid_hex")))
	resp := _handle_sendrawtransaction(srv, p)

	err_val, has_err := resp.error.?
	testing.expect(t, has_err, "should error on bad hex")
	if has_err {
		testing.expect_value(t, err_val.code, RPC_Error_Code.Tx_Deser_Error)
	}
}

@(test)
test_getrawtransaction :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "getrawtx", 101)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Add a tx to the mempool
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	tx := _make_spend_tx(outpoint, subsidy, subsidy - 1000)
	merr := mempool.mempool_add(mp, &tx)
	testing.expect(t, merr == .None, fmt.tprintf("mempool add: %v", merr))

	txid := wire.tx_id(&tx)
	txid_hex := _hash_to_hex(txid)

	// Non-verbose: returns hex string
	p := _make_params(json.Value(json.String(txid_hex)), json.Value(json.Boolean(false)))
	resp := _handle_getrawtransaction(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	hex_result, hex_ok := resp.result.(json.String)
	testing.expect(t, hex_ok, "result should be hex string")
	testing.expect(t, len(hex_result) > 0, "hex should not be empty")

	// Verbose: returns object with txid field
	p2 := _make_params(json.Value(json.String(txid_hex)), json.Value(json.Boolean(true)))
	resp2 := _handle_getrawtransaction(srv, p2)

	_, has_err2 := resp2.error.?
	testing.expect(t, !has_err2, "verbose should not error")

	obj, obj_ok := resp2.result.(json.Object)
	testing.expect(t, obj_ok, "verbose result should be object")
	if obj_ok {
		result_txid, tid_ok := obj["txid"].(json.String)
		testing.expect(t, tid_ok, "should have txid field")
		testing.expect(t, result_txid == txid_hex, "txid should match")
	}

	// Not found: returns error
	p3 := _make_params(json.Value(json.String("0000000000000000000000000000000000000000000000000000000000000099")))
	resp3 := _handle_getrawtransaction(srv, p3)
	_, has_err3 := resp3.error.?
	testing.expect(t, has_err3, "should error for missing tx")
}

@(test)
test_getmempoolinfo :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "mpinfo", 103)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Add 2 txs
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	for i in 0 ..< 2 {
		cb_txid := _get_coinbase_txid(i)
		outpoint := wire.Outpoint{hash = cb_txid, index = 0}
		tx := _make_spend_tx(outpoint, subsidy, subsidy - 1000)
		merr := mempool.mempool_add(mp, &tx)
		testing.expect(t, merr == .None, fmt.tprintf("mempool add %d: %v", i, merr))
	}

	resp := _handle_getmempoolinfo(srv, nil)
	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	size, size_ok := obj["size"].(json.Integer)
	testing.expect(t, size_ok, "size should be integer")
	testing.expect_value(t, int(size), 2)

	// Check new fields
	maxmp, maxmp_ok := obj["maxmempool"].(json.Integer)
	testing.expect(t, maxmp_ok, "maxmempool should be integer")
	testing.expect(t, maxmp > 0, "maxmempool should be positive")

	_, mfee_ok := obj["mempoolminfee"].(json.Float)
	testing.expect(t, mfee_ok, "mempoolminfee should be float")

	_, rfee_ok := obj["minrelaytxfee"].(json.Float)
	testing.expect(t, rfee_ok, "minrelaytxfee should be float")

	_, fullrbf_ok := obj["fullrbf"].(json.Boolean)
	testing.expect(t, fullrbf_ok, "fullrbf should be boolean")
}

@(test)
test_getrawmempool :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "rawmp", 103)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Add 1 tx
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	tx := _make_spend_tx(outpoint, subsidy, subsidy - 1000)
	merr := mempool.mempool_add(mp, &tx)
	testing.expect(t, merr == .None, fmt.tprintf("mempool add: %v", merr))

	resp := _handle_getrawmempool(srv, nil)
	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	arr, ok := resp.result.(json.Array)
	testing.expect(t, ok, "result should be array")
	if ok {
		testing.expect_value(t, len(arr), 1)
		// Verify it's a valid txid hex
		txid_str, str_ok := arr[0].(json.String)
		testing.expect(t, str_ok, "element should be string")
		if str_ok {
			testing.expect(t, len(txid_str) == 64, "txid should be 64 hex chars")
		}
	}
}

@(test)
test_gettxout :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "txout", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Get a confirmed UTXO — coinbase from block 0
	cb_txid := _get_coinbase_txid(0)
	txid_hex := _hash_to_hex(cb_txid)

	p := _make_params(json.Value(json.String(txid_hex)), json.Value(json.Integer(0)))
	resp := _handle_gettxout(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	// Check confirmations (tip=4, coinbase at height 0, confirmations=5)
	conf, conf_ok := obj["confirmations"].(json.Integer)
	testing.expect(t, conf_ok, "confirmations should be integer")
	testing.expect_value(t, int(conf), 5)

	// Check coinbase flag
	is_cb, cb_ok := obj["coinbase"].(json.Boolean)
	testing.expect(t, cb_ok, "coinbase should be bool")
	testing.expect(t, is_cb, "should be a coinbase output")

	// Check scriptPubKey present
	_, spk_ok := obj["scriptPubKey"].(json.Object)
	testing.expect(t, spk_ok, "scriptPubKey should be object")

	// Check non-existent UTXO returns null
	fake_hash_hex := "0000000000000000000000000000000000000000000000000000000000000000"
	p2 := _make_params(json.Value(json.String(fake_hash_hex)), json.Value(json.Integer(0)))
	resp2 := _handle_gettxout(srv, p2)

	_, has_err2 := resp2.error.?
	testing.expect(t, !has_err2, "should not error for missing UTXO")
	_, is_null := resp2.result.(json.Null)
	testing.expect(t, is_null, "missing UTXO should return null")
}

// --- Phase 10 Tests ---

@(test)
test_getblockheader_verbose :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "blkhdr_v", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Get header at height 2
	block_hash_hex := _hash_to_hex(cs.active_chain[2])
	p := _make_params(json.Value(json.String(block_hash_hex)), json.Value(json.Boolean(true)))
	resp := _handle_getblockheader(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	// Check hash
	hash_str, hash_ok := obj["hash"].(json.String)
	testing.expect(t, hash_ok, "hash should be string")
	testing.expect(t, hash_str == block_hash_hex, "hash should match requested")

	// Check height
	height, height_ok := obj["height"].(json.Integer)
	testing.expect(t, height_ok, "height should be integer")
	testing.expect_value(t, int(height), 2)

	// Check versionHex present
	_, vh_ok := obj["versionHex"].(json.String)
	testing.expect(t, vh_ok, "versionHex should be string")

	// Check difficulty present
	_, diff_ok := _double_of(obj["difficulty"])
	testing.expect(t, diff_ok, "difficulty should be float")

	// Check mediantime present
	_, mt_ok := obj["mediantime"].(json.Integer)
	testing.expect(t, mt_ok, "mediantime should be integer")

	// Check confirmations
	conf, conf_ok := obj["confirmations"].(json.Integer)
	testing.expect(t, conf_ok, "confirmations should be integer")
	testing.expect_value(t, int(conf), 3) // tip=4, block=2
}

@(test)
test_getblockheader_raw :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "blkhdr_r", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	block_hash_hex := _hash_to_hex(cs.active_chain[0])
	p := _make_params(json.Value(json.String(block_hash_hex)), json.Value(json.Boolean(false)))
	resp := _handle_getblockheader(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	result, ok := resp.result.(json.String)
	testing.expect(t, ok, "result should be hex string")
	// 80 bytes header = 160 hex chars
	testing.expect_value(t, len(result), 160)
}

@(test)
test_getdifficulty :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "diff", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_getdifficulty(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	result, ok := _double_of(resp.result)
	testing.expect(t, ok, "result should be float")
	testing.expect(t, result > 0, "difficulty should be positive")
}

@(test)
test_getconnectioncount :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "conncount", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// cm is nil, should return 0
	resp := _handle_getconnectioncount(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	result, ok := resp.result.(json.Integer)
	testing.expect(t, ok, "result should be integer")
	testing.expect_value(t, int(result), 0)
}

@(test)
test_getpeerinfo :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "peerinfo", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// cm is nil, should return empty array
	resp := _handle_getpeerinfo(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	arr, ok := resp.result.(json.Array)
	testing.expect(t, ok, "result should be array")
	if ok {
		testing.expect_value(t, len(arr), 0)
	}
}

@(test)
test_getnetworkinfo :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "netinfo", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_getnetworkinfo(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	subver, sv_ok := obj["subversion"].(json.String)
	testing.expect(t, sv_ok, "subversion should be string")
	testing.expect(t, subver == wire.NODE_USER_AGENT, "subversion should match")

	pv, pv_ok := obj["protocolversion"].(json.Integer)
	testing.expect(t, pv_ok, "protocolversion should be integer")
	testing.expect_value(t, int(pv), 70016)

	conn, conn_ok := obj["connections"].(json.Integer)
	testing.expect(t, conn_ok, "connections should be integer")
	testing.expect_value(t, int(conn), 0)
}

@(test)
test_stop :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "stop", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_stop(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	result, ok := resp.result.(json.String)
	testing.expect(t, ok, "result should be string")
	testing.expect(t, result == "Bitcoin server stopping", "message should match")
	// The handler only requests the stop; the connection loop performs it
	// after the reply has been sent (so the caller actually receives it).
	testing.expect(t, srv.stop_requested, "stop must be requested")
	testing.expect(t, !srv.stopped, "the handler itself must not stop the server")
}

@(test)
test_uptime :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "uptime", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_uptime(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	result, ok := resp.result.(json.Integer)
	testing.expect(t, ok, "result should be integer")
	testing.expect(t, result >= 0, "uptime should be non-negative")
}

@(test)
test_decoderawtransaction :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "decodetx", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Build a known transaction and serialize to hex
	cb := _make_test_coinbase(0)
	w := wire.writer_init(context.temp_allocator)
	wire.serialize_tx(&w, &cb)
	raw := wire.writer_bytes(&w)
	hex_str := _bytes_to_hex(raw)

	p := _make_params(json.Value(json.String(hex_str)))
	resp := _handle_decoderawtransaction(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	// Check txid present
	_, txid_ok := obj["txid"].(json.String)
	testing.expect(t, txid_ok, "txid should be string")

	// Check hash (wtxid) present
	_, hash_ok := obj["hash"].(json.String)
	testing.expect(t, hash_ok, "hash should be string")

	// Check version
	ver, ver_ok := obj["version"].(json.Integer)
	testing.expect(t, ver_ok, "version should be integer")
	testing.expect_value(t, int(ver), 1)

	// Check vin
	vin, vin_ok := obj["vin"].(json.Array)
	testing.expect(t, vin_ok, "vin should be array")
	if vin_ok {
		testing.expect_value(t, len(vin), 1)
	}

	// Check vout
	vout, vout_ok := obj["vout"].(json.Array)
	testing.expect(t, vout_ok, "vout should be array")
	if vout_ok {
		testing.expect_value(t, len(vout), 1)
		// Check scriptPubKey has type field
		if len(vout) > 0 {
			out_obj, oo := vout[0].(json.Object)
			if oo {
				spk, spk_ok := out_obj["scriptPubKey"].(json.Object)
				if spk_ok {
					_, type_ok := spk["type"].(json.String)
					testing.expect(t, type_ok, "scriptPubKey should have type field")
				}
			}
		}
	}
}

@(test)
test_decodescript :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "decodesc", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Encode a P2PKH script as hex
	// OP_DUP OP_HASH160 <20 zero bytes> OP_EQUALVERIFY OP_CHECKSIG
	script_bytes := make([]byte, 25, context.temp_allocator)
	script_bytes[0] = 0x76  // OP_DUP
	script_bytes[1] = 0xa9  // OP_HASH160
	script_bytes[2] = 0x14  // push 20 bytes
	script_bytes[23] = 0x88 // OP_EQUALVERIFY
	script_bytes[24] = 0xac // OP_CHECKSIG
	hex_str := _bytes_to_hex(script_bytes)

	p := _make_params(json.Value(json.String(hex_str)))
	resp := _handle_decodescript(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	// Check asm contains OP_DUP
	asm_str, asm_ok := obj["asm"].(json.String)
	testing.expect(t, asm_ok, "asm should be string")
	if asm_ok {
		testing.expect(t, _str_contains(asm_str, "OP_DUP"), fmt.tprintf("asm should contain OP_DUP, got: %s", asm_str))
		testing.expect(t, _str_contains(asm_str, "OP_HASH160"), fmt.tprintf("asm should contain OP_HASH160, got: %s", asm_str))
	}

	// Check type
	type_str, type_ok := obj["type"].(json.String)
	testing.expect(t, type_ok, "type should be string")
	testing.expect(t, type_str == "pubkeyhash", fmt.tprintf("type should be pubkeyhash, got: %s", type_str))

	// Check p2sh present
	_, p2sh_ok := obj["p2sh"].(json.String)
	testing.expect(t, p2sh_ok, "p2sh should be string")
}

// Simple string contains helper (avoid importing core:strings in test)
_str_contains :: proc(s: string, substr: string) -> bool {
	if len(substr) > len(s) { return false }
	for i in 0 ..= len(s) - len(substr) {
		if s[i:i + len(substr)] == substr {
			return true
		}
	}
	return false
}

@(test)
test_getmempoolentry :: proc(t: ^testing.T) {
	srv, cs, mp, params_p, dir := _make_test_rpc_server(t, "mpentry", 103)
	defer _cleanup_test(srv, cs, mp, params_p, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Add a tx
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	tx := _make_spend_tx(outpoint, subsidy, subsidy - 1000)
	merr := mempool.mempool_add(mp, &tx)
	testing.expect(t, merr == .None, fmt.tprintf("mempool add: %v", merr))

	txid := wire.tx_id(&tx)
	txid_hex := _hash_to_hex(txid)

	p := _make_params(json.Value(json.String(txid_hex)))
	resp := _handle_getmempoolentry(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	// Check vsize
	vs, vs_ok := obj["vsize"].(json.Integer)
	testing.expect(t, vs_ok, "vsize should be integer")
	testing.expect(t, vs > 0, "vsize should be positive")

	// Check fees
	fees, fees_ok := obj["fees"].(json.Object)
	testing.expect(t, fees_ok, "fees should be object")
	if fees_ok {
		_, base_ok := fees["base"].(json.Float)
		testing.expect(t, base_ok, "fees.base should be float")
	}

	// Check depends
	deps, deps_ok := obj["depends"].(json.Array)
	testing.expect(t, deps_ok, "depends should be array")
	if deps_ok {
		testing.expect_value(t, len(deps), 0) // no parent in mempool
	}
}

@(test)
test_testmempoolaccept :: proc(t: ^testing.T) {
	srv, cs, mp, params_p, dir := _make_test_rpc_server(t, "testmp", 103)
	defer _cleanup_test(srv, cs, mp, params_p, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Build a valid spending tx
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	cb_txid := _get_coinbase_txid(0)
	outpoint := wire.Outpoint{hash = cb_txid, index = 0}
	tx := _make_spend_tx(outpoint, subsidy, subsidy - 1000)

	w := wire.writer_init(context.temp_allocator)
	wire.serialize_tx(&w, &tx)
	raw := wire.writer_bytes(&w)
	hex_str := _bytes_to_hex(raw)

	rawtxs := make(json.Array, 1, context.temp_allocator)
	rawtxs[0] = json.Value(json.String(hex_str))

	p := _make_params(json.Value(rawtxs))
	resp := _handle_testmempoolaccept(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	arr, ok := resp.result.(json.Array)
	testing.expect(t, ok, "result should be array")
	if !ok || len(arr) == 0 { return }

	result_obj, r_ok := arr[0].(json.Object)
	testing.expect(t, r_ok, "element should be object")
	if !r_ok { return }

	allowed, a_ok := result_obj["allowed"].(json.Boolean)
	testing.expect(t, a_ok, "allowed should be boolean")
	testing.expect(t, allowed, "tx should be allowed")

	// Verify tx was NOT added to mempool (dry-run)
	testing.expect_value(t, mempool.mempool_count(mp), 0)
}

@(test)
test_getchaintips :: proc(t: ^testing.T) {
	srv, cs, mp, params_p, dir := _make_test_rpc_server(t, "chaintips", 5)
	defer _cleanup_test(srv, cs, mp, params_p, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_getchaintips(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	arr, ok := resp.result.(json.Array)
	testing.expect(t, ok, "result should be array")
	if !ok { return }

	testing.expect(t, len(arr) >= 1, "should have at least one tip")

	// Find the active tip
	found_active := false
	for tip in arr {
		obj, obj_ok := tip.(json.Object)
		if !obj_ok { continue }
		status, s_ok := obj["status"].(json.String)
		if s_ok && status == "active" {
			found_active = true
			bl, bl_ok := obj["branchlen"].(json.Integer)
			if bl_ok {
				testing.expect_value(t, int(bl), 0)
			}
		}
	}
	testing.expect(t, found_active, "should have active tip")
}

@(test)
test_getblockstats :: proc(t: ^testing.T) {
	srv, cs, mp, params_p, dir := _make_test_rpc_server(t, "blkstats", 5)
	defer _cleanup_test(srv, cs, mp, params_p, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Get stats for block at height 2
	p := _make_params(json.Value(json.Integer(2)))
	resp := _handle_getblockstats(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	// Check height
	height, height_ok := obj["height"].(json.Integer)
	testing.expect(t, height_ok, "height should be integer")
	testing.expect_value(t, int(height), 2)

	// Check txs
	txs, txs_ok := obj["txs"].(json.Integer)
	testing.expect(t, txs_ok, "txs should be integer")
	testing.expect_value(t, int(txs), 1) // just coinbase

	// Check subsidy matches get_block_subsidy
	subsidy, sub_ok := obj["subsidy"].(json.Integer)
	testing.expect(t, sub_ok, "subsidy should be integer")
	expected_sub := consensus.get_block_subsidy(2, &consensus.REGTEST_PARAMS)
	testing.expect_value(t, i64(subsidy), expected_sub)

	// Like Core, sizes and fees leave the coinbase out: a coinbase-only block
	// has total_size 0 but still creates outputs.
	ts, ts_ok := obj["total_size"].(json.Integer)
	testing.expect(t, ts_ok, "total_size should be integer")
	testing.expect_value(t, i64(ts), 0)
	outs, outs_ok := obj["outs"].(json.Integer)
	testing.expect(t, outs_ok && outs > 0, "outs should count the coinbase outputs")
	_, has_pct := obj["feerate_percentiles"].(json.Array)
	testing.expect(t, has_pct, "feerate_percentiles should be present")
	inc, inc_ok := obj["utxo_increase"].(json.Integer)
	testing.expect(t, inc_ok && inc == outs, "utxo_increase = outs - ins")
}

// --- New RPC method tests ---

@(test)
test_help :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "help", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_help(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	result, ok := resp.result.(json.String)
	testing.expect(t, ok, "result should be string")
	if ok {
		testing.expect(t, _str_contains(result, "getblockcount"), "should contain getblockcount")
		testing.expect(t, _str_contains(result, "getpeerinfo"), "should contain getpeerinfo")
		testing.expect(t, _str_contains(result, "validateaddress"), "should contain validateaddress")
	}
}

@(test)
test_help_method :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "help_m", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	p := _make_params(json.Value(json.String("getblockcount")))
	resp := _handle_help(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	result, ok := resp.result.(json.String)
	testing.expect(t, ok, "result should be string")
	if ok {
		testing.expect(t, _str_contains(result, "getblockcount"), "help should mention method name")
	}
}

@(test)
test_getblock_verbose2 :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "blk_v2", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	block_hash_hex := _hash_to_hex(cs.active_chain[2])
	p := _make_params(json.Value(json.String(block_hash_hex)), json.Value(json.Integer(2)))
	resp := _handle_getblock(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	tx_arr, tx_ok := obj["tx"].(json.Array)
	testing.expect(t, tx_ok, "tx should be array")
	if !tx_ok || len(tx_arr) == 0 { return }

	// First tx should be an object (not a string txid)
	tx_obj, is_obj := tx_arr[0].(json.Object)
	testing.expect(t, is_obj, "tx[0] should be object for verbosity=2")
	if is_obj {
		_, txid_ok := tx_obj["txid"].(json.String)
		testing.expect(t, txid_ok, "decoded tx should have txid field")
	}
}

@(test)
test_getmininginfo :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "mininginfo", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_getmininginfo(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	blocks, b_ok := obj["blocks"].(json.Integer)
	testing.expect(t, b_ok, "blocks should be integer")
	testing.expect_value(t, int(blocks), 4)

	_, d_ok := _double_of(obj["difficulty"])
	testing.expect(t, d_ok, "difficulty should be float")

	chain_name, c_ok := obj["chain"].(json.String)
	testing.expect(t, c_ok, "chain should be string")
	testing.expect(t, chain_name == "regtest", "chain should be regtest")

	_, nh_ok := _double_of(obj["networkhashps"])
	testing.expect(t, nh_ok, "networkhashps should be float")

	ptx, ptx_ok := obj["pooledtx"].(json.Integer)
	testing.expect(t, ptx_ok, "pooledtx should be integer")
	testing.expect_value(t, int(ptx), 0)
}

@(test)
test_getnetworkhashps :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "nethashps", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_getnetworkhashps(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	result, ok := _double_of(resp.result)
	testing.expect(t, ok, "result should be float")
	testing.expect(t, result >= 0, "hashps should be non-negative")
}

@(test)
test_getnettotals :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "nettotals", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_getnettotals(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	recv, recv_ok := obj["totalbytesrecv"].(json.Integer)
	testing.expect(t, recv_ok, "totalbytesrecv should be integer")
	testing.expect_value(t, int(recv), 0) // no peers

	sent, sent_ok := obj["totalbytessent"].(json.Integer)
	testing.expect(t, sent_ok, "totalbytessent should be integer")
	testing.expect_value(t, int(sent), 0)

	_, tm_ok := obj["timemillis"].(json.Integer)
	testing.expect(t, tm_ok, "timemillis should be integer")
}

@(test)
test_validateaddress_valid :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "valaddr_v", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Regtest bech32 P2WPKH address
	program: [20]byte = {
		0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4,
		0x54, 0x94, 0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23,
		0xf1, 0x43, 0x3b, 0xd6,
	}
	addr := crypto.bech32_encode("bcrt", 0, program[:])

	p := _make_params(json.Value(json.String(addr)))
	resp := _handle_validateaddress(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	valid, v_ok := obj["isvalid"].(json.Boolean)
	testing.expect(t, v_ok, "isvalid should be bool")
	testing.expect(t, valid, "should be valid")

	is_witness, w_ok := obj["iswitness"].(json.Boolean)
	testing.expect(t, w_ok, "iswitness should be bool")
	testing.expect(t, is_witness, "should be witness")

	wv, wv_ok := obj["witness_version"].(json.Integer)
	testing.expect(t, wv_ok, "witness_version should be integer")
	testing.expect_value(t, int(wv), 0)

	_, spk_ok := obj["scriptPubKey"].(json.String)
	testing.expect(t, spk_ok, "scriptPubKey should be string")
}

@(test)
test_validateaddress_invalid :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "valaddr_i", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	p := _make_params(json.Value(json.String("not-a-valid-address")))
	resp := _handle_validateaddress(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error (invalid address returns isvalid=false)")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	valid, v_ok := obj["isvalid"].(json.Boolean)
	testing.expect(t, v_ok, "isvalid should be bool")
	testing.expect(t, !valid, "should be invalid")
}

@(test)
test_savemempool :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "savemp", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	srv.data_dir = dir

	resp := _handle_savemempool(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, is_obj := resp.result.(json.Object)
	testing.expect(t, is_obj, "result is an object with the file name (Core)")
	if is_obj {
		name, _ := obj["filename"].(json.String)
		testing.expect(t, strings.has_suffix(string(name), "/mempool.dat"))

		// ...and importmempool reads it back.
		params := make(json.Array, 1, context.temp_allocator)
		params[0] = json.Value(name)
		iresp := _handle_importmempool(srv, json.Value(params))
		_, ierr := iresp.error.?
		testing.expect(t, !ierr, "importmempool of our own file succeeds")
		missing := make(json.Array, 1, context.temp_allocator)
		missing[0] = json.Value(json.String("/nonexistent/mempool.dat"))
		mresp := _handle_importmempool(srv, json.Value(missing))
		_, merr := mresp.error.?
		testing.expect(t, merr, "a missing file is an error")
	}
}

@(test)
test_ping :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "ping", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// cm is nil, should return null without error
	resp := _handle_ping(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	_, is_null := resp.result.(json.Null)
	testing.expect(t, is_null, "result should be null")
}

// --- New RPC method tests (Phase 20) ---

@(test)
test_rpc_getmemoryinfo :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "meminfo", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_getmemoryinfo(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	locked, l_ok := obj["locked"].(json.Object)
	testing.expect(t, l_ok, "locked should be object")
	if !l_ok { return }

	used, u_ok := locked["used"].(json.Integer)
	testing.expect(t, u_ok, "used should be integer")
	testing.expect(t, used >= 0, "used should be non-negative")

	total, t_ok := locked["total"].(json.Integer)
	testing.expect(t, t_ok, "total should be integer")
	testing.expect(t, total > 0, "total should be positive")

	free_mem, f_ok := locked["free"].(json.Integer)
	testing.expect(t, f_ok, "free should be integer")
	testing.expect(t, free_mem >= 0, "free should be non-negative")
}

@(test)
test_rpc_getrpcinfo :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "rpcinfo", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_getrpcinfo(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	cmds, c_ok := obj["active_commands"].(json.Array)
	testing.expect(t, c_ok, "active_commands should be array")
	testing.expect(t, len(cmds) == 1, "should have 1 active command")

	if len(cmds) >= 1 {
		cmd, cmd_ok := cmds[0].(json.Object)
		testing.expect(t, cmd_ok, "command should be object")
		if cmd_ok {
			method, m_ok := cmd["method"].(json.String)
			testing.expect(t, m_ok, "method should be string")
			testing.expect(t, method == "getrpcinfo", "method should be getrpcinfo")
		}
	}
}

@(test)
test_rpc_logging :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "logging", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_logging(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	net_val, n_ok := obj["net"].(json.Boolean)
	testing.expect(t, n_ok, "net should be boolean")
	testing.expect(t, net_val, "net should be true")

	rpc_val, r_ok := obj["rpc"].(json.Boolean)
	testing.expect(t, r_ok, "rpc should be boolean")
	testing.expect(t, rpc_val, "rpc should be true")
}

@(test)
test_rpc_createrawtransaction :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "createtx", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Build inputs array
	in_obj := make(json.Object, 4, context.temp_allocator)
	in_obj["txid"] = json.Value(json.String("0000000000000000000000000000000000000000000000000000000000000001"))
	in_obj["vout"] = json.Value(json.Integer(0))
	inputs := make(json.Array, 1, context.temp_allocator)
	inputs[0] = json.Value(in_obj)

	// Build outputs array — use a regtest P2PKH address
	// regtest p2pkh prefix is 0x6F, use a dummy 20-byte hash
	addr := crypto.base58check_encode(0x6F, []byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
		0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
	})
	out_obj := make(json.Object, 2, context.temp_allocator)
	out_obj[addr] = json.Value(json.Float(0.01))
	outputs := make(json.Array, 1, context.temp_allocator)
	outputs[0] = json.Value(out_obj)

	p := _make_params(json.Value(inputs), json.Value(outputs))
	resp := _handle_createrawtransaction(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, fmt.tprintf("should not error: %v", resp.error))

	hex_str, ok := resp.result.(json.String)
	testing.expect(t, ok, "result should be hex string")
	if !ok { return }

	// Deserialize and verify structure
	raw, dec_ok := _hex_decode(hex_str)
	testing.expect(t, dec_ok, "should decode hex")
	if !dec_ok { return }

	r := wire.reader_init(raw)
	tx, err := wire.deserialize_tx(&r, context.temp_allocator)
	testing.expect(t, err == nil, "should deserialize tx")

	testing.expect_value(t, tx.version, i32(2))
	testing.expect_value(t, len(tx.inputs), 1)
	testing.expect_value(t, len(tx.outputs), 1)
	testing.expect_value(t, tx.outputs[0].value, i64(1000000)) // 0.01 BTC
	testing.expect_value(t, len(tx.outputs[0].script_pubkey), 25) // P2PKH script
}

@(test)
test_rpc_createrawtransaction_bech32 :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "createtx_b", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	in_obj := make(json.Object, 4, context.temp_allocator)
	in_obj["txid"] = json.Value(json.String("0000000000000000000000000000000000000000000000000000000000000001"))
	in_obj["vout"] = json.Value(json.Integer(0))
	inputs := make(json.Array, 1, context.temp_allocator)
	inputs[0] = json.Value(in_obj)

	// Build bech32 regtest address (P2WPKH, 20 bytes)
	program: [20]byte = {
		0x75, 0x1e, 0x76, 0xe8, 0x19, 0x91, 0x96, 0xd4,
		0x54, 0x94, 0x1c, 0x45, 0xd1, 0xb3, 0xa3, 0x23,
		0xf1, 0x43, 0x3b, 0xd6,
	}
	addr := crypto.bech32_encode("bcrt", 0, program[:])

	out_obj := make(json.Object, 2, context.temp_allocator)
	out_obj[addr] = json.Value(json.Float(0.005))
	outputs := make(json.Array, 1, context.temp_allocator)
	outputs[0] = json.Value(out_obj)

	p := _make_params(json.Value(inputs), json.Value(outputs))
	resp := _handle_createrawtransaction(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	hex_str, ok := resp.result.(json.String)
	testing.expect(t, ok, "result should be hex string")
	if !ok { return }

	raw, dec_ok := _hex_decode(hex_str)
	testing.expect(t, dec_ok, "should decode hex")
	if !dec_ok { return }

	r := wire.reader_init(raw)
	tx, err := wire.deserialize_tx(&r, context.temp_allocator)
	testing.expect(t, err == nil, "should deserialize tx")

	testing.expect_value(t, len(tx.outputs), 1)
	testing.expect_value(t, tx.outputs[0].value, i64(500000)) // 0.005 BTC
	testing.expect_value(t, len(tx.outputs[0].script_pubkey), 22) // P2WPKH: OP_0 <20>
}

@(test)
test_rpc_combinerawtransaction :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "combinetx", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Create a base unsigned tx
	in_obj := make(json.Object, 4, context.temp_allocator)
	in_obj["txid"] = json.Value(json.String("0000000000000000000000000000000000000000000000000000000000000001"))
	in_obj["vout"] = json.Value(json.Integer(0))
	inputs := make(json.Array, 1, context.temp_allocator)
	inputs[0] = json.Value(in_obj)

	addr := crypto.base58check_encode(0x6F, []byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
		0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
	})
	out_obj := make(json.Object, 2, context.temp_allocator)
	out_obj[addr] = json.Value(json.Float(0.01))
	outputs := make(json.Array, 1, context.temp_allocator)
	outputs[0] = json.Value(out_obj)

	create_p := _make_params(json.Value(inputs), json.Value(outputs))
	create_resp := _handle_createrawtransaction(srv, create_p)
	hex1, _ := create_resp.result.(json.String)

	// Combine two copies (same tx)
	hex_arr := make(json.Array, 2, context.temp_allocator)
	hex_arr[0] = json.Value(json.String(hex1))
	hex_arr[1] = json.Value(json.String(hex1))

	p := _make_params(json.Value(hex_arr))
	resp := _handle_combinerawtransaction(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	result, ok := resp.result.(json.String)
	testing.expect(t, ok, "result should be hex string")
	testing.expect(t, len(result) > 0, "result should not be empty")
}

@(test)
test_rpc_signrawtransactionwithkey :: proc(t: ^testing.T) {
	crypto.init_secp256k1()
	defer crypto.destroy_secp256k1()

	srv, cs, mp, params, dir := _make_test_rpc_server(t, "signtx", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Known test WIF key (regtest/testnet compressed)
	// This is a well-known test key: private key = 0x0000...0001
	// WIF (testnet, compressed): cMahea7zqjxrtgAbB7LSGbcQUr1uX1ojuat9jZodMN8rFTv2sfUK
	// We'll use a real test vector:
	// seckey = cb28e600b1b13795c3b17e67fb0a8edd7fd609d08e0251e215039e8e35a7eb01
	// WIF (testnet compressed) = cUEfRtvyVBqFMm2NxV3pRdqeb21CUkBCRK8VsuYSmgcpE6d8bVhR
	// Let's just build a P2PKH tx and try to sign, checking the output format

	// Create unsigned tx
	in_obj := make(json.Object, 4, context.temp_allocator)
	in_obj["txid"] = json.Value(json.String("0000000000000000000000000000000000000000000000000000000000000001"))
	in_obj["vout"] = json.Value(json.Integer(0))
	inputs := make(json.Array, 1, context.temp_allocator)
	inputs[0] = json.Value(in_obj)

	addr := crypto.base58check_encode(0x6F, []byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
		0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
	})
	out_obj := make(json.Object, 2, context.temp_allocator)
	out_obj[addr] = json.Value(json.Float(0.01))
	outputs := make(json.Array, 1, context.temp_allocator)
	outputs[0] = json.Value(out_obj)

	create_p := _make_params(json.Value(inputs), json.Value(outputs))
	create_resp := _handle_createrawtransaction(srv, create_p)
	unsigned_hex, _ := create_resp.result.(json.String)

	// Generate a real key pair for testing
	seckey_bytes := [32]u8{
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
	}
	pubkey, pub_ok := crypto.pubkey_from_seckey(seckey_bytes[:])
	testing.expect(t, pub_ok, "should derive pubkey")
	if !pub_ok { return }

	// Compute the pubkey hash and build the scriptPubKey
	pkh := crypto.hash160(pubkey[:])
	spk := make([]byte, 25, context.temp_allocator)
	spk[0] = 0x76; spk[1] = 0xa9; spk[2] = 0x14
	copy(spk[3:23], pkh[:])
	spk[23] = 0x88; spk[24] = 0xac
	spk_hex := _bytes_to_hex(spk)

	// WIF encode the secret key (testnet, compressed: 0xEF + key + 0x01 + checksum)
	wif_payload: [34]byte
	wif_payload[0] = 0xEF
	copy(wif_payload[1:33], seckey_bytes[:])
	wif_payload[33] = 0x01
	wif_checksum := crypto.sha256d(wif_payload[:34])
	wif_full: [38]byte
	copy(wif_full[:34], wif_payload[:])
	wif_full[34] = wif_checksum[0]
	wif_full[35] = wif_checksum[1]
	wif_full[36] = wif_checksum[2]
	wif_full[37] = wif_checksum[3]
	wif_str := _base58_encode_test(wif_full[:])

	keys := make(json.Array, 1, context.temp_allocator)
	keys[0] = json.Value(json.String(wif_str))

	// Build prevtxs
	pt_obj := make(json.Object, 8, context.temp_allocator)
	pt_obj["txid"] = json.Value(json.String("0000000000000000000000000000000000000000000000000000000000000001"))
	pt_obj["vout"] = json.Value(json.Integer(0))
	pt_obj["scriptPubKey"] = json.Value(json.String(spk_hex))
	pt_obj["amount"] = json.Value(json.Float(0.05))
	prevtxs := make(json.Array, 1, context.temp_allocator)
	prevtxs[0] = json.Value(pt_obj)

	p := _make_params(
		json.Value(json.String(unsigned_hex)),
		json.Value(keys),
		json.Value(prevtxs),
	)
	resp := _handle_signrawtransactionwithkey(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, fmt.tprintf("should not error: %v", resp.error))

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	complete, c_ok := obj["complete"].(json.Boolean)
	testing.expect(t, c_ok, "complete should be boolean")
	testing.expect(t, complete, "should be complete")

	signed_hex, sh_ok := obj["hex"].(json.String)
	testing.expect(t, sh_ok, "hex should be string")
	testing.expect(t, len(signed_hex) > len(unsigned_hex), "signed tx should be longer than unsigned")
}

// Base58 encode helper for test (no version/checksum, raw bytes)
_base58_encode_test :: proc(data: []byte) -> string {
	alpha := [58]byte{
		'1', '2', '3', '4', '5', '6', '7', '8', '9',
		'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H', 'J',
		'K', 'L', 'M', 'N', 'P', 'Q', 'R', 'S', 'T',
		'U', 'V', 'W', 'X', 'Y', 'Z',
		'a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i',
		'j', 'k', 'm', 'n', 'o', 'p', 'q', 'r', 's',
		't', 'u', 'v', 'w', 'x', 'y', 'z',
	}

	// Count leading zeros
	leading_zeros := 0
	for i in 0 ..< len(data) {
		if data[i] != 0 { break }
		leading_zeros += 1
	}

	work := make([]byte, len(data), context.temp_allocator)
	copy(work, data)

	buf: [64]byte
	buf_pos := len(buf)

	for {
		all_zero := true
		for i in 0 ..< len(work) {
			if work[i] != 0 { all_zero = false; break }
		}
		if all_zero { break }

		remainder: u32 = 0
		for i in 0 ..< len(work) {
			acc := remainder * 256 + u32(work[i])
			work[i] = u8(acc / 58)
			remainder = acc % 58
		}
		buf_pos -= 1
		buf[buf_pos] = alpha[remainder]
	}

	for _ in 0 ..< leading_zeros {
		buf_pos -= 1
		buf[buf_pos] = '1'
	}

	return fmt.tprintf("%s", string(buf[buf_pos:]))
}

@(test)
test_rpc_getchaintxstats :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "txstats", 10)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Default params (full chain window)
	resp := _handle_getchaintxstats(srv, nil)
	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error with default params")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	// Check required fields
	_, has_time := obj["time"]
	testing.expect(t, has_time, "should have 'time' field")

	wbh, has_wbh := obj["window_final_block_height"]
	testing.expect(t, has_wbh, "should have 'window_final_block_height' field")
	if has_wbh {
		h, h_ok := wbh.(json.Integer)
		testing.expect(t, h_ok && int(h) == 9, fmt.tprintf("window_final_block_height should be 9, got %v", wbh))
	}

	wtc, has_wtc := obj["window_tx_count"]
	testing.expect(t, has_wtc, "should have 'window_tx_count' field")
	if has_wtc {
		tc, tc_ok := wtc.(json.Integer)
		// Core's default window is capped at height - 1: 8 blocks, 1 tx each.
		testing.expect(t, tc_ok && int(tc) == 8, fmt.tprintf("window_tx_count should be 8, got %v", wtc))
	}
	if txc, has_txc := obj["txcount"]; has_txc {
		n, n_ok := txc.(json.Integer)
		// 9 mined blocks plus the genesis transaction.
		testing.expect(t, n_ok && int(n) == 10, fmt.tprintf("txcount should be 10, got %v", txc))
	} else {
		testing.expect(t, false, "should have 'txcount' field")
	}

	// Test with explicit nblocks
	p := _make_params(json.Value(json.Integer(5)))
	resp2 := _handle_getchaintxstats(srv, p)
	_, has_err2 := resp2.error.?
	testing.expect(t, !has_err2, "should not error with nblocks=5")

	obj2, ok2 := resp2.result.(json.Object)
	testing.expect(t, ok2, "result should be object")
	if ok2 {
		wtc2, has_wtc2 := obj2["window_tx_count"]
		if has_wtc2 {
			tc2, tc2_ok := wtc2.(json.Integer)
			testing.expect(t, tc2_ok && int(tc2) == 5, fmt.tprintf("window_tx_count should be 5 for nblocks=5, got %v", wtc2))
		}

		wbc, has_wbc := obj2["window_block_count"]
		if has_wbc {
			bc, bc_ok := wbc.(json.Integer)
			testing.expect(t, bc_ok && int(bc) == 5, fmt.tprintf("window_block_count should be 5, got %v", wbc))
		}
	}

	// Test txcount (cumulative) — 10 blocks with 1 tx each = 10 total
	txcount, has_txcount := obj["txcount"]
	testing.expect(t, has_txcount, "should have 'txcount' field")
	if has_txcount {
		tc, tc_ok := txcount.(json.Integer)
		testing.expect(t, tc_ok && int(tc) == 10, fmt.tprintf("txcount should be 10, got %v", txcount))
	}

	// Test txrate is present and positive
	_, has_rate := obj["txrate"]
	testing.expect(t, has_rate, "should have 'txrate' field")
}

@(test)
test_rpc_getchaintxstats_invalid :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "txstats_inv", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// nblocks too large
	p := _make_params(json.Value(json.Integer(999)))
	resp := _handle_getchaintxstats(srv, p)
	_, has_err := resp.error.?
	testing.expect(t, has_err, "should error for nblocks > chain height")
}


// --- New RPC tests ---

@(test)
test_gettxoutsetinfo :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "txoutset", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))
	resp := _handle_gettxoutsetinfo(srv, nil)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	obj, ok := resp.result.(json.Object)
	testing.expect(t, ok, "result should be object")
	if !ok { return }

	// Check height
	height, h_ok := obj["height"].(json.Integer)
	testing.expect(t, h_ok, "height should be integer")
	testing.expect_value(t, int(height), 4) // 5 blocks = height 4

	// Check bestblock exists
	_, bb_ok := obj["bestblock"].(json.String)
	testing.expect(t, bb_ok, "bestblock should be string")

	// txouts should be > 0 (coinbase outputs)
	txouts, to_ok := obj["txouts"].(json.Integer)
	testing.expect(t, to_ok, "txouts should be integer")
	testing.expect(t, txouts > 0, fmt.tprintf("txouts should be > 0, got %d", txouts))

	// total_amount should be > 0
	total_amount, ta_ok := obj["total_amount"].(json.Float)
	testing.expect(t, ta_ok, "total_amount should be float")
	testing.expect(t, total_amount > 0, fmt.tprintf("total_amount should be > 0, got %f", total_amount))
}

// Helper to directly inject a mempool entry (bypasses validation).
_inject_mempool_entry :: proc(mp: ^mempool.Mempool, tx: ^wire.Tx, fee: i64) -> Hash256 {
	txid := wire.tx_id(tx)
	vsize := consensus.get_tx_vsize(tx)
	entry := new(mempool.Mempool_Entry)
	// Deep-clone the tx so mempool owns all memory (inputs/outputs/scripts).
	// Without this, _free_tx in mempool_destroy tries to delete temp-allocated slices.
	entry.tx = _clone_tx_for_mempool(tx)
	entry.txid = txid
	entry.fee = fee
	entry.vsize = vsize
	entry.fee_rate = mempool.fee_rate(fee, vsize)
	entry.time = 1000000
	mp.entries[txid] = entry
	for in_idx in 0 ..< len(tx.inputs) {
		mp.spent_outpoints[tx.inputs[in_idx].previous_output] = txid
	}
	return txid
}

_clone_tx_for_mempool :: proc(tx: ^wire.Tx) -> wire.Tx {
	result: wire.Tx
	result.version = tx.version
	result.locktime = tx.locktime

	if len(tx.inputs) > 0 {
		result.inputs = make([]wire.Tx_In, len(tx.inputs))
		for i in 0 ..< len(tx.inputs) {
			result.inputs[i].previous_output = tx.inputs[i].previous_output
			result.inputs[i].sequence = tx.inputs[i].sequence
			if len(tx.inputs[i].script_sig) > 0 {
				result.inputs[i].script_sig = make([]byte, len(tx.inputs[i].script_sig))
				copy(result.inputs[i].script_sig, tx.inputs[i].script_sig)
			}
		}
	}

	if len(tx.outputs) > 0 {
		result.outputs = make([]wire.Tx_Out, len(tx.outputs))
		for i in 0 ..< len(tx.outputs) {
			result.outputs[i].value = tx.outputs[i].value
			if len(tx.outputs[i].script_pubkey) > 0 {
				result.outputs[i].script_pubkey = make([]byte, len(tx.outputs[i].script_pubkey))
				copy(result.outputs[i].script_pubkey, tx.outputs[i].script_pubkey)
			}
		}
	}

	if len(tx.witness) > 0 {
		result.witness = make([][][]byte, len(tx.witness))
		for i in 0 ..< len(tx.witness) {
			if len(tx.witness[i]) > 0 {
				result.witness[i] = make([][]byte, len(tx.witness[i]))
				for j in 0 ..< len(tx.witness[i]) {
					if len(tx.witness[i][j]) > 0 {
						result.witness[i][j] = make([]byte, len(tx.witness[i][j]))
						copy(result.witness[i][j], tx.witness[i][j])
					}
				}
			}
		}
	}

	return result
}

@(test)
test_getmempoolancestors :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "mpanc", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Create parent tx (direct inject to bypass validation)
	parent_tx := _make_spend_tx(
		wire.Outpoint{hash = _get_coinbase_txid(0), index = 0},
		5_000_000_000,
		4_999_000_000,
	)
	parent_txid := _inject_mempool_entry(mp, &parent_tx, 1_000_000)

	// Create child tx spending parent's output
	child_tx := _make_spend_tx(
		wire.Outpoint{hash = parent_txid, index = 0},
		4_999_000_000,
		4_998_000_000,
	)
	child_txid := _inject_mempool_entry(mp, &child_tx, 1_000_000)

	// Get ancestors of child — should include parent
	p := _make_params(json.Value(json.String(_hash_to_hex(child_txid))))
	resp := _handle_getmempoolancestors(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	arr, ok := resp.result.(json.Array)
	testing.expect(t, ok, "result should be array")
	if !ok { return }

	testing.expect_value(t, len(arr), 1)
	anc_hex, s_ok := arr[0].(json.String)
	testing.expect(t, s_ok, "ancestor should be string")
	testing.expect(t, anc_hex == _hash_to_hex(parent_txid), "ancestor should be parent txid")

	// Get ancestors of parent — should be empty
	p2 := _make_params(json.Value(json.String(_hash_to_hex(parent_txid))))
	resp2 := _handle_getmempoolancestors(srv, p2)
	_, has_err2 := resp2.error.?
	testing.expect(t, !has_err2, "should not error for parent")

	arr2, ok2 := resp2.result.(json.Array)
	testing.expect(t, ok2, "result should be array")
	if ok2 {
		testing.expect_value(t, len(arr2), 0)
	}
}

@(test)
test_getmempooldescendants :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "mpdesc", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Create parent tx (direct inject)
	parent_tx := _make_spend_tx(
		wire.Outpoint{hash = _get_coinbase_txid(0), index = 0},
		5_000_000_000,
		4_999_000_000,
	)
	parent_txid := _inject_mempool_entry(mp, &parent_tx, 1_000_000)

	// Create child tx spending parent
	child_tx := _make_spend_tx(
		wire.Outpoint{hash = parent_txid, index = 0},
		4_999_000_000,
		4_998_000_000,
	)
	child_txid := _inject_mempool_entry(mp, &child_tx, 1_000_000)

	// Get descendants of parent — should include child
	p := _make_params(json.Value(json.String(_hash_to_hex(parent_txid))))
	resp := _handle_getmempooldescendants(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "should not error")

	arr, ok := resp.result.(json.Array)
	testing.expect(t, ok, "result should be array")
	if !ok { return }

	testing.expect_value(t, len(arr), 1)
	desc_hex, s_ok := arr[0].(json.String)
	testing.expect(t, s_ok, "descendant should be string")
	testing.expect(t, desc_hex == _hash_to_hex(child_txid), "descendant should be child txid")

	// Get descendants of child — should be empty
	p2 := _make_params(json.Value(json.String(_hash_to_hex(child_txid))))
	resp2 := _handle_getmempooldescendants(srv, p2)
	_, has_err2 := resp2.error.?
	testing.expect(t, !has_err2, "should not error for child")

	arr2, ok2 := resp2.result.(json.Array)
	testing.expect(t, ok2, "result should be array")
	if ok2 {
		testing.expect_value(t, len(arr2), 0)
	}
}

@(test)
test_gettxoutproof_and_verify :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "txproof", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Get coinbase txid from block at height 2
	cb_txid := _get_coinbase_txid(2)
	cb_txid_hex := _hash_to_hex(cb_txid)

	// Get the block hash at height 2
	block_hash := cs.active_chain[2]
	block_hash_hex := _hash_to_hex(block_hash)

	// Build proof
	txids_arr := make(json.Array, 1, context.temp_allocator)
	txids_arr[0] = json.Value(json.String(cb_txid_hex))

	p := _make_params(json.Value(txids_arr), json.Value(json.String(block_hash_hex)))
	resp := _handle_gettxoutproof(srv, p)

	err_val, has_err := resp.error.?
	testing.expect(t, !has_err, fmt.tprintf("gettxoutproof should not error: %v", err_val))

	proof_hex, ok := resp.result.(json.String)
	testing.expect(t, ok, "result should be hex string")
	if !ok { return }

	// Proof should be at least 80 bytes (header) + 4 (total_txs) = 168 hex chars
	testing.expect(t, len(proof_hex) >= 168, fmt.tprintf("proof too short: %d chars", len(proof_hex)))

	// Now verify the proof
	p2 := _make_params(json.Value(json.String(proof_hex)))
	resp2 := _handle_verifytxoutproof(srv, p2)

	_, has_err2 := resp2.error.?
	testing.expect(t, !has_err2, "verifytxoutproof should not error")

	arr, arr_ok := resp2.result.(json.Array)
	testing.expect(t, arr_ok, "result should be array")
	if !arr_ok { return }

	testing.expect_value(t, len(arr), 1)
	verified_txid, v_ok := arr[0].(json.String)
	testing.expect(t, v_ok, "verified txid should be string")
	testing.expect(t, verified_txid == cb_txid_hex, fmt.tprintf("verified txid mismatch: got %s, expected %s", verified_txid, cb_txid_hex))
}

@(test)
test_verifytxoutproof_invalid :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "txproof_inv", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// Empty proof
	p := _make_params(json.Value(json.String("00")))
	resp := _handle_verifytxoutproof(srv, p)
	_, has_err := resp.error.?
	testing.expect(t, has_err, "should error on invalid proof")
}

@(test)
test_signmessagewithprivkey :: proc(t: ^testing.T) {
	crypto.init_secp256k1()
	defer crypto.destroy_secp256k1()

	srv, cs, mp, params, dir := _make_test_rpc_server(t, "signmsg", 1)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// WIF for private key 1, mainnet compressed
	wif := "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
	message := "Hello World"

	p := _make_params(json.Value(json.String(wif)), json.Value(json.String(message)))
	resp := _handle_signmessagewithprivkey(srv, p)

	_, has_err := resp.error.?
	testing.expect(t, !has_err, "signmessagewithprivkey should not error")

	sig_b64, sig_ok := resp.result.(json.String)
	testing.expect(t, sig_ok, "result should be a base64 string")
	testing.expect(t, len(sig_b64) > 0, "signature should not be empty")
}

@(test)
test_verifymessage :: proc(t: ^testing.T) {
	crypto.init_secp256k1()
	defer crypto.destroy_secp256k1()

	srv, cs, mp, params, dir := _make_test_rpc_server(t, "verifymsg", 1)
	defer _cleanup_test(srv, cs, mp, params, dir)

	srv._current_id = json.Value(json.Integer(1))

	// First sign a message
	wif := "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
	message := "Hello World"

	sign_p := _make_params(json.Value(json.String(wif)), json.Value(json.String(message)))
	sign_resp := _handle_signmessagewithprivkey(srv, sign_p)
	sig_b64, _ := sign_resp.result.(json.String)

	// The P2PKH address for privkey 1 compressed on mainnet is 1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH
	// But our test server uses regtest params. Compute the address for regtest.
	seckey: [32]u8
	seckey[31] = 1
	pubkey_bytes, _ := crypto.pubkey_from_seckey(seckey[:])
	pub_hash := crypto.hash160(pubkey_bytes[:])
	// regtest p2pkh prefix = mainnet (0x00) for most tests
	address := crypto.base58check_encode(srv.chain.params.p2pkh_prefix, pub_hash[:])

	// Verify with correct address
	verify_p := _make_params(
		json.Value(json.String(address)),
		json.Value(json.String(sig_b64)),
		json.Value(json.String(message)),
	)
	resp := _handle_verifymessage(srv, verify_p)
	_, has_err := resp.error.?
	testing.expect(t, !has_err, "verifymessage should not error")

	result, r_ok := resp.result.(json.Boolean)
	testing.expect(t, r_ok, "result should be boolean")
	testing.expect(t, bool(result), "signature should verify")

	// Wrong message should fail
	wrong_p := _make_params(
		json.Value(json.String(address)),
		json.Value(json.String(sig_b64)),
		json.Value(json.String("Wrong message")),
	)
	wrong_resp := _handle_verifymessage(srv, wrong_p)
	wrong_result, _ := wrong_resp.result.(json.Boolean)
	testing.expect(t, !bool(wrong_result), "wrong message should not verify")
}

// --- mining RPCs ---

@(test)
test_getblocktemplate :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "gbt", 101)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))

	// Missing segwit rule → error.
	bad_req := make(json.Object, 1, context.temp_allocator)
	bad_rules := make(json.Array, 0, context.temp_allocator)
	bad_req["rules"] = json.Value(bad_rules)
	resp := _handle_getblocktemplate(srv, _make_params(json.Value(bad_req)))
	_, bad_err := resp.error.?
	testing.expect(t, bad_err, "GBT without segwit rule must error")

	// Put a spend in the mempool so the template carries a tx.
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	tx := _make_spend_tx(wire.Outpoint{hash = _get_coinbase_txid(0), index = 0}, subsidy, subsidy - 5000)
	merr := mempool.mempool_add(mp, &tx)
	testing.expect(t, merr == .None, fmt.tprintf("mempool add: %v", merr))

	req := make(json.Object, 1, context.temp_allocator)
	rules := make(json.Array, 1, context.temp_allocator)
	rules[0] = json.Value(json.String("segwit"))
	req["rules"] = json.Value(rules)
	resp = _handle_getblocktemplate(srv, _make_params(json.Value(req)))
	err_val, has_err := resp.error.?
	testing.expect(t, !has_err, fmt.tprintf("GBT error: %v", err_val))

	obj, obj_ok := resp.result.(json.Object)
	testing.expect(t, obj_ok, "GBT returns object")
	if !obj_ok { return }

	height, _ := obj["height"].(json.Integer)
	testing.expect_value(t, int(height), 101)
	tip_hash, _ := chain.chain_tip(cs)
	prev, _ := obj["previousblockhash"].(json.String)
	testing.expect_value(t, string(prev), _hash_to_hex(tip_hash))

	cbv, _ := obj["coinbasevalue"].(json.Integer)
	testing.expect_value(t, i64(cbv), consensus.get_block_subsidy(101, params) + 5000)

	txs, _ := obj["transactions"].(json.Array)
	testing.expect_value(t, len(txs), 1)
	if len(txs) == 1 {
		entry, _ := txs[0].(json.Object)
		fee, _ := entry["fee"].(json.Integer)
		testing.expect_value(t, i64(fee), i64(5000))
		data, _ := entry["data"].(json.String)
		testing.expect(t, len(data) > 0, "tx data present")
	}

	commit, has_commit := obj["default_witness_commitment"].(json.String)
	testing.expect(t, has_commit && len(commit) == 76, "witness commitment is a 38-byte script")
}

@(test)
test_submitblock_and_header :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "submitblk", 3)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))

	tip_hash, tip_height := chain.chain_tip(cs)
	testing.expect_value(t, tip_height, 2)
	block := _make_test_block(3, tip_hash, params)

	w := wire.writer_init(context.temp_allocator)
	wire.serialize_block(&w, &block)
	hex_str := _bytes_to_hex(wire.writer_bytes(&w))

	// Accepted → null result, chain advances.
	resp := _handle_submitblock(srv, _make_params(json.Value(json.String(hex_str))))
	_, has_err := resp.error.?
	testing.expect(t, !has_err, "submitblock should not error")
	_, is_null := resp.result.(json.Null)
	testing.expect(t, is_null, "accepted block returns null")
	testing.expect_value(t, chain.chain_height(cs), 3)

	// Resubmit → "duplicate".
	resp = _handle_submitblock(srv, _make_params(json.Value(json.String(hex_str))))
	dup, _ := resp.result.(json.String)
	testing.expect_value(t, string(dup), "duplicate")

	// submitheader: next header on top → null; orphan header → error.
	next := _make_test_block(4, wire.block_header_hash(&block.header), params)
	hw := wire.writer_init(context.temp_allocator)
	wire.serialize_block_header(&hw, &next.header)
	hdr_hex := _bytes_to_hex(wire.writer_bytes(&hw))
	resp = _handle_submitheader(srv, _make_params(json.Value(json.String(hdr_hex))))
	_, has_err = resp.error.?
	testing.expect(t, !has_err, "valid header accepted")
	hdr_hash := wire.block_header_hash(&next.header)
	_, in_index := cs.block_index.entries[hdr_hash]
	testing.expect(t, in_index, "header added to index")

	orphan := _make_test_block(9, Hash256{0 = 0xde}, params)
	ow := wire.writer_init(context.temp_allocator)
	wire.serialize_block_header(&ow, &orphan.header)
	resp = _handle_submitheader(srv, _make_params(json.Value(json.String(_bytes_to_hex(wire.writer_bytes(&ow))))))
	_, orphan_err := resp.error.?
	testing.expect(t, orphan_err, "orphan header errors")
}

@(test)
test_prioritisetransaction :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "priori", 101)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	tx := _make_spend_tx(wire.Outpoint{hash = _get_coinbase_txid(0), index = 0}, subsidy, subsidy - 2000)
	merr := mempool.mempool_add(mp, &tx)
	testing.expect(t, merr == .None, fmt.tprintf("mempool add: %v", merr))
	txid := wire.tx_id(&tx)

	resp := _handle_prioritisetransaction(srv, _make_params(
		json.Value(json.String(_hash_to_hex(txid))),
		json.Value(json.Integer(0)),
		json.Value(json.Integer(10_000))))
	_, has_err := resp.error.?
	testing.expect(t, !has_err, "prioritise should not error")

	e, found := mempool.mempool_get(mp, txid)
	testing.expect(t, found, "entry exists")
	testing.expect_value(t, mempool.mempool_selection_fee(mp, e), i64(2000 + 10_000))

	// It is in the template now; prioritised below zero (how an external
	// validator vetoes a transaction) it is no longer mined, though it stays
	// in the mempool.
	selected, _, _ := _select_template_txs(srv)
	testing.expect_value(t, len(selected), 1)
	resp = _handle_prioritisetransaction(srv, _make_params(
		json.Value(json.String(_hash_to_hex(txid))),
		json.Value(json.Null{}),
		json.Value(json.Integer(-2_100_000_000_000_000))))
	_, has_err = resp.error.?
	testing.expect(t, !has_err, "negative prioritise should not error")
	selected, _, _ = _select_template_txs(srv)
	testing.expect_value(t, len(selected), 0)
	testing.expect(t, mempool.mempool_has(mp, txid), "still in the mempool")
}

@(test)
test_rpc_allowip_parse :: proc(t: ^testing.T) {
	a, ok := rpc_parse_allowip("192.168.1.0/24")
	testing.expect(t, ok, "cidr parses")
	testing.expect_value(t, a.net, u32(0xc0a80100))
	testing.expect_value(t, a.mask, u32(0xffffff00))

	b, ok2 := rpc_parse_allowip("10.0.0.5")
	testing.expect(t, ok2, "bare ip parses as /32")
	testing.expect_value(t, b.net, u32(0x0a000005))
	testing.expect_value(t, b.mask, u32(0xffffffff))

	_, bad := rpc_parse_allowip("10.0.0.5/33")
	testing.expect(t, !bad, "bad prefix rejected")
	_, bad2 := rpc_parse_allowip("nonsense")
	testing.expect(t, !bad2, "garbage rejected")

	srv: RPC_Server
	defer delete(srv.allow_nets)
	append(&srv.allow_nets, a)
	testing.expect(t, _addr_allowed(&srv, tcp.IP4_Address{127, 0, 0, 1}), "loopback always allowed")
	testing.expect(t, _addr_allowed(&srv, tcp.IP4_Address{192, 168, 1, 77}), "in-subnet allowed")
	testing.expect(t, !_addr_allowed(&srv, tcp.IP4_Address{192, 168, 2, 1}), "out-of-subnet denied")
}

@(test)
test_verifychain :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "verify", 10)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))

	resp := _handle_verifychain(srv, _make_params(json.Value(json.Integer(2)), json.Value(json.Integer(6))))
	_, has_err := resp.error.?
	testing.expect(t, !has_err, "verifychain should not error")
	ok_val, is_bool := resp.result.(json.Boolean)
	testing.expect(t, is_bool && bool(ok_val), "healthy chain verifies")

	resp = _handle_verifychain(srv, _make_params(json.Value(json.Integer(9))))
	_, range_err := resp.error.?
	testing.expect(t, range_err, "checklevel > 4 errors")
}

// --- descriptor RPCs ---

@(test)
test_descriptor_rpcs :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "descrpc", 12)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))

	// getdescriptorinfo: canonicalizes and reports range-ness.
	resp := _handle_getdescriptorinfo(srv, _make_params(json.Value(json.String("raw(51)"))))
	_, has_err := resp.error.?
	testing.expect(t, !has_err, "getdescriptorinfo ok")
	info, _ := resp.result.(json.Object)
	desc_out, _ := info["descriptor"].(json.String)
	testing.expect(t, len(desc_out) == len("raw(51)") + 9, "checksum appended")
	isrange, _ := info["isrange"].(json.Boolean)
	testing.expect(t, !bool(isrange), "raw() is not ranged")

	// deriveaddresses on a fixed key (regtest hrp).
	resp = _handle_deriveaddresses(srv, _make_params(
		json.Value(json.String("wpkh(0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798)"))))
	_, has_err = resp.error.?
	testing.expect(t, !has_err, "deriveaddresses ok")
	addrs, _ := resp.result.(json.Array)
	testing.expect_value(t, len(addrs), 1)
	if len(addrs) == 1 {
		a, _ := addrs[0].(json.String)
		testing.expect(t, strings.has_prefix(string(a), "bcrt1q"), "regtest bech32 address")
	}

	// scantxoutset: raw(51) matches every OP_1 coinbase output in the
	// test chain (12 blocks, all subsidies unspent).
	scanobj := make(json.Object, 1, context.temp_allocator)
	scanobj["desc"] = json.Value(json.String("raw(51)"))
	objs := make(json.Array, 1, context.temp_allocator)
	objs[0] = json.Value(scanobj)
	resp = _handle_scantxoutset(srv, _make_params(json.Value(json.String("start")), json.Value(objs)))
	err_val, scan_err := resp.error.?
	testing.expect(t, !scan_err, fmt.tprintf("scantxoutset error: %v", err_val))
	res, _ := resp.result.(json.Object)
	success, _ := res["success"].(json.Boolean)
	testing.expect(t, bool(success), "scan succeeds")
	unspents, _ := res["unspents"].(json.Array)
	testing.expect_value(t, len(unspents), 12)

	expected: i64 = 0
	for h in 0 ..< 12 {
		expected += consensus.get_block_subsidy(h, params)
	}
	total, _ := res["total_amount"].(json.Float)
	testing.expect_value(t, i64(f64(total) * 100_000_000 + 0.5), expected)
}

// The JSON parser recurses per nesting level; a deeply nested body must be
// refused before it reaches the parser (it overflowed the connection thread's
// stack). Brackets inside strings do not count.
@(test)
test_json_depth_limit :: proc(t: ^testing.T) {
	testing.expect(t, _json_depth_ok(transmute([]byte)string(`{"method":"getblock","params":[["a",{"b":[1,2]}]]}`)), "ordinary request")
	deep := make([]byte, 200_000, context.temp_allocator)
	for i in 0 ..< len(deep) { deep[i] = '[' }
	testing.expect(t, !_json_depth_ok(deep), "200k-deep array must be refused")
	in_str := make([dynamic]byte, 0, 5000, context.temp_allocator)
	append(&in_str, `{"params":["`)
	for _ in 0 ..< 4000 { append(&in_str, '[') }
	append(&in_str, `\"[["]}`)
	testing.expect(t, _json_depth_ok(in_str[:]), "brackets inside a string are data")
	edge := make([dynamic]byte, 0, 2048, context.temp_allocator)
	for _ in 0 ..< MAX_JSON_DEPTH { append(&edge, '[') }
	for _ in 0 ..< MAX_JSON_DEPTH { append(&edge, ']') }
	testing.expect(t, _json_depth_ok(edge[:]), "exactly the limit is allowed")
	// And the dispatcher answers a too-deep body with a parse error instead of crashing.
	srv: RPC_Server
	out := string(_handle_body(&srv, deep))
	testing.expect(t, strings.contains(out, "-32700") || strings.contains(out, "arse"), "deep body → parse error")
}

// Range bounds: anything past the BIP32 unhardened limit is refused, so the
// callers' size checks can never overflow.
@(test)
test_parse_range_bounds :: proc(t: ^testing.T) {
	arr :: proc(b, e: i64) -> json.Value {
		a := make(json.Array, 2, context.temp_allocator)
		a[0] = json.Value(json.Integer(b))
		a[1] = json.Value(json.Integer(e))
		return json.Value(a)
	}
	b, e, ok := _parse_range(arr(5, 20))
	testing.expect(t, ok && b == 5 && e == 20, "ordinary range")
	_, _, ok = _parse_range(arr(0, max(i64)))
	testing.expect(t, !ok, "[0, 2^63-1] must be refused (size check overflowed)")
	_, _, ok = _parse_range(arr(0, 0x8000_0000))
	testing.expect(t, !ok, "2^31 is not an unhardened index")
	_, e, ok = _parse_range(arr(0, 0x7fff_ffff))
	testing.expect(t, ok && e == 0x7fff_ffff, "2^31-1 is the last valid index")
	_, _, ok = _parse_range(json.Value(json.Integer(max(i64))))
	testing.expect(t, !ok, "huge single end")
	_, _, ok = _parse_range(json.Value(json.Float(1e300)))
	testing.expect(t, !ok, "huge float end")
	_, _, ok = _parse_range(arr(-1, 5))
	testing.expect(t, !ok, "negative begin")
	_, _, ok = _parse_range(arr(9, 3))
	testing.expect(t, !ok, "end before begin")
}

// A request marked "jsonrpc":"2.0" gets a strict 2.0 reply (Core v28+): the
// version member and exactly one of result / error. Strict clients (jsonrpsee,
// used by the CUSF enforcer) fail to parse a success that carries
// "error":null. Unmarked requests keep the legacy shape with both members.
@(test)
test_jsonrpc_v2_response_shape :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "jsonrpc_v2", 3)
	defer _cleanup_test(srv, cs, mp, params, dir)

	body :: proc(srv: ^RPC_Server, s: string) -> string {
		return string(_handle_body(srv, transmute([]byte)s))
	}

	ok2 := body(srv, `{"jsonrpc":"2.0","id":7,"method":"getblockcount","params":[]}`)
	testing.expect_value(t, ok2, `{"jsonrpc":"2.0","result":2,"id":7}`)

	err2 := body(srv, `{"jsonrpc":"2.0","id":8,"method":"nosuchmethod"}`)
	testing.expect(t, strings.has_prefix(err2, `{"jsonrpc":"2.0","error":{"code":-32601,`), err2)
	testing.expect(t, !strings.contains(err2, `"result"`), "no result member on a 2.0 error")
	testing.expect(t, strings.has_suffix(err2, `,"id":8}`), err2)

	// Legacy: 1.0, or no version at all.
	testing.expect_value(t, body(srv, `{"jsonrpc":"1.0","id":1,"method":"getblockcount","params":[]}`), `{"result":2,"error":null,"id":1}`)
	testing.expect_value(t, body(srv, `{"id":"x","method":"getblockcount"}`), `{"result":2,"error":null,"id":"x"}`)
	legacy_err := body(srv, `{"id":1,"method":"nosuchmethod"}`)
	testing.expect(t, strings.has_prefix(legacy_err, `{"result":null,"error":{"code":-32601,`), legacy_err)

	// A batch answers each element in its own dialect.
	batch := body(srv, `[{"jsonrpc":"2.0","id":1,"method":"getblockcount"},{"id":2,"method":"getblockcount"}]`)
	testing.expect_value(t, batch, `[{"jsonrpc":"2.0","result":2,"id":1},{"result":2,"error":null,"id":2}]`)
}

// getchainstates / getzmqnotifications: what a Core client probes at startup.
@(test)
test_getchainstates_and_zmqnotifications :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "chainstates", 4)
	defer _cleanup_test(srv, cs, mp, params, dir)

	resp := _handle_getchainstates(srv, nil)
	_, has_err := resp.error.?
	testing.expect(t, !has_err, "getchainstates succeeds")
	obj := resp.result.(json.Object)
	testing.expect_value(t, obj["headers"].(json.Integer), json.Integer(3))
	states := obj["chainstates"].(json.Array)
	testing.expect_value(t, len(states), 1)
	state := states[0].(json.Object)
	testing.expect_value(t, state["blocks"].(json.Integer), json.Integer(3))
	testing.expect_value(t, state["validated"].(json.Boolean), json.Boolean(true))
	_, has_snapshot := state["snapshot_blockhash"]
	testing.expect(t, !has_snapshot, "no assumeutxo snapshot")
	tip_hash, _ := chain.chain_tip(cs)
	testing.expect_value(t, string(state["bestblockhash"].(json.String)), _hash_to_hex(tip_hash))

	none := _handle_getzmqnotifications(srv, nil)
	testing.expect_value(t, len(none.result.(json.Array)), 0)
	srv.zmq_types = []string{"pubsequence"}
	srv.zmq_addrs = []string{"tcp://127.0.0.1:29000"}
	one := _handle_getzmqnotifications(srv, nil).result.(json.Array)
	testing.expect_value(t, len(one), 1)
	note := one[0].(json.Object)
	testing.expect_value(t, string(note["type"].(json.String)), "pubsequence")
	testing.expect_value(t, string(note["address"].(json.String)), "tcp://127.0.0.1:29000")
	srv.zmq_types = nil
	srv.zmq_addrs = nil
}

// REST helpers: request-line parsing, extension split, and header bytes read
// straight from the block file (they must hash to the block's hash).
@(test)
test_rest_helpers :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "rest", 4)
	defer _cleanup_test(srv, cs, mp, params, dir)

	m, target, ok := _http_request_line("GET /rest/headers/00ab.bin?count=5 HTTP/1.1\r\nHost: x\r\nAccept: */*")
	testing.expect(t, ok, "request line parses")
	testing.expect_value(t, m, "GET")
	testing.expect_value(t, target, "/rest/headers/00ab.bin?count=5")
	m, _, ok = _http_request_line("POST / HTTP/1.1\nHost: x")
	testing.expect(t, ok && m == "POST", "LF-only request line")
	_, _, ok = _http_request_line("garbage")
	testing.expect(t, !ok, "malformed request line")

	name, ext, eok := _rest_split_ext("abcd.hex")
	testing.expect(t, eok && name == "abcd" && ext == "hex", "extension split")
	_, _, eok = _rest_split_ext("abcd.xml")
	testing.expect(t, !eok, "unknown format")
	_, _, eok = _rest_split_ext("abcd")
	testing.expect(t, !eok, "no format")

	for h in 0 ..= 3 {
		hash := cs.active_chain[h]
		entry := cs.block_index.entries[hash]
		raw, rok := _rest_header_bytes(srv, entry)
		testing.expect(t, rok, "header bytes available")
		testing.expect_value(t, len(raw), 80)
		testing.expect_value(t, crypto.sha256d(raw), hash)
	}
}

// Named parameters are rewritten to positions using Core's argument names.
@(test)
test_named_params_to_positional :: proc(t: ^testing.T) {
	parse :: proc(text: string) -> json.Value {
		v, _ := json.parse_string(text, json.DEFAULT_SPECIFICATION, true, context.temp_allocator)
		return v
	}

	// A gap before the last given argument becomes null.
	out, msg := _positional_params("prioritisetransaction", parse(`{"txid":"ab","fee_delta":-5}`))
	testing.expect_value(t, msg, "")
	arr := out.(json.Array)
	testing.expect_value(t, len(arr), 3)
	testing.expect_value(t, arr[0].(json.String), "ab")
	_, is_null := arr[1].(json.Null)
	testing.expect(t, is_null, "skipped argument is null")
	delta, delta_ok := _get_int_param(out, 2)
	testing.expect(t, delta_ok && delta == -5, "fee_delta lands in position 2")
	_, dummy_ok := _get_int_param(out, 1)
	testing.expect(t, !dummy_ok, "null reads as not given")

	// Aliases, and trailing arguments left out.
	out, msg = _positional_params("getblock", parse(`{"verbose":2,"blockhash":"00"}`))
	testing.expect_value(t, msg, "")
	testing.expect_value(t, len(out.(json.Array)), 2)
	out, msg = _positional_params("getblock", parse(`{"blockhash":"00"}`))
	testing.expect_value(t, len(out.(json.Array)), 1)

	// Unknown names are refused; an empty object is "no parameters".
	_, msg = _positional_params("getblock", parse(`{"nope":1}`))
	testing.expect(t, msg != "", "unknown named parameter refused")
	out, msg = _positional_params("getblockcount", parse(`{}`))
	testing.expect_value(t, msg, "")
	testing.expect_value(t, len(out.(json.Array)), 0)

	// Positional params pass through untouched.
	out, msg = _positional_params("getblockhash", parse(`[5]`))
	testing.expect_value(t, msg, "")
	h, h_ok := _get_int_param(out, 0)
	testing.expect(t, h_ok && h == 5, "array params unchanged")
}

// gettxoutsetinfo follows Core: the default computes hash_serialized_3 and
// the transaction count from a full scan; "muhash" computes MuHash3072;
// "none" skips the hash; historical queries need the coinstatsindex.
@(test)
test_gettxoutsetinfo_core_fields :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "txoutset", 12)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))

	resp := _handle_gettxoutsetinfo(srv, _make_params())
	_, has_err := resp.error.?
	testing.expect(t, !has_err, "default call succeeds")
	obj := resp.result.(json.Object)
	testing.expect_value(t, obj["height"].(json.Integer), json.Integer(11))
	testing.expect_value(t, obj["txouts"].(json.Integer), json.Integer(12))
	testing.expect_value(t, obj["transactions"].(json.Integer), json.Integer(12))
	h, has_hash := obj["hash_serialized_3"].(json.String)
	testing.expect(t, has_hash && len(h) == 64, "hash_serialized_3 present")
	_, has_bogo := obj["bogosize"]
	testing.expect(t, has_bogo, "bogosize present")

	// Same set, same hash; and the hash is not a constant.
	again := _handle_gettxoutsetinfo(srv, _make_params(json.Value(json.String("hash_serialized_3"))))
	testing.expect_value(t, again.result.(json.Object)["hash_serialized_3"].(json.String), h)
	testing.expect(t, h != "0000000000000000000000000000000000000000000000000000000000000000", "hash computed")

	none := _handle_gettxoutsetinfo(srv, _make_params(json.Value(json.String("none"))))
	none_obj := none.result.(json.Object)
	_, none_has_hash := none_obj["hash_serialized_3"]
	testing.expect(t, !none_has_hash, "no hash with hash_type none")
	testing.expect_value(t, none_obj["txouts"].(json.Integer), json.Integer(12))

	mu := _handle_gettxoutsetinfo(srv, _make_params(json.Value(json.String("muhash"))))
	mu_obj := mu.result.(json.Object)
	mh, has_mu := mu_obj["muhash"].(json.String)
	testing.expect(t, has_mu && len(mh) == 64 && mh != h, "muhash present and distinct")
	_, mu_has_ser := mu_obj["hash_serialized_3"]
	testing.expect(t, !mu_has_ser, "only the requested hash is returned")
	testing.expect_value(t, mu_obj["transactions"].(json.Integer), json.Integer(12))

	bad := _handle_gettxoutsetinfo(srv, _make_params(json.Value(json.String("bogus"))))
	_, bad_err := bad.error.?
	testing.expect(t, bad_err, "unknown hash_type refused")
	hist := _handle_gettxoutsetinfo(srv, _make_params(json.Value(json.String("none")), json.Value(json.Integer(5))))
	_, hist_err := hist.error.?
	testing.expect(t, hist_err, "historical query refused")
}

// The eCash network — and only it — reports a user agent that starts with
// "/eCash".
@(test)
test_user_agent_is_ecash_only_on_ecash :: proc(t: ^testing.T) {
	testing.expect(t, strings.has_prefix(wire.user_agent(true), "/eCash"), "eCash prefix on eCash")
	testing.expect(t, strings.contains(wire.user_agent(true), "Forseti:"), "still names Forseti")
	testing.expect_value(t, wire.user_agent(false), wire.NODE_USER_AGENT)
	testing.expect(t, !strings.contains(wire.NODE_USER_AGENT, "eCash"), "plain agent elsewhere")

	srv, cs, mp, params, dir := _make_test_rpc_server(t, "ua", 2)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))
	info := _handle_getnetworkinfo(srv, _make_params()).result.(json.Object)
	testing.expect_value(t, info["subversion"].(json.String), wire.NODE_USER_AGENT)
	testing.expect_value(t, info["version"].(json.Integer), json.Integer(CORE_COMPAT_VERSION))

	ecash := params^
	ecash.ecash_rules = true
	saved := srv.params
	srv.params = &ecash
	info = _handle_getnetworkinfo(srv, _make_params()).result.(json.Object)
	srv.params = saved
	testing.expect_value(t, info["subversion"].(json.String), wire.ECASH_NODE_USER_AGENT)
	testing.expect_value(t, info["version"].(json.Integer), json.Integer(CORE_COMPAT_VERSION))
}

// An RPC handler must run WITH the node lock held. The lock used to be taken
// and released inside an `if` block before the handler ran (a scoped `defer`),
// leaving every RPC unserialized against the P2P thread. A second thread
// tries the lock while a handler is running: it must not get it.
@(test)
test_rpc_handler_holds_node_lock :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "nodelock", 3)
	defer _cleanup_test(srv, cs, mp, params, dir)

	// The probe: once the main thread holds the lock (as a handler would via
	// _dispatch), a foreign thread's try-lock must fail.
	probe: _Lock_Probe
	th := thread.create_and_start_with_data(&probe, proc(data: rawptr) {
		p := cast(^_Lock_Probe)data
		for !sync.atomic_load(&p.inside) {
			time.sleep(time.Millisecond)
		}
		if chain.node_try_lock() {
			p.acquired = true
			chain.node_unlock()
		}
		sync.atomic_store(&p.done, true)
	})
	defer thread.destroy(th)

	// A handler that takes measurable time: mark, wait for the probe, return.
	_test_lock_probe = &probe
	defer _test_lock_probe = nil
	resp := _dispatch(srv, RPC_Request{method = "getblockcount", params = json.Value(nil), id = json.Value(json.Integer(1))})
	_, has_err := resp.error.?
	testing.expect(t, !has_err, "getblockcount ok")
	thread.join(th)
	testing.expect(t, !probe.acquired, "no other thread can take the node lock while an RPC handler runs")

	// And the lock is released afterwards.
	testing.expect(t, chain.node_try_lock(), "lock free after the RPC")
	chain.node_unlock()
}

// gettxoutsetinfo with --coinstatsindex: answered from the index for muhash
// and none, for the tip and for any earlier block, with Core's extra fields.
@(test)
test_gettxoutsetinfo_with_coinstatsindex :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "txoutset_ix", 12)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))

	// Without the index a height is refused.
	no_ix := _handle_gettxoutsetinfo(srv, _make_params(json.Value(json.String("muhash")), json.Value(json.Integer(5))))
	_, no_ix_err := no_ix.error.?
	testing.expect(t, no_ix_err, "height needs the index")

	ix, ix_ok := chain.coin_stats_index_open(dir)
	testing.expect(t, ix_ok, "index opens")
	cs.coin_stats = ix
	testing.expect(t, chain.coin_stats_index_catchup(cs), "index built from the block files")

	info := _handle_getindexinfo(srv, _make_params()).result.(json.Object)["coinstatsindex"].(json.Object)
	testing.expect_value(t, info["synced"].(json.Boolean), json.Boolean(true))
	testing.expect_value(t, info["best_block_height"].(json.Integer), json.Integer(11))

	tip := _handle_gettxoutsetinfo(srv, _make_params(json.Value(json.String("muhash")))).result.(json.Object)
	testing.expect_value(t, tip["height"].(json.Integer), json.Integer(11))
	// Genesis is unspendable in the index: 11 coinbases, not the database's 12.
	testing.expect_value(t, tip["txouts"].(json.Integer), json.Integer(11))
	_, has_tx := tip["transactions"]
	testing.expect(t, !has_tx, "no transaction count from the index (Core)")
	_, has_unsp := tip["total_unspendable_amount"]
	testing.expect(t, has_unsp, "total_unspendable_amount present")
	bi := tip["block_info"].(json.Object)
	testing.expect_value(t, bi["coinbase"].(json.Float), json.Float(50))
	testing.expect_value(t, bi["prevout_spent"].(json.Float), json.Float(0))
	_, has_uns := bi["unspendables"].(json.Object)["unclaimed_rewards"]
	testing.expect(t, has_uns, "unspendables breakdown present")
	tip_mu := tip["muhash"].(json.String)

	// By height and by hash; a different height has a different set.
	at5 := _handle_gettxoutsetinfo(srv, _make_params(json.Value(json.String("muhash")), json.Value(json.Integer(5)))).result.(json.Object)
	testing.expect_value(t, at5["height"].(json.Integer), json.Integer(5))
	testing.expect_value(t, at5["txouts"].(json.Integer), json.Integer(5))
	testing.expect(t, at5["muhash"].(json.String) != tip_mu, "muhash differs by height")
	by_hash := _handle_gettxoutsetinfo(srv, _make_params(json.Value(json.String("muhash")), json.Value(at5["bestblock"].(json.String)))).result.(json.Object)
	testing.expect_value(t, by_hash["muhash"].(json.String), at5["muhash"].(json.String))
	g := _handle_gettxoutsetinfo(srv, _make_params(json.Value(json.String("none")), json.Value(json.Integer(0)))).result.(json.Object)
	testing.expect_value(t, g["txouts"].(json.Integer), json.Integer(0))
	testing.expect_value(t, g["block_info"].(json.Object)["unspendables"].(json.Object)["genesis_block"].(json.Float), json.Float(50))

	// use_index=false scans instead (and then sees the database's 12 coins).
	scan := _handle_gettxoutsetinfo(srv, _make_params(json.Value(json.String("muhash")), json.Value(json.Null(nil)), json.Value(json.Boolean(false)))).result.(json.Object)
	testing.expect_value(t, scan["txouts"].(json.Integer), json.Integer(12))
	_, scan_has_tx := scan["transactions"]
	testing.expect(t, scan_has_tx, "scan path reports transactions")

	// Refusals, as in Core.
	for bad in ([][]json.Value {
		{json.Value(json.String("hash_serialized_3")), json.Value(json.Integer(5))},
		{json.Value(json.String("muhash")), json.Value(json.Integer(5)), json.Value(json.Boolean(false))},
		{json.Value(json.String("muhash")), json.Value(json.Integer(99))},
		{json.Value(json.String("muhash")), json.Value(json.Integer(-1))},
	}) {
		arr := make(json.Array, len(bad), context.temp_allocator)
		copy(arr[:], bad)
		r := _handle_gettxoutsetinfo(srv, json.Value(arr))
		_, e := r.error.?
		testing.expect(t, e, "refused")
	}
}

// getblockheader must answer for a block whose body the node does not have
// (headers-first sync, pruned): the merkle root comes from the block index.
@(test)
test_getblockheader_without_block_data :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "blkhdr_nodata", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))

	hash := cs.active_chain[3]
	p := _make_params(json.Value(json.String(_hash_to_hex(hash))), json.Value(json.Boolean(false)))
	with_data, wd_ok := _handle_getblockheader(srv, p).result.(json.String)
	testing.expect(t, wd_ok, "header with block data")

	entry := cs.block_index.entries[hash]
	entry.status -= {.Has_Data}
	resp := _handle_getblockheader(srv, p)
	_, has_err := resp.error.?
	testing.expect(t, !has_err, "header-only block should be served")
	without, wo_ok := resp.result.(json.String)
	testing.expect(t, wo_ok && string(without) == string(with_data), "same 80 bytes with and without the block")

	pv := _make_params(json.Value(json.String(_hash_to_hex(hash))))
	obj, obj_ok := _handle_getblockheader(srv, pv).result.(json.Object)
	testing.expect(t, obj_ok, "verbose header")
	if obj_ok {
		_, has_target := obj["target"].(json.String)
		testing.expect(t, has_target, "target present")
		mr, mr_ok := obj["merkleroot"].(json.String)
		testing.expect(t, mr_ok && len(mr) == 64 && string(mr) != _hash_to_hex(HASH_ZERO), "merkleroot from the index")
	}
}

// Descriptor inference, script wrapping and number formatting, against
// values printed by Bitcoin Core v30.6 (decodescript / getdifficulty, signet).
@(test)
test_core_format_matches_core :: proc(t: ^testing.T) {
	sp := &consensus.SIGNET_PARAMS
	crypto.init_secp256k1()
	hex :: proc(s: string) -> []byte {
		b, _ := _hex_decode(s)
		return b
	}
	PK :: "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"
	PK2 :: "03c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
	testing.expect_value(t, _infer_descriptor(hex("21" + PK + "ac"), sp), "pk(" + PK + ")#gn28ywm7")
	testing.expect_value(t, _infer_descriptor(hex("5121" + PK + "21" + PK2 + "52ae"), sp), "multi(1," + PK + "," + PK2 + ")#deprn8pz")
	testing.expect_value(t, _infer_descriptor(hex("5120" + PK[2:]), sp), "rawtr(" + PK[2:] + ")#xsjqcczm")
	// An x coordinate that is not on the curve falls back to addr().
	testing.expect_value(t, _infer_descriptor(hex("51205555555555555555555555555555555555555555555555555555555555555555"), sp), "addr(tb1p242424242424242424242424242424242424242424242424242std2dxg)#j0w9pasz")
	testing.expect_value(t, _infer_descriptor(hex("6a0548656c6c6f"), sp), "raw(6a0548656c6c6f)#p5l78u99")
	testing.expect_value(t, _script_type_name(hex("5121" + PK + "21" + PK2 + "52ae")), "multisig")

	testing.expect(t, _script_wrappable(hex("51")), "OP_1 can be wrapped")
	testing.expect(t, _script_wrappable(nil), "the empty script can be wrapped")
	testing.expect(t, !_script_wrappable(hex("4c")), "a truncated push cannot")
	testing.expect(t, !_script_wrappable(hex("6a00")), "an unspendable script cannot")
	testing.expect(t, !_script_wrappable(hex("50")), "OP_SUCCESS80 cannot")
	testing.expect(t, !_script_wrappable(hex("ba")), "OP_CHECKSIGADD cannot")
	testing.expect_value(t, _script_asm(hex("4c")), "[error]")

	out :: proc(v: json.Value) -> string {
		b := strings.builder_make(context.temp_allocator)
		_write_json_value(&b, v)
		return strings.to_string(b)
	}
	testing.expect_value(t, out(json.Value(json.Float(0.003063436770777239))), "0.003063436770777239")
	testing.expect_value(t, out(json.Value(json.Float(50.0))), "50.00000000")
	testing.expect_value(t, out(json.Value(json.Float(0.00001))), "0.00001000")
	testing.expect_value(t, out(json.Value(json.Float(0.0))), "0.00000000")
}

// A 35-character testnet/signet P2SH address (Core: valid, isscript).
@(test)
test_validateaddress_testnet_p2sh :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "valaddr_p2sh", 1)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))

	obj, ok := _handle_validateaddress(srv, _make_params(json.Value(json.String("2MzQwSSnBHWHqSAqtTVQ6v47XtaisrJa1Vc")))).result.(json.Object)
	testing.expect(t, ok, "result object")
	if !ok { return }
	valid, _ := obj["isvalid"].(json.Boolean)
	testing.expect(t, bool(valid), "35-character P2SH address is valid")
	spk, _ := obj["scriptPubKey"].(json.String)
	testing.expect_value(t, string(spk), "a9144e9f39ca4688ff102128ea4ccda34105324305b087")

	bad, bad_ok := _handle_validateaddress(srv, _make_params(json.Value(json.String("notanaddress")))).result.(json.Object)
	testing.expect(t, bad_ok, "result object for an invalid address")
	if bad_ok {
		_, has_addr := bad["address"]
		testing.expect(t, !has_addr, "an invalid address is not echoed back")
		_, has_error := bad["error"].(json.String)
		testing.expect(t, has_error, "an invalid address carries an error")
	}
}

// Expected values in the four tests below are Bitcoin Core v30.6's answers.

@(test)
test_wsh_miniscript_descriptor_matches_core :: proc(t: ^testing.T) {
	hex :: proc(s: string) -> []byte {
		b, _ := _hex_decode(s)
		return b
	}
	K1 :: "02c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5"
	K2 :: "03f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
	K3 :: "02e493dbf1c10d80f3581e4904930b1404cc6c13900ee0758474fa94abe8c4cd13"
	testing.expect_value(t, _wsh_descriptor(hex("21" + K1 + "ad029000b2")),
		"wsh(and_v(v:pk(" + K1 + "),older(144)))#8tvv6dk4")
	testing.expect_value(t, _wsh_descriptor(hex("21" + K1 + "ac736421" + K2 + "ad0164b168")),
		"wsh(or_d(pk(" + K1 + "),and_v(v:pk(" + K2 + "),after(100))))#cy98kh3j")
	testing.expect_value(t, _wsh_descriptor(hex("21" + K1 + "ac7c21" + K2 + "ac937c21" + K3 + "ac935287")),
		"wsh(thresh(2,pk(" + K1 + "),s:pk(" + K2 + "),s:pk(" + K3 + ")))#rupkfav5")
	testing.expect_value(t, _wsh_descriptor(hex("5121" + K1 + "21" + K2 + "52ae")),
		"wsh(multi(1," + K1 + "," + K2 + "))#sqdamda9")
	// pk_h cannot be inferred (no key for the hash), and a bare pk() is not
	// used either: both fall back to addr().
	testing.expect_value(t, _wsh_descriptor(hex("21" + K1 + "ac6476a914000102030405060708090a0b0c0d0e0f1011121388ad0164b268")), "")
	// Not a script at all.
	testing.expect_value(t, _wsh_descriptor(hex("4c")), "")

	// Script assembly: small pushes are numbers, signatures show their hash type.
	testing.expect_value(t, _script_asm(hex("029000b2")), "144 OP_CHECKSEQUENCEVERIFY")
	testing.expect_value(t, _script_asm(hex("4f005160")), "-1 0 1 16")
	testing.expect_value(t, _script_asm(hex("bb")), "OP_UNKNOWN")
}

@(test)
test_decode_destination_matches_core :: proc(t: ^testing.T) {
	sp := &consensus.SIGNET_PARAMS
	check_bad :: proc(t: ^testing.T, sp: ^consensus.Chain_Params, addr, want_err: string, want_locs: []int, loc := #caller_location) {
		dest, err, locs := _decode_destination(addr, sp)
		testing.expect_value(t, dest.kind, Destination_Kind.None, loc)
		testing.expect_value(t, err, want_err, loc)
		testing.expect_value(t, len(locs), len(want_locs), loc)
		if len(locs) == len(want_locs) {
			for l, i in locs {
				testing.expect_value(t, l, want_locs[i], loc)
			}
		}
	}
	// One and two substituted characters are located exactly.
	check_bad(t, sp, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsy", "Invalid Bech32 checksum", {41})
	check_bad(t, sp, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxqjzsy", "Invalid Bech32 checksum", {37, 41})
	check_bad(t, sp, "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsb", "Invalid Base 32 character", {41})
	check_bad(t, sp, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4", "Invalid or unsupported Segwit (Bech32) or Base58 encoding.", {})
	check_bad(t, sp, "2N1LGaGg836mqSQqiuUBLfcyGBhyZbremDY", "Invalid checksum or length of Base58 address (P2PKH or P2SH)", {})

	// Upper case is accepted and re-encoded in lower case.
	dest, err, _ := _decode_destination("TB1QW508D6QEJXTDG4Y5R3ZARVARY0C5XW7KXPJZSX", sp)
	testing.expect_value(t, err, "")
	testing.expect_value(t, dest.kind, Destination_Kind.Witness_V0_Keyhash)
	testing.expect_value(t, _destination_address(dest, sp), "tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx")
	testing.expect_value(t, _bytes_to_hex(_destination_script(dest)), "0014751e76e8199196d454941c45d1b3a323f1433bd6")

	// Pay-to-anchor and P2SH (a 35-character address).
	dest, _, _ = _decode_destination("tb1pfees9rn5nz", sp)
	testing.expect_value(t, dest.kind, Destination_Kind.Anchor)
	testing.expect_value(t, _bytes_to_hex(_destination_script(dest)), "51024e73")
	dest, _, _ = _decode_destination("2N1LGaGg836mqSQqiuUBLfcyGBhyZbremDX", sp)
	testing.expect_value(t, dest.kind, Destination_Kind.SH)
	testing.expect_value(t, _bytes_to_hex(_destination_script(dest)), "a91458b53ea7f832e8f096e896b8713a8c6df0e892ca87")
}

@(test)
test_check_args_matches_core :: proc(t: ^testing.T) {
	arr :: proc(args: ..json.Value) -> json.Value {
		a := make(json.Array, len(args), context.temp_allocator)
		copy(a[:], args)
		return json.Value(a)
	}
	// Too few / too many arguments: the help text, code -1.
	code, msg, ok := _check_args("getblockhash", arr())
	testing.expect(t, !ok)
	testing.expect_value(t, code, RPC_Error_Code.Misc_Error)
	testing.expect(t, strings.has_prefix(msg, "getblockhash"), "help text expected")
	code, _, ok = _check_args("getblockcount", arr(json.Value(json.Integer(1))))
	testing.expect(t, !ok)
	testing.expect_value(t, code, RPC_Error_Code.Misc_Error)

	// Wrong JSON type: code -3 with Core's message.
	code, msg, ok = _check_args("getblockhash", arr(json.Value(json.String("a"))))
	testing.expect(t, !ok)
	testing.expect_value(t, code, RPC_Error_Code.Type_Error)
	testing.expect_value(t, msg, "Wrong type passed:\n{\n    \"Position 1 (height)\": \"JSON value of type string is not of expected type number\"\n}")
	_, msg, ok = _check_args("getblockheader", arr(json.Value(json.Integer(0)), json.Value(json.String("x"))))
	testing.expect(t, !ok)
	testing.expect_value(t, msg, "Wrong type passed:\n{\n    \"Position 1 (blockhash)\": \"JSON value of type number is not of expected type string\",\n    \"Position 2 (verbose)\": \"JSON value of type string is not of expected type bool\"\n}")

	// Fine: correct types, an omitted optional, an untyped argument
	// (verbosity takes a number or a bool), the optional middle argument.
	_, _, ok = _check_args("getblockhash", arr(json.Value(json.Integer(1))))
	testing.expect(t, ok)
	_, _, ok = _check_args("getblock", arr(json.Value(json.String("00")), json.Value(json.Boolean(true))))
	testing.expect(t, ok)
	_, _, ok = _check_args("prioritisetransaction", arr(json.Value(json.String("00")), json.Value(json.Null{}), json.Value(json.Integer(5))))
	testing.expect(t, ok)
	// Forseti's own methods are not checked.
	_, _, ok = _check_args("getnodestatus", arr(json.Value(json.Integer(1)), json.Value(json.Integer(2))))
	testing.expect(t, ok)
}

@(test)
test_getdeploymentinfo_bip9_matches_core :: proc(t: ^testing.T) {
	// Blocks mined on regtest signal testdummy (bit 28) the way Core's miner
	// does, so it goes defined -> started (144) -> locked_in (288) -> active (432).
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "deploy_bip9", 5)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))
	gen := _handle_generatetoaddress(srv, _make_params(json.Value(json.Integer(300)), json.Value(json.String("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"))))
	_, gen_err := gen.error.?
	testing.expect(t, !gen_err, "generatetoaddress should mine 300 blocks")
	if len(cs.active_chain) < 301 {
		return
	}

	at :: proc(t: ^testing.T, srv: ^RPC_Server, cs: ^chain.Chain_State, height: int) -> json.Object {
		p := _make_params(json.Value(json.String(_hash_to_hex(cs.active_chain[height]))))
		resp := _handle_getdeploymentinfo(srv, p)
		obj, _ := resp.result.(json.Object)
		deps, _ := obj["deployments"].(json.Object)
		return deps
	}
	bip9_of :: proc(deps: json.Object, name: string) -> (dep: json.Object, bip9: json.Object) {
		dep, _ = deps[name].(json.Object)
		bip9, _ = dep["bip9"].(json.Object)
		return
	}

	// Height 100: still defined.
	_, b := bip9_of(at(t, srv, cs, 100), "testdummy")
	testing.expect_value(t, b["status"].(json.String), "defined")
	testing.expect_value(t, b["status_next"].(json.String), "defined")
	_, has_stats := b["statistics"]
	testing.expect(t, !has_stats, "no statistics while defined")

	// Height 143 is the last block of the first period: the next block starts.
	_, b = bip9_of(at(t, srv, cs, 143), "testdummy")
	testing.expect_value(t, b["status"].(json.String), "defined")
	testing.expect_value(t, b["status_next"].(json.String), "started")

	// Height 200: started since 144, every block of the period signalling.
	_, b = bip9_of(at(t, srv, cs, 200), "testdummy")
	testing.expect_value(t, b["status"].(json.String), "started")
	testing.expect_value(t, b["since"].(json.Integer), 144)
	testing.expect_value(t, b["bit"].(json.Integer), 28)
	stats, _ := b["statistics"].(json.Object)
	testing.expect_value(t, stats["period"].(json.Integer), 144)
	testing.expect_value(t, stats["threshold"].(json.Integer), 108)
	testing.expect_value(t, stats["elapsed"].(json.Integer), 57)
	testing.expect_value(t, stats["count"].(json.Integer), 57)
	testing.expect_value(t, stats["possible"].(json.Boolean), true)
	testing.expect_value(t, len(b["signalling"].(json.String)), 57)

	// Height 300: locked in since 288; active from 432, not yet.
	d, b2 := bip9_of(at(t, srv, cs, 300), "testdummy")
	testing.expect_value(t, b2["status"].(json.String), "locked_in")
	testing.expect_value(t, b2["since"].(json.Integer), 288)
	testing.expect_value(t, d["active"].(json.Boolean), false)
	stats, _ = b2["statistics"].(json.Object)
	_, has_threshold := stats["threshold"]
	testing.expect(t, !has_threshold, "locked_in reports no threshold")

	// Taproot is always active on regtest; buried deployments are active for
	// the NEXT block (height + 1 >= activation height).
	d, b = bip9_of(at(t, srv, cs, 0), "taproot")
	testing.expect_value(t, d["type"].(json.String), "bip9")
	testing.expect_value(t, d["active"].(json.Boolean), true)
	testing.expect_value(t, d["height"].(json.Integer), 0)
	testing.expect_value(t, b["start_time"].(json.Integer), -1)
	csv, _ := at(t, srv, cs, 0)["csv"].(json.Object)
	testing.expect_value(t, csv["active"].(json.Boolean), true)
	testing.expect_value(t, csv["height"].(json.Integer), 1)
}

@(test)
test_double_prints_like_core :: proc(t: ^testing.T) {
	// Core prints a double with %.16g and an amount with 8 decimals.
	text :: proc(v: json.Value) -> string {
		b := strings.builder_make(context.temp_allocator)
		_write_json_value(&b, v)
		return strings.to_string(b)
	}
	testing.expect_value(t, text(_double(1.0)), "1")
	testing.expect_value(t, text(_double(0.0)), "0")
	testing.expect_value(t, text(_double(0.05)), "0.05")
	testing.expect_value(t, text(_double(0.03988654501291656)), "0.03988654501291656")
	testing.expect_value(t, text(json.Value(json.Float(1.0))), "1.00000000") // an amount
	f, ok := _double_of(_double(4.656542373906925e-10))
	testing.expect(t, ok)
	testing.expect_value(t, f, 4.656542373906925e-10)
}

// finalizepsbt must verify what it assembles (Core's SignPSBTInput): a wrong
// signature leaves the input unfinalized instead of yielding complete=true
// and a transaction that cannot be mined.
@(test)
test_finalizepsbt_verifies_signatures :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "finpsbt", 2)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))

	seckey := [32]u8{0 ..< 32 = 0x42}
	pub, _ := crypto.pubkey_from_seckey(seckey[:])
	pkh := crypto.hash160(pub[:])

	spk := make([]byte, 22, context.temp_allocator)
	spk[1] = 0x14
	copy(spk[2:], pkh[:])
	amount := i64(90_000)

	inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs[0] = wire.Tx_In{sequence = 0xffffffff}
	inputs[0].previous_output.hash[0] = 7
	out_spk := make([]byte, 22, context.temp_allocator)
	out_spk[1] = 0x14
	outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	outputs[0] = wire.Tx_Out{value = 80_000, script_pubkey = out_spk}
	tx := wire.Tx{version = 2, inputs = inputs, outputs = outputs}

	// BIP143 script code for P2WPKH, signed with SIGHASH_ALL.
	code := make([]byte, 25, context.temp_allocator)
	code[0] = 0x76; code[1] = 0xa9; code[2] = 0x14; code[23] = 0x88; code[24] = 0xac
	copy(code[3:], pkh[:])
	sighash := script.compute_sighash_witness_v0(&tx, 0, code, amount, 1)
	der, n, sign_ok := crypto.sign_ecdsa(seckey[:], sighash)
	testing.expect(t, sign_ok, "sign")
	sig := make([]byte, n + 1, context.temp_allocator)
	copy(sig, der[:n])
	sig[n] = 0x01

	build :: proc(tx: ^wire.Tx, amount: i64, spk: []byte, pub: []byte, sig: []byte) -> json.Value {
		p := psbt.new_from_tx(tx, context.temp_allocator)
		w := wire.writer_init(context.temp_allocator)
		out := wire.Tx_Out{value = amount, script_pubkey = spk}
		wire.serialize_tx_out(&w, &out)
		psbt._set_pair(&p.inputs[0], psbt.IN_WITNESS_UTXO, wire.writer_bytes(&w), context.temp_allocator)
		key := make([]byte, 1 + len(pub), context.temp_allocator)
		key[0] = psbt.IN_PARTIAL_SIG
		copy(key[1:], pub)
		append(&p.inputs[0], psbt.Key_Pair{key = key, value = sig})
		return _make_params(json.Value(json.String(psbt.serialize_base64(&p, context.temp_allocator))))
	}

	// A correct signature: complete, with the network transaction.
	{
		resp := _handle_finalizepsbt(srv, build(&tx, amount, spk, pub[:], sig))
		obj, ok := resp.result.(json.Object)
		testing.expect(t, ok, "result object")
		if ok {
			c, _ := obj["complete"].(json.Boolean)
			testing.expect(t, bool(c), "valid signature finalizes")
			_, has_hex := obj["hex"]
			testing.expect(t, has_hex, "complete result carries hex")
		}
	}
	// One flipped byte in the signature: not complete, PSBT handed back with
	// the partial signature still in it.
	{
		bad := make([]byte, len(sig), context.temp_allocator)
		copy(bad, sig)
		bad[10] ~= 0x01
		resp := _handle_finalizepsbt(srv, build(&tx, amount, spk, pub[:], bad))
		obj, ok := resp.result.(json.Object)
		testing.expect(t, ok, "result object")
		if ok {
			c, _ := obj["complete"].(json.Boolean)
			testing.expect(t, !bool(c), "wrong signature must not finalize")
			_, has_hex := obj["hex"]
			testing.expect(t, !has_hex, "no transaction for an incomplete PSBT")
			b64, _ := obj["psbt"].(json.String)
			back, derr := psbt.deserialize_base64(string(b64), context.temp_allocator)
			testing.expect_value(t, derr, psbt.Error.None)
			if derr == .None {
				testing.expect(t, !psbt.is_finalized(&back, 0), "input left unfinalized")
			}
		}
	}
}

// eCash only: a block template goes to callers that acknowledge the
// bip300301 rule (the enforcer), and says "!bip300301" in its rules.
@(test)
test_getblocktemplate_bip300301_rule_on_ecash :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "gbt_ecash", 101)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))

	request :: proc(names: ..string) -> json.Value {
		req := make(json.Object, 1, context.temp_allocator)
		rules := make(json.Array, 0, context.temp_allocator)
		for n in names {
			append(&rules, json.Value(json.String(n)))
		}
		req["rules"] = json.Value(rules)
		return _make_params(json.Value(req))
	}
	has_rule :: proc(resp: RPC_Response, rule: string) -> bool {
		obj, ok := resp.result.(json.Object)
		if !ok { return false }
		arr, _ := obj["rules"].(json.Array)
		for r in arr {
			if s, _ := r.(json.String); string(s) == rule { return true }
		}
		return false
	}

	// Every other network: unchanged.
	plain := _handle_getblocktemplate(srv, request("segwit"))
	_, plain_err := plain.error.?
	testing.expect(t, !plain_err, "no bip300301 requirement off eCash")
	testing.expect(t, !has_rule(plain, "!bip300301"))

	ecash := params^
	ecash.ecash_rules = true
	saved := srv.params
	srv.params = &ecash
	defer srv.params = saved

	refused := _handle_getblocktemplate(srv, request("segwit"))
	e, is_err := refused.error.?
	testing.expect(t, is_err, "refused without the rule")
	if is_err {
		testing.expect_value(t, e.code, RPC_Error_Code.Invalid_Parameter)
		testing.expect(t, strings.contains(e.message, "bip300301_enforcer"))
	}

	served := _handle_getblocktemplate(srv, request("segwit", "bip300301"))
	_, served_err := served.error.?
	testing.expect(t, !served_err, "served with the rule")
	testing.expect(t, has_rule(served, "!bip300301"))

	srv.deprecated_gbt = true
	lifted := _handle_getblocktemplate(srv, request("segwit"))
	_, lifted_err := lifted.error.?
	testing.expect(t, !lifted_err, "--deprecatedrpc=getblocktemplate lifts it")
	testing.expect(t, has_rule(lifted, "!bip300301"))
}

@(test)
test_drivechain_script_type_name_only_on_ecash :: proc(t: ^testing.T) {
	spk := []byte{0xb7, 0x01, 0x00, 0x51}
	saved := Ecash_Script_Types
	defer Ecash_Script_Types = saved
	Ecash_Script_Types = false
	testing.expect_value(t, _script_type_name(spk), "nonstandard")
	Ecash_Script_Types = true
	testing.expect_value(t, _script_type_name(spk), "drivechain")
	testing.expect_value(t, _script_type_name([]byte{0xb7, 0x01, 0x00}), "nonstandard")
}

// dumptxoutset writes Core's snapshot file: header, then per-txid groups.
@(test)
test_dumptxoutset_writes_core_snapshot :: proc(t: ^testing.T) {
	srv, cs, mp, params, dir := _make_test_rpc_server(t, "dumptxoutset", 3)
	defer _cleanup_test(srv, cs, mp, params, dir)
	srv._current_id = json.Value(json.Integer(1))
	srv.data_dir = dir
	tip_hash, tip_height := chain.chain_tip(cs)
	testing.expect_value(t, tip_height, 2) // the helper builds genesis + 2 blocks, 3 coins

	call :: proc(srv: ^RPC_Server, args: ..json.Value) -> RPC_Response {
		arr := make(json.Array, 0, len(args), context.temp_allocator)
		for a in args { append(&arr, a) }
		return _handle_dumptxoutset(srv, json.Value(arr))
	}

	// No type: Core's error.
	r0 := call(srv, json.Value(json.String("snap.dat")))
	e0, has0 := r0.error.?
	testing.expect(t, has0)
	testing.expect_value(t, e0.message, "Invalid snapshot type \"\" specified. Please specify \"rollback\" or \"latest\"")

	r1 := call(srv, json.Value(json.String("snap.dat")), json.Value(json.String("latest")))
	_, has1 := r1.error.?
	testing.expect(t, !has1, "latest snapshot written")
	obj := r1.result.(json.Object)
	testing.expect_value(t, obj["coins_written"].(json.Integer), json.Integer(3))
	testing.expect_value(t, obj["base_height"].(json.Integer), json.Integer(2))
	testing.expect_value(t, obj["nchaintx"].(json.Integer), json.Integer(3))

	path := string(obj["path"].(json.String))
	data, rerr := os.read_entire_file(path, context.temp_allocator)
	testing.expect(t, rerr == nil)
	// 'utxo' 0xff | version 2 | magic | base hash | coin count
	testing.expect(t, len(data) > 51)
	testing.expect(t, string(data[:5]) == "utxo\xff" && data[5] == 2 && data[6] == 0)
	m := srv.params.network_magic
	testing.expect(t, data[7] == byte(m) && data[10] == byte(m >> 24))
	testing.expect(t, string(data[11:43]) == string(tip_hash[:]))
	testing.expect(t, data[43] == 3 && data[44] == 0)
	// Three coinbases, one output each: txid(32) 01 00 | code | amount | script.
	// A 50 BTC output of script 0x51: VARINT(height*2+1), 0x32, 0x07 0x51.
	testing.expect_value(t, len(data), 51 + 3 * (32 + 2 + 1 + 1 + 2))
	rec := data[51:]
	testing.expect(t, rec[32] == 1 && rec[33] == 0)
	testing.expect(t, rec[35] == 0x32 && rec[36] == 7 && rec[37] == 0x51)

	// The file is never overwritten.
	r2 := call(srv, json.Value(json.String("snap.dat")), json.Value(json.String("latest")))
	e2, has2 := r2.error.?
	testing.expect(t, has2)
	testing.expect(t, strings.has_suffix(e2.message, "move it out of the way first"))

	// Roll back to height 1, dump, and return to the tip.
	opts := make(json.Object, 1, context.temp_allocator)
	opts["rollback"] = json.Value(json.Integer(1))
	r3 := call(srv, json.Value(json.String("snap1.dat")), json.Value(json.String("rollback")), json.Value(opts))
	_, has3 := r3.error.?
	testing.expect(t, !has3, "rollback snapshot written")
	obj3 := r3.result.(json.Object)
	testing.expect_value(t, obj3["coins_written"].(json.Integer), json.Integer(2))
	testing.expect_value(t, obj3["base_height"].(json.Integer), json.Integer(1))
	after_hash, after_height := chain.chain_tip(cs)
	testing.expect_value(t, after_height, 2)
	testing.expect(t, after_hash == tip_hash, "back at the tip")
}

// Core's OBJ_NAMED_PARAMS: `dumptxoutset path=… rollback=N` puts rollback
// into the options object.
@(test)
test_named_params_fill_the_options_object :: proc(t: ^testing.T) {
	parse :: proc(s: string) -> json.Value {
		v, _ := json.parse_string(s, json.DEFAULT_SPECIFICATION, true, context.temp_allocator)
		return v
	}
	out, msg := _positional_params("dumptxoutset", parse(`{"path":"u.dat","rollback":7}`))
	testing.expect_value(t, msg, "")
	arr := out.(json.Array)
	testing.expect_value(t, len(arr), 3)
	_, type_is_null := arr[1].(json.Null)
	testing.expect(t, type_is_null)
	opts := arr[2].(json.Object)
	testing.expect_value(t, opts["rollback"].(json.Integer), json.Integer(7))

	_, msg = _positional_params("dumptxoutset", parse(`{"path":"u.dat","bogus":7}`))
	testing.expect_value(t, msg, "Unknown named parameter bogus")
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
