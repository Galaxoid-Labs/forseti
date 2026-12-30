package mempool

import "../chain"
import "../consensus"
import "../wire"
import "core:fmt"
import "core:os"
import "core:testing"

@(test)
test_mempool_save_load_roundtrip :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "persist_rt", 103)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// Add 2 txs to mempool.
	for i in 0 ..< 2 {
		cb_txid := _get_coinbase_txid(i)
		outpoint := wire.Outpoint{hash = cb_txid, index = 0}
		tx := _make_spend_tx(outpoint, subsidy, subsidy - i64(1000 * (i + 1)))

		err := mempool_add(mp, &tx)
		testing.expect(t, err == .None, fmt.tprintf("add tx %d: %v", i, err))
	}
	testing.expect_value(t, mempool_count(mp), 2)

	// Collect txids and fees before save.
	saved_fees := make(map[Hash256]i64, 4, context.temp_allocator)
	saved_times := make(map[Hash256]i64, 4, context.temp_allocator)
	for txid, entry in mp.entries {
		saved_fees[txid] = entry.fee
		saved_times[txid] = entry.time
	}

	// Save mempool.
	ok := mempool_save(mp, dir)
	testing.expect(t, ok, "mempool_save should succeed")

	// Create a fresh mempool on the same chain state and load.
	mp2 := new(Mempool)
	mempool_init(mp2, cs, params)
	// The test chains pay to bare OP_TRUE, which is not a standard thing to spend.
	mp2.config.accept_non_std = true
	defer {
		mempool_destroy(mp2)
		free(mp2)
	}

	loaded, skipped := mempool_load(mp2, dir)
	testing.expect_value(t, loaded, 2)
	testing.expect_value(t, skipped, 0)
	testing.expect_value(t, mempool_count(mp2), 2)

	// Verify all txids, fees and timestamps match.
	for txid, fee in saved_fees {
		entry, found := mempool_get(mp2, txid)
		testing.expect(t, found, fmt.tprintf("txid should be in loaded mempool"))
		if found {
			testing.expect(t, entry.fee == fee, fmt.tprintf("fee mismatch: got %d, want %d", entry.fee, fee))
			expected_time := saved_times[txid]
			testing.expect(t, entry.time == expected_time, fmt.tprintf("time mismatch: got %d, want %d", entry.time, expected_time))
		}
	}
}

@(test)
test_mempool_load_nonexistent :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "persist_nofile", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	// No mempool.dat exists — should return (0, 0).
	loaded, skipped := mempool_load(mp, dir)
	testing.expect_value(t, loaded, 0)
	testing.expect_value(t, skipped, 0)
	testing.expect_value(t, mempool_count(mp), 0)
}

@(test)
test_mempool_save_empty :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "persist_empty", 101)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}

	// Save empty mempool.
	ok := mempool_save(mp, dir)
	testing.expect(t, ok, "mempool_save should succeed for empty mempool")

	// Load into fresh mempool.
	mp2 := new(Mempool)
	mempool_init(mp2, cs, params)
	// The test chains pay to bare OP_TRUE, which is not a standard thing to spend.
	mp2.config.accept_non_std = true
	defer {
		mempool_destroy(mp2)
		free(mp2)
	}

	loaded, skipped := mempool_load(mp2, dir)
	testing.expect_value(t, loaded, 0)
	testing.expect_value(t, skipped, 0)
	testing.expect_value(t, mempool_count(mp2), 0)
}

// mempool.dat is Core's format: check the exact bytes, the plain (version 1)
// variant, Forseti's old layout, fee deltas, current-time import and expiry.
@(test)
test_mempool_dat_is_core_format :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "persist_core", 103)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)
	tx := _make_spend_tx(wire.Outpoint{hash = _get_coinbase_txid(0), index = 0}, subsidy, subsidy - 5000)
	testing.expect_value(t, mempool_add(mp, &tx), Mempool_Error.None)
	txid := wire.tx_id(&tx)
	mp.entries[txid].time = 1_900_000_000
	mempool_prioritise(mp, txid, 777)
	absent: Hash256
	absent[0] = 0xab
	mempool_prioritise(mp, absent, -42)

	key := [8]byte{1, 2, 3, 4, 5, 6, 7, 8}
	dump := mempool_dump_bytes(mp, key)

	// Expected bytes, built by hand from Core's layout.
	w := wire.writer_init(context.temp_allocator)
	wire.write_u64le(&w, 2)
	wire.write_compact_size(&w, 8)
	wire.write_bytes(&w, key[:])
	body := len(w.buf)
	wire.write_u64le(&w, 1)
	wire.serialize_tx(&w, &tx)
	wire.write_u64le(&w, 1_900_000_000)
	wire.write_u64le(&w, 777)
	wire.write_compact_size(&w, 1)
	wire.write_bytes(&w, absent[:])
	wire.write_u64le(&w, transmute(u64)i64(-42))
	wire.write_compact_size(&w, 0)
	for i in body ..< len(w.buf) { w.buf[i] ~= key[i % 8] }
	testing.expect_value(t, len(dump), len(w.buf))
	testing.expect(t, string(dump) == string(w.buf[:]), "byte-identical to Core's version 2 layout")

	fresh :: proc(cs: ^chain.Chain_State, params: ^consensus.Chain_Params) -> ^Mempool {
		m := new(Mempool)
		mempool_init(m, cs, params)
		m.config.accept_non_std = true
		m.config.mempool_expiry_hours = 0 // the entry is stamped far from "now"
		return m
	}
	write :: proc(path: string, data: []byte) -> bool {
		return os.write_entire_file(path, data) == nil
	}

	// Version 2 round trip: time and both deltas come back.
	{
		path := fmt.tprintf("%s/v2.dat", dir)
		testing.expect(t, write(path, dump))
		m := fresh(cs, params)
		defer { mempool_destroy(m); free(m) }
		loaded, skipped, ok := mempool_load_file(m, path, MEMPOOL_LOAD_AT_STARTUP)
		testing.expect(t, ok)
		testing.expect_value(t, loaded, 1)
		testing.expect_value(t, skipped, 0)
		testing.expect_value(t, m.entries[txid].time, i64(1_900_000_000))
		testing.expect_value(t, m.fee_deltas[txid], i64(777))
		testing.expect_value(t, m.fee_deltas[absent], i64(-42))
	}

	// Version 1 (no obfuscation), as older Core wrote it; imported with the
	// current time and without the deltas (importmempool's defaults).
	{
		w1 := wire.writer_init(context.temp_allocator)
		wire.write_u64le(&w1, 1)
		wire.write_u64le(&w1, 1)
		wire.serialize_tx(&w1, &tx)
		wire.write_u64le(&w1, 1_900_000_000)
		wire.write_u64le(&w1, 777)
		wire.write_compact_size(&w1, 0)
		wire.write_compact_size(&w1, 0)
		path := fmt.tprintf("%s/v1.dat", dir)
		testing.expect(t, write(path, w1.buf[:]))
		m := fresh(cs, params)
		defer { mempool_destroy(m); free(m) }
		loaded, _, ok := mempool_load_file(m, path, Mempool_Load_Options{use_current_time = true})
		testing.expect(t, ok)
		testing.expect_value(t, loaded, 1)
		testing.expect(t, m.entries[txid].time != 1_900_000_000, "current time used")
		testing.expect_value(t, len(m.fee_deltas), 0)
	}

	// Forseti's old layout still loads.
	{
		w0 := wire.writer_init(context.temp_allocator)
		wire.write_u64le(&w0, 1)
		wire.write_u64le(&w0, 1)
		wire.write_u64le(&w0, 5000)          // fee
		wire.write_u64le(&w0, 1_900_000_000) // time
		tw := wire.writer_init(context.temp_allocator)
		wire.serialize_tx(&tw, &tx)
		n := u32(len(tw.buf))
		wire.write_bytes(&w0, []byte{byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24)})
		wire.write_bytes(&w0, tw.buf[:])
		path := fmt.tprintf("%s/legacy.dat", dir)
		testing.expect(t, write(path, w0.buf[:]))
		m := fresh(cs, params)
		defer { mempool_destroy(m); free(m) }
		loaded, _, ok := mempool_load_file(m, path, MEMPOOL_LOAD_AT_STARTUP)
		testing.expect(t, ok)
		testing.expect_value(t, loaded, 1)
		testing.expect_value(t, m.entries[txid].time, i64(1_900_000_000))
	}

	// Expired entries are dropped at startup; garbage is refused.
	{
		path := fmt.tprintf("%s/old.dat", dir)
		m := fresh(cs, params)
		defer { mempool_destroy(m); free(m) }
		m.config.mempool_expiry_hours = 336
		// An entry dated 2001.
		w2 := wire.writer_init(context.temp_allocator)
		wire.write_u64le(&w2, 1)
		wire.write_u64le(&w2, 1)
		wire.serialize_tx(&w2, &tx)
		wire.write_u64le(&w2, 1_000_000_000)
		wire.write_u64le(&w2, 0)
		wire.write_compact_size(&w2, 0)
		wire.write_compact_size(&w2, 0)
		testing.expect(t, write(path, w2.buf[:]))
		loaded, skipped, ok := mempool_load_file(m, path, MEMPOOL_LOAD_AT_STARTUP)
		testing.expect(t, ok)
		testing.expect_value(t, loaded, 0)
		testing.expect_value(t, skipped, 1)

		junk := fmt.tprintf("%s/junk.dat", dir)
		testing.expect(t, write(junk, []byte{9, 9, 9, 9, 9, 9, 9, 9, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10}))
		_, _, jok := mempool_load_file(m, junk, MEMPOOL_LOAD_AT_STARTUP)
		testing.expect(t, !jok)
	}
}

// Core loads mempool.dat in one pass: a child must come after its parent in
// the file even when their timestamps tie and the txids sort the other way.
@(test)
test_mempool_dump_writes_parents_first :: proc(t: ^testing.T) {
	mp, cs, params, dir := _make_test_mempool(t, "persist_topo", 103)
	defer {
		mempool_destroy(mp)
		free(mp)
		chain.chain_state_destroy(cs)
		free(cs)
		free(params)
		_remove_test_dir(dir)
	}
	subsidy := consensus.get_block_subsidy(0, &consensus.REGTEST_PARAMS)

	// A chain of 6 transactions, all stamped with the same second.
	prev := wire.Outpoint{hash = _get_coinbase_txid(0), index = 0}
	value := subsidy
	chain_ids: [6]Hash256
	for i in 0 ..< 6 {
		tx := _make_spend_tx(prev, value, value - 2000)
		// Spendable by anyone (OP_1 + NOPs, padded to the 65-byte minimum).
		tx.outputs[0].script_pubkey = []byte{0x51, 0x61, 0x61, 0x61, 0x61}
		testing.expect_value(t, mempool_add(mp, &tx), Mempool_Error.None)
		chain_ids[i] = wire.tx_id(&tx)
		mp.entries[chain_ids[i]].time = 1_700_000_000
		prev = wire.Outpoint{hash = chain_ids[i], index = 0}
		value -= 2000
	}

	dump := mempool_dump_bytes(mp, {})
	r := wire.reader_init(dump)
	r.pos = 8 + 1 + 8
	count, _ := wire.read_u64le(&r)
	testing.expect_value(t, count, u64(6))
	seen := make(map[Hash256]bool, 8, context.temp_allocator)
	for _ in 0 ..< count {
		tx, err := wire.deserialize_tx(&r, context.temp_allocator)
		testing.expect_value(t, err, wire.Wire_Error.None)
		r.pos += 16
		for inp in tx.inputs {
			if inp.previous_output.hash in mp.entries {
				testing.expect(t, inp.previous_output.hash in seen, "parent written before its child")
			}
		}
		seen[wire.tx_id(&tx)] = true
	}
}
