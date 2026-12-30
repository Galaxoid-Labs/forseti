package storage

import "../consensus"
import crypto "../crypto"
import "../wire"
import "core:fmt"
import "core:math/rand"
import "core:os"
import "core:testing"

// --- Test helpers ---

make_test_dir :: proc(name: string) -> string {
	rng := rand.uint64()
	path := fmt.tprintf("%s/forseti_test_%s_%x", _tmp_dir(), name, rng)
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

// Build a minimal regtest block at given height.
make_test_block :: proc(height: int) -> wire.Block {
	cb := consensus.make_coinbase(height)
	txs := make([]wire.Tx, 1, context.temp_allocator)
	txs[0] = cb

	tx_id := wire.tx_id(&cb)
	merkle := crypto.merkle_root([]crypto.Hash256{tx_id})

	params := consensus.REGTEST_PARAMS

	block := wire.Block {
		header = wire.Block_Header {
			version     = 0x20000000,
			merkle_root = merkle,
			timestamp   = u32(1231006505 + height),
			bits        = params.pow_limit_bits,
		},
		txs = txs,
	}

	consensus.mine_block(&block, &params)
	return block
}

// --- Flat file tests ---

@(test)
test_flat_file_write_read :: proc(t: ^testing.T) {
	dir := make_test_dir("flatfile_wr")
	defer remove_test_dir(dir)

	mgr, err := flat_file_open(dir, "blk")
	testing.expect_value(t, err, Storage_Error.None)
	defer flat_file_close(&mgr)

	// Write some data
	data := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0x03, 0x04}
	pos, werr := flat_file_write(&mgr, data)
	testing.expect_value(t, werr, Storage_Error.None)
	testing.expect_value(t, pos.file_num, u32(0))
	testing.expect_value(t, pos.offset, u32(0))

	// Write more data
	data2 := []byte{0xCA, 0xFE, 0xBA, 0xBE}
	pos2, werr2 := flat_file_write(&mgr, data2)
	testing.expect_value(t, werr2, Storage_Error.None)
	testing.expect_value(t, pos2.file_num, u32(0))
	testing.expect_value(t, pos2.offset, u32(8))

	// Read back first chunk
	read_data, rerr := flat_file_read(&mgr, pos, 8, context.temp_allocator)
	testing.expect_value(t, rerr, Storage_Error.None)
	testing.expect(t, len(read_data) == 8, "read data length")
	for i in 0 ..< 8 {
		testing.expect(t, read_data[i] == data[i], fmt.tprintf("byte %d mismatch", i))
	}

	// Read back second chunk
	read_data2, rerr2 := flat_file_read(&mgr, pos2, 4, context.temp_allocator)
	testing.expect_value(t, rerr2, Storage_Error.None)
	for i in 0 ..< 4 {
		testing.expect(t, read_data2[i] == data2[i], fmt.tprintf("byte %d mismatch", i))
	}
}

@(test)
test_flat_file_rollover :: proc(t: ^testing.T) {
	dir := make_test_dir("flatfile_roll")
	defer remove_test_dir(dir)

	mgr, err := flat_file_open(dir, "blk")
	testing.expect_value(t, err, Storage_Error.None)
	defer flat_file_close(&mgr)

	// Write a chunk that nearly fills the file
	big_data := make([]byte, MAX_FILE_SIZE - 16, context.temp_allocator)
	for i in 0 ..< len(big_data) {
		big_data[i] = byte(i & 0xFF)
	}
	pos1, werr1 := flat_file_write(&mgr, big_data)
	testing.expect_value(t, werr1, Storage_Error.None)
	testing.expect_value(t, pos1.file_num, u32(0))

	// Next write should roll to file 1
	small_data := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F, 0x10, 0x11}
	pos2, werr2 := flat_file_write(&mgr, small_data)
	testing.expect_value(t, werr2, Storage_Error.None)
	testing.expect_value(t, pos2.file_num, u32(1))
	testing.expect_value(t, pos2.offset, u32(0))

	// Read back from file 1
	read_data, rerr := flat_file_read(&mgr, pos2, u32(len(small_data)), context.temp_allocator)
	testing.expect_value(t, rerr, Storage_Error.None)
	for i in 0 ..< len(small_data) {
		testing.expect(t, read_data[i] == small_data[i], fmt.tprintf("rollover byte %d", i))
	}
}

// --- Block DB tests ---

@(test)
test_block_db_store_read :: proc(t: ^testing.T) {
	dir := make_test_dir("blockdb_sr")
	defer remove_test_dir(dir)

	db, err := block_db_open(dir, wire.REGTEST_MAGIC)
	testing.expect_value(t, err, Storage_Error.None)
	defer block_db_close(&db)

	block := make_test_block(1)
	expected_hash := wire.block_header_hash(&block.header)

	loc, serr := block_db_store(&db, &block)
	testing.expect_value(t, serr, Storage_Error.None)
	testing.expect_value(t, loc.file_num, u32(0))

	// Read back
	read_block, rerr := block_db_read(&db, loc, context.temp_allocator)
	testing.expect_value(t, rerr, Storage_Error.None)

	// Verify header hash matches
	read_hash := wire.block_header_hash(&read_block.header)
	testing.expect(t, read_hash == expected_hash, "block hash mismatch")
	testing.expect_value(t, len(read_block.txs), 1)
}

@(test)
test_block_db_multiple_blocks :: proc(t: ^testing.T) {
	dir := make_test_dir("blockdb_multi")
	defer remove_test_dir(dir)

	db, err := block_db_open(dir, wire.REGTEST_MAGIC)
	testing.expect_value(t, err, Storage_Error.None)
	defer block_db_close(&db)

	// Store several blocks
	NUM_BLOCKS :: 5
	locs: [NUM_BLOCKS]Block_Location
	hashes: [NUM_BLOCKS]Hash256

	for i in 0 ..< NUM_BLOCKS {
		block := make_test_block(i + 1)
		hashes[i] = wire.block_header_hash(&block.header)
		loc, serr := block_db_store(&db, &block)
		testing.expect_value(t, serr, Storage_Error.None)
		locs[i] = loc
	}

	// Read each back and verify
	for i in 0 ..< NUM_BLOCKS {
		read_block, rerr := block_db_read(&db, locs[i], context.temp_allocator)
		testing.expect_value(t, rerr, Storage_Error.None)
		read_hash := wire.block_header_hash(&read_block.header)
		testing.expect(t, read_hash == hashes[i], fmt.tprintf("block %d hash mismatch", i))
	}
}

// --- LevelDB tests ---

@(test)
test_ldb_open_close :: proc(t: ^testing.T) {
	dir := make_test_dir("ldb_oc")
	defer remove_test_dir(dir)

	store, err := ldb_open(dir)
	testing.expect_value(t, err, Storage_Error.None)
	testing.expect(t, store.chainstate_db != nil, "chainstate_db should not be nil")
	testing.expect(t, store.index_db != nil, "index_db should not be nil")
	ldb_close(&store)
}

@(test)
test_ldb_put_get_del :: proc(t: ^testing.T) {
	dir := make_test_dir("ldb_pgd")
	defer remove_test_dir(dir)

	store, err := ldb_open(dir)
	testing.expect_value(t, err, Storage_Error.None)
	defer ldb_close(&store)

	key := []byte{0x01, 0x02, 0x03, 0x04}
	value := []byte{0xDE, 0xAD, 0xBE, 0xEF}

	// Put
	perr := ldb_put(store.chainstate_db, store.write_opts, key, value)
	testing.expect_value(t, perr, Storage_Error.None)

	// Get
	got, found := ldb_get(store.chainstate_db, store.read_opts, key, context.temp_allocator)
	testing.expect(t, found, "key should be found")
	testing.expect_value(t, len(got), 4)
	for i in 0 ..< 4 {
		testing.expect(t, got[i] == value[i], fmt.tprintf("value byte %d", i))
	}

	// Delete
	derr := ldb_del(store.chainstate_db, store.write_opts, key)
	testing.expect_value(t, derr, Storage_Error.None)

	// Verify gone
	_, found2 := ldb_get(store.chainstate_db, store.read_opts, key, context.temp_allocator)
	testing.expect(t, !found2, "key should be gone after delete")
}

@(test)
test_ldb_persistence :: proc(t: ^testing.T) {
	dir := make_test_dir("ldb_persist")
	defer remove_test_dir(dir)

	key := []byte{0xAA, 0xBB}
	value := []byte{0x11, 0x22, 0x33}

	// Write and close
	{
		store, err := ldb_open(dir)
		testing.expect_value(t, err, Storage_Error.None)

		ldb_put(store.chainstate_db, store.sync_opts, key, value)
		ldb_close(&store)
	}

	// Reopen and verify
	{
		store, err := ldb_open(dir)
		testing.expect_value(t, err, Storage_Error.None)
		defer ldb_close(&store)

		got, found := ldb_get(store.chainstate_db, store.read_opts, key, context.temp_allocator)
		testing.expect(t, found, "key should persist after reopen")
		testing.expect_value(t, len(got), 3)
		testing.expect(t, got[0] == 0x11 && got[1] == 0x22 && got[2] == 0x33, "value mismatch")
	}
}

// --- Index DB tests ---

@(test)
test_index_db_put_get :: proc(t: ^testing.T) {
	dir := make_test_dir("indexdb_pg")
	defer remove_test_dir(dir)

	store, serr := ldb_open(dir)
	testing.expect_value(t, serr, Storage_Error.None)
	defer ldb_close(&store)

	db, err := index_db_init(&store)
	testing.expect_value(t, err, Storage_Error.None)
	defer index_db_close(&db)

	hash: Hash256
	hash[0] = 0x42
	hash[31] = 0xFF

	record := Block_Index_Record {
		hash        = hash,
		height      = 100,
		file_num    = 0,
		data_offset = 8,
		data_size   = 256,
		version     = 0x20000000,
		timestamp   = 1231006505,
		bits        = 0x207fffff,
		nonce       = 42,
		status      = {.Has_Data, .Valid_Header},
	}

	perr := index_db_put(&db, record)
	testing.expect_value(t, perr, Storage_Error.None)

	// Get it back
	rec_ptr, found := index_db_get(&db, hash)
	testing.expect(t, found, "record should be found")
	testing.expect_value(t, rec_ptr.height, i32(100))
	testing.expect_value(t, rec_ptr.nonce, u32(42))
	testing.expect(t, .Has_Data in rec_ptr.status, "should have Has_Data flag")
	testing.expect(t, .Valid_Header in rec_ptr.status, "should have Valid_Header flag")

	testing.expect_value(t, index_db_count(&db), 1)
}

@(test)
test_index_db_persistence :: proc(t: ^testing.T) {
	dir := make_test_dir("indexdb_persist")
	defer remove_test_dir(dir)

	hash1: Hash256
	hash1[0] = 0x01
	hash2: Hash256
	hash2[0] = 0x02

	store, serr := ldb_open(dir)
	testing.expect_value(t, serr, Storage_Error.None)

	// Open, write, close
	{
		db, err := index_db_init(&store)
		testing.expect_value(t, err, Storage_Error.None)

		index_db_put(&db, Block_Index_Record{hash = hash1, height = 1, timestamp = 100})
		index_db_put(&db, Block_Index_Record{hash = hash2, height = 2, timestamp = 200})

		testing.expect_value(t, index_db_count(&db), 2)
		index_db_close(&db)
	}

	ldb_close(&store)

	// Reopen and verify
	store2, serr2 := ldb_open(dir)
	testing.expect_value(t, serr2, Storage_Error.None)
	defer ldb_close(&store2)

	{
		db, err := index_db_init(&store2)
		testing.expect_value(t, err, Storage_Error.None)
		defer index_db_close(&db)

		testing.expect_value(t, index_db_count(&db), 2)

		rec1, found1 := index_db_get(&db, hash1)
		testing.expect(t, found1, "hash1 should survive reopen")
		testing.expect_value(t, rec1.height, i32(1))
		testing.expect_value(t, rec1.timestamp, u32(100))

		rec2, found2 := index_db_get(&db, hash2)
		testing.expect(t, found2, "hash2 should survive reopen")
		testing.expect_value(t, rec2.height, i32(2))
	}
}

@(test)
test_index_db_overwrite :: proc(t: ^testing.T) {
	dir := make_test_dir("indexdb_ow")
	defer remove_test_dir(dir)

	store, serr := ldb_open(dir)
	testing.expect_value(t, serr, Storage_Error.None)
	defer ldb_close(&store)

	db, err := index_db_init(&store)
	testing.expect_value(t, err, Storage_Error.None)
	defer index_db_close(&db)

	hash: Hash256
	hash[0] = 0xAA

	// Insert initial record
	index_db_put(&db, Block_Index_Record{hash = hash, height = 10, status = {.Valid_Header}})

	// Overwrite with updated status
	index_db_put(&db, Block_Index_Record{hash = hash, height = 10, status = {.Valid_Header, .Has_Data, .Valid_Transactions}})

	// Only 1 unique record
	testing.expect_value(t, index_db_count(&db), 1)

	rec, found := index_db_get(&db, hash)
	testing.expect(t, found, "should find record")
	testing.expect(t, .Has_Data in rec.status, "should have Has_Data after overwrite")
	testing.expect(t, .Valid_Transactions in rec.status, "should have Valid_Transactions after overwrite")
}

// --- UTXO DB tests ---

@(test)
test_utxo_db_put_get :: proc(t: ^testing.T) {
	dir := make_test_dir("utxodb_pg")
	defer remove_test_dir(dir)

	store, serr := ldb_open(dir)
	testing.expect_value(t, serr, Storage_Error.None)
	defer ldb_close(&store)

	db := utxo_db_init(&store)
	defer utxo_db_close(&db)

	outpoint := wire.Outpoint{index = 0}
	outpoint.hash[0] = 0x42

	script := []byte{0x76, 0xa9, 0x14}
	coin := UTXO_Coin {
		height      = 100,
		is_coinbase = true,
		amount      = 50_0000_0000,
		script      = script,
	}

	perr := utxo_db_put(&db, outpoint, coin)
	testing.expect_value(t, perr, Storage_Error.None)

	// Get it back
	got, found := utxo_db_get(&db, outpoint, context.temp_allocator)
	testing.expect(t, found, "coin should be found")
	testing.expect_value(t, got.height, u32(100))
	testing.expect(t, got.is_coinbase, "should be coinbase")
	testing.expect_value(t, got.amount, i64(50_0000_0000))
	testing.expect_value(t, len(got.script), 3)
	testing.expect(t, got.script[0] == 0x76, "script byte 0")
	testing.expect(t, got.script[1] == 0xa9, "script byte 1")
	testing.expect(t, got.script[2] == 0x14, "script byte 2")
}

@(test)
test_utxo_db_delete :: proc(t: ^testing.T) {
	dir := make_test_dir("utxodb_del")
	defer remove_test_dir(dir)

	store, serr := ldb_open(dir)
	testing.expect_value(t, serr, Storage_Error.None)
	defer ldb_close(&store)

	db := utxo_db_init(&store)
	defer utxo_db_close(&db)

	outpoint := wire.Outpoint{index = 1}
	outpoint.hash[0] = 0x01

	coin := UTXO_Coin{height = 50, amount = 1000, script = []byte{0xac}}
	utxo_db_put(&db, outpoint, coin)

	// Delete
	derr := utxo_db_delete(&db, outpoint)
	testing.expect_value(t, derr, Storage_Error.None)

	// Should not be found
	_, found := utxo_db_get(&db, outpoint, context.temp_allocator)
	testing.expect(t, !found, "deleted UTXO should not be found")
}

@(test)
test_utxo_db_bulk :: proc(t: ^testing.T) {
	dir := make_test_dir("utxodb_bulk")
	defer remove_test_dir(dir)

	store, serr := ldb_open(dir)
	testing.expect_value(t, serr, Storage_Error.None)
	defer ldb_close(&store)

	db := utxo_db_init(&store)
	defer utxo_db_close(&db)

	// Insert 500 UTXOs
	NUM_INSERT :: 500
	NUM_DELETE :: 200

	for i in 0 ..< NUM_INSERT {
		outpoint: wire.Outpoint
		outpoint.hash[0] = byte(i)
		outpoint.hash[1] = byte(i >> 8)
		outpoint.index = u32(i)

		script := make([]byte, 25, context.temp_allocator)
		script[0] = 0x76
		script[24] = 0xac

		coin := UTXO_Coin {
			height      = u32(i),
			is_coinbase = i == 0,
			amount      = i64(i) * 1000,
			script      = script,
		}

		perr := utxo_db_put(&db, outpoint, coin)
		testing.expect_value(t, perr, Storage_Error.None)
	}

	testing.expect_value(t, utxo_db_count(&db), u32(NUM_INSERT))

	// Delete first 200
	for i in 0 ..< NUM_DELETE {
		outpoint: wire.Outpoint
		outpoint.hash[0] = byte(i)
		outpoint.hash[1] = byte(i >> 8)
		outpoint.index = u32(i)

		derr := utxo_db_delete(&db, outpoint)
		testing.expect_value(t, derr, Storage_Error.None)
	}

	testing.expect_value(t, utxo_db_count(&db), u32(NUM_INSERT - NUM_DELETE))

	// Verify deleted ones are gone
	for i in 0 ..< NUM_DELETE {
		outpoint: wire.Outpoint
		outpoint.hash[0] = byte(i)
		outpoint.hash[1] = byte(i >> 8)
		outpoint.index = u32(i)

		_, found := utxo_db_get(&db, outpoint, context.temp_allocator)
		testing.expect(t, !found, fmt.tprintf("UTXO %d should be deleted", i))
	}

	// Verify remaining ones exist
	for i in NUM_DELETE ..< NUM_INSERT {
		outpoint: wire.Outpoint
		outpoint.hash[0] = byte(i)
		outpoint.hash[1] = byte(i >> 8)
		outpoint.index = u32(i)

		coin, found := utxo_db_get(&db, outpoint, context.temp_allocator)
		testing.expect(t, found, fmt.tprintf("UTXO %d should exist", i))
		if found {
			testing.expect_value(t, coin.height, u32(i))
			testing.expect_value(t, coin.amount, i64(i) * 1000)
		}
	}
}

// --- LevelDB batch tests ---

@(test)
test_ldb_batch_operations :: proc(t: ^testing.T) {
	dir := make_test_dir("ldb_batch")
	defer remove_test_dir(dir)

	store, err := ldb_open(dir)
	testing.expect_value(t, err, Storage_Error.None)
	defer ldb_close(&store)

	// Create batch with multiple operations
	batch := ldb_batch_create()
	defer ldb_batch_destroy(batch)

	ldb_batch_put(batch, []byte{0x01}, []byte{0xAA})
	ldb_batch_put(batch, []byte{0x02}, []byte{0xBB})
	ldb_batch_put(batch, []byte{0x03}, []byte{0xCC})

	// Not yet visible
	_, found_before := ldb_get(store.chainstate_db, store.read_opts, []byte{0x01}, context.temp_allocator)
	testing.expect(t, !found_before, "batch data should not be visible before write")

	// Write batch atomically
	werr := ldb_batch_write(store.chainstate_db, store.write_opts, batch)
	testing.expect_value(t, werr, Storage_Error.None)

	// Now all should be visible
	val1, f1 := ldb_get(store.chainstate_db, store.read_opts, []byte{0x01}, context.temp_allocator)
	testing.expect(t, f1, "key 0x01 should exist")
	testing.expect(t, len(val1) == 1 && val1[0] == 0xAA, "value 0x01")

	val2, f2 := ldb_get(store.chainstate_db, store.read_opts, []byte{0x02}, context.temp_allocator)
	testing.expect(t, f2, "key 0x02 should exist")
	testing.expect(t, len(val2) == 1 && val2[0] == 0xBB, "value 0x02")

	val3, f3 := ldb_get(store.chainstate_db, store.read_opts, []byte{0x03}, context.temp_allocator)
	testing.expect(t, f3, "key 0x03 should exist")
	testing.expect(t, len(val3) == 1 && val3[0] == 0xCC, "value 0x03")
}

@(test)
test_ldb_batch_with_delete :: proc(t: ^testing.T) {
	dir := make_test_dir("ldb_batch_del")
	defer remove_test_dir(dir)

	store, err := ldb_open(dir)
	testing.expect_value(t, err, Storage_Error.None)
	defer ldb_close(&store)

	// Pre-insert a key
	ldb_put(store.chainstate_db, store.write_opts, []byte{0x10}, []byte{0xFF})

	// Batch: add new key + delete existing key
	batch := ldb_batch_create()
	defer ldb_batch_destroy(batch)

	ldb_batch_put(batch, []byte{0x20}, []byte{0xEE})
	ldb_batch_delete(batch, []byte{0x10})

	werr := ldb_batch_write(store.chainstate_db, store.write_opts, batch)
	testing.expect_value(t, werr, Storage_Error.None)

	// New key should exist
	_, f1 := ldb_get(store.chainstate_db, store.read_opts, []byte{0x20}, context.temp_allocator)
	testing.expect(t, f1, "new key should exist after batch")

	// Old key should be deleted
	_, f2 := ldb_get(store.chainstate_db, store.read_opts, []byte{0x10}, context.temp_allocator)
	testing.expect(t, !f2, "deleted key should be gone after batch")
}

// --- Block DB raw storage test ---

@(test)
test_block_db_store_raw :: proc(t: ^testing.T) {
	dir := make_test_dir("blockdb_raw")
	defer remove_test_dir(dir)

	db, err := block_db_open(dir, wire.REGTEST_MAGIC)
	testing.expect_value(t, err, Storage_Error.None)
	defer block_db_close(&db)

	// Serialize a block to raw bytes, then store and read back
	block := make_test_block(1)
	expected_hash := wire.block_header_hash(&block.header)

	w := wire.writer_init(context.temp_allocator)
	wire.serialize_block(&w, &block)
	raw_bytes := wire.writer_bytes(&w)

	loc, serr := block_db_store_raw(&db, raw_bytes)
	testing.expect_value(t, serr, Storage_Error.None)

	// Read it back as a block
	read_block, rerr := block_db_read(&db, loc, context.temp_allocator)
	testing.expect_value(t, rerr, Storage_Error.None)
	read_hash := wire.block_header_hash(&read_block.header)
	testing.expect(t, read_hash == expected_hash, "raw-stored block hash should match")
}

// --- Filter DB tests ---

@(test)
test_filter_db_put_get :: proc(t: ^testing.T) {
	dir := make_test_dir("filterdb_pg")
	defer remove_test_dir(dir)

	fdb, err := filter_db_open(dir)
	testing.expect_value(t, err, Storage_Error.None)
	defer filter_db_close(&fdb)

	block_hash: Hash256
	block_hash[0] = 0x42
	block_hash[31] = 0xFF

	filter := []byte{0x01, 0x02, 0x03, 0x04, 0x05}
	header: Hash256
	header[0] = 0xAA
	header[31] = 0xBB

	// Put
	perr := filter_db_put(&fdb, block_hash, filter, header, header, 7)
	testing.expect_value(t, perr, Storage_Error.None)

	// Get filter
	got_filter, found_filter := filter_db_get_filter(&fdb, block_hash, context.temp_allocator)
	testing.expect(t, found_filter, "filter should be found")
	testing.expect_value(t, len(got_filter), 5)
	testing.expect_value(t, got_filter[0], u8(0x01))
	testing.expect_value(t, got_filter[4], u8(0x05))

	// Get header
	got_header, found_header := filter_db_get_header(&fdb, block_hash)
	testing.expect(t, found_header, "header should be found")
	testing.expect_value(t, got_header[0], u8(0xAA))
	testing.expect_value(t, got_header[31], u8(0xBB))
}

@(test)
test_filter_db_delete :: proc(t: ^testing.T) {
	dir := make_test_dir("filterdb_del")
	defer remove_test_dir(dir)

	fdb, err := filter_db_open(dir)
	testing.expect_value(t, err, Storage_Error.None)
	defer filter_db_close(&fdb)

	block_hash: Hash256
	block_hash[0] = 0x11

	filter := []byte{0xDE, 0xAD}
	header: Hash256
	header[0] = 0xBE

	// Put then delete
	filter_db_put(&fdb, block_hash, filter, header, header, 7)

	derr := filter_db_delete(&fdb, block_hash)
	testing.expect_value(t, derr, Storage_Error.None)

	// Both should be gone
	_, found_filter := filter_db_get_filter(&fdb, block_hash, context.temp_allocator)
	testing.expect(t, !found_filter, "deleted filter should not be found")

	_, found_header := filter_db_get_header(&fdb, block_hash)
	testing.expect(t, !found_header, "deleted header should not be found")
}

@(test)
test_tx_index_db_roundtrip :: proc(t: ^testing.T) {
	dir := make_test_dir("txidx")
	defer remove_test_dir(dir)

	tdb, err := tx_index_db_open(dir)
	testing.expect_value(t, err, Storage_Error.None)
	defer tx_index_db_close(&tdb)

	txids := make([]Hash256, 2, context.temp_allocator)
	txids[0] = Hash256{0 = 0xaa}
	txids[1] = Hash256{0 = 0xbb}
	bh := Hash256{0 = 0xcc}
	perr := tx_index_put_block(&tdb, bh, 7, txids)
	testing.expect_value(t, perr, Storage_Error.None)

	loc, found := tx_index_get(&tdb, txids[1])
	testing.expect(t, found, "tx found")
	testing.expect_value(t, loc.block_hash, bh)
	testing.expect_value(t, loc.tx_index, u32(1))

	best_hash, best_h, has := tx_index_best(&tdb)
	testing.expect(t, has, "best set")
	testing.expect_value(t, best_h, 7)
	testing.expect_value(t, best_hash, bh)
}

// A filter index written in the old format (bare Golomb-Rice bits, no version
// key) must be discarded on open — its hashes and headers are not BIP158's.
@(test)
test_filter_db_discards_old_format :: proc(t: ^testing.T) {
	dir := make_test_dir("filterdb_v1")
	defer remove_test_dir(dir)

	block_hash: Hash256
	block_hash[0] = 0x11
	{
		fdb, err := filter_db_open(dir)
		testing.expect_value(t, err, Storage_Error.None)
		filter_db_put(&fdb, block_hash, []byte{1, 2, 3}, block_hash, block_hash, 5)
		// Forge the pre-version layout: drop the version key.
		errptr: cstring
		leveldb_delete(fdb.db, fdb.write_opts, raw_data(string("V")), 1, &errptr)
		filter_db_close(&fdb)
	}
	{
		fdb, err := filter_db_open(dir)
		testing.expect_value(t, err, Storage_Error.None)
		defer filter_db_close(&fdb)
		_, found := filter_db_get_filter(&fdb, block_hash, context.temp_allocator)
		testing.expect(t, !found, "old-format records must be gone")
		_, _, has_best := filter_db_best(&fdb)
		testing.expect(t, !has_best, "best marker must be gone")
	}
	{
		// Current format survives a reopen.
		fdb, _ := filter_db_open(dir)
		filter_db_put(&fdb, block_hash, []byte{1, 2, 3}, block_hash, block_hash, 5)
		filter_db_close(&fdb)
		fdb2, _ := filter_db_open(dir)
		defer filter_db_close(&fdb2)
		_, found := filter_db_get_filter(&fdb2, block_hash, context.temp_allocator)
		_, h, has_best := filter_db_best(&fdb2)
		testing.expect(t, found && has_best && h == 5, "current-format index must persist")
	}
}

// Records must land at the offset the manager reports, sync must succeed and
// clear the dirty flag, and a rollover must leave the old file complete.
@(test)
test_flat_file_sync_and_offsets :: proc(t: ^testing.T) {
	dir := make_test_dir("ff_sync")
	defer remove_test_dir(dir)
	mgr, err := flat_file_open(dir, "blk")
	testing.expect_value(t, err, Storage_Error.None)
	defer flat_file_close(&mgr)

	testing.expect_value(t, flat_file_sync(&mgr), Storage_Error.None) // nothing written: no-op
	a := []byte{1, 2, 3, 4, 5}
	b := []byte{9, 8, 7}
	pa, ea := flat_file_write(&mgr, a)
	pb, eb := flat_file_write(&mgr, b)
	testing.expect(t, ea == .None && eb == .None, "writes succeed")
	testing.expect(t, mgr.dirty, "dirty after write")
	testing.expect_value(t, flat_file_sync(&mgr), Storage_Error.None)
	testing.expect(t, !mgr.dirty, "clean after sync")
	testing.expect_value(t, pb.offset, pa.offset + 5)

	ga, _ := flat_file_read(&mgr, pa, 5, context.temp_allocator)
	gb, _ := flat_file_read(&mgr, pb, 3, context.temp_allocator)
	testing.expect(t, len(ga) == 5 && ga[4] == 5 && len(gb) == 3 && gb[0] == 9, "records read back at their recorded offsets")

	// Reopen: the write position resumes at the end, and the next record does not overwrite.
	flat_file_close(&mgr)
	mgr2, err2 := flat_file_open(dir, "blk")
	testing.expect_value(t, err2, Storage_Error.None)
	pc, _ := flat_file_write(&mgr2, []byte{0xAA})
	testing.expect_value(t, pc.offset, pb.offset + 3)
	gb2, _ := flat_file_read(&mgr2, pb, 3, context.temp_allocator)
	testing.expect(t, len(gb2) == 3 && gb2[2] == 7, "earlier record intact after reopen + append")
	flat_file_close(&mgr2)
	mgr = {}
}

// utxo_db_scan_set reproduces Core's hash_serialized_3: double-SHA256 over
// every coin ordered by txid bytes, then output index NUMERICALLY (the key's
// little-endian vout bytes would put 256 before 1), each coin serialized as
// outpoint || height*2+coinbase || amount || script.
@(test)
test_utxo_set_hash_matches_reference_serialization :: proc(t: ^testing.T) {
	dir := make_test_dir("utxo_set_hash")
	defer remove_test_dir(dir)
	store, serr := ldb_open(dir)
	testing.expect_value(t, serr, Storage_Error.None)
	defer ldb_close(&store)
	db := utxo_db_init(&store)
	defer utxo_db_close(&db)

	txid_a, txid_b: wire.Hash256
	txid_a[0] = 0x01
	txid_b[0] = 0x02
	Entry :: struct {
		op:   wire.Outpoint,
		coin: UTXO_Coin,
	}
	// Inserted out of order on purpose.
	entries := []Entry{
		{{txid_b, 0}, {height = 7, is_coinbase = false, amount = 5_000, script = []byte{0x51}}},
		{{txid_a, 256}, {height = 3, is_coinbase = true, amount = 1_234, script = []byte{0x6a, 0x01, 0xff}}},
		{{txid_a, 1}, {height = 3, is_coinbase = true, amount = 99, script = []byte{}}},
	}
	for e in entries {
		testing.expect_value(t, utxo_db_put(&db, e.op, e.coin), Storage_Error.None)
	}

	// Reference serialization, written out by hand in the required order.
	expected_order := []int{2, 1, 0} // (a,1) (a,256) (b,0)
	ref := make([dynamic]byte, 0, 256, context.temp_allocator)
	for idx in expected_order {
		e := entries[idx]
		append(&ref, ..e.op.hash[:])
		append(&ref, byte(e.op.index), byte(e.op.index >> 8), byte(e.op.index >> 16), byte(e.op.index >> 24))
		code := u32(e.coin.height) << 1 | (e.coin.is_coinbase ? 1 : 0)
		append(&ref, byte(code), byte(code >> 8), byte(code >> 16), byte(code >> 24))
		amt := u64(e.coin.amount)
		for i in 0 ..< 8 {
			append(&ref, byte(amt >> (uint(i) * 8)))
		}
		append(&ref, byte(len(e.coin.script)))
		append(&ref, ..e.coin.script)
	}
	want := crypto.sha256d(ref[:])

	stats := utxo_db_scan_set(&db, true)
	testing.expect_value(t, stats.txouts, u64(3))
	testing.expect_value(t, stats.transactions, u64(2))
	testing.expect_value(t, stats.total_amount, i64(5_000 + 1_234 + 99))
	testing.expect_value(t, stats.bogosize, u64(3 * 50 + 1 + 3 + 0))
	testing.expect_value(t, stats.hash, ([32]byte)(want))

	// MuHash over the same serialization, built here element by element in a
	// different order (it must not matter).
	mu: crypto.MuHash
	crypto.muhash_init(&mu)
	off := 0
	lens := []int{36 + 4 + 8 + 1 + 0, 36 + 4 + 8 + 1 + 3, 36 + 4 + 8 + 1 + 1}
	starts := []int{0, lens[0], lens[0] + lens[1]}
	for idx in ([]int{2, 0, 1}) {
		crypto.muhash_insert(&mu, ref[starts[idx]:starts[idx] + lens[idx]])
	}
	_ = off
	with_mu := utxo_db_scan_set(&db, false, true)
	testing.expect_value(t, with_mu.muhash, crypto.muhash_finalize(&mu))
	testing.expect_value(t, with_mu.hash, ([32]byte){})
	testing.expect_value(t, with_mu.transactions, u64(2))

	// Without the hash the counts are the same and the hash stays zero.
	plain := utxo_db_scan_set(&db, false)
	testing.expect_value(t, plain.transactions, u64(2))
	testing.expect_value(t, plain.txouts, u64(3))
	testing.expect_value(t, plain.hash, ([32]byte){})
}

@(test)
test_coin_stats_db_round_trip :: proc(t: ^testing.T) {
	dir := make_test_dir("coinstatsdb")
	defer remove_test_dir(dir)
	db, err := coin_stats_db_open(dir)
	testing.expect_value(t, err, Storage_Error.None)
	defer coin_stats_db_close(&db)

	_, _, _, found := coin_stats_db_state(&db)
	testing.expect(t, !found, "fresh index has no state")

	rec := Coin_Stats_Record {
		txouts = 7, bogosize = 511, total_amount = 123_456_789, total_subsidy = 5_000_000_000,
		prevout_spent = u128(max(u64)) * 3, new_outputs_ex_coinbase = u128(max(u64)) + 9, coinbase = 77,
		unspendables_genesis = 1, unspendables_bip30 = 2, unspendables_scripts = 3, unspendables_unclaimed = 4,
	}
	rec.muhash[0] = 0xab
	rec.muhash[31] = 0xcd
	enc := coin_stats_record_encode(&rec)
	dec, dec_ok := coin_stats_record_decode(enc[:])
	testing.expect(t, dec_ok && dec == rec, "record round-trips, 128-bit sums included")

	hash_a, hash_b, parent: Hash256
	hash_a[0] = 1
	hash_b[0] = 2
	parent[0] = 9
	num: [COIN_STATS_NUMERATOR_SIZE]byte
	num[0] = 5
	testing.expect_value(t, coin_stats_db_put(&db, 300, hash_a, &rec, num[:]), Storage_Error.None)
	bh, bheight, bnum, has := coin_stats_db_state(&db)
	testing.expect(t, has && bh == hash_a && bheight == 300 && bnum == num, "state follows the put")

	got, ok := coin_stats_db_lookup(&db, hash_a, 300)
	testing.expect(t, ok && got == rec, "lookup by height")
	_, ok = coin_stats_db_lookup(&db, hash_b, 300)
	testing.expect(t, !ok, "another block at that height is not answered from the slot")

	// Reorg: a goes out, b takes the height slot; both stay answerable.
	testing.expect_value(t, coin_stats_db_revert(&db, hash_a, &rec, parent, 299, num[:]), Storage_Error.None)
	bh, bheight, _, _ = coin_stats_db_state(&db)
	testing.expect(t, bh == parent && bheight == 299, "state moved to the parent")
	rec_b := rec
	rec_b.txouts = 8
	testing.expect_value(t, coin_stats_db_put(&db, 300, hash_b, &rec_b, num[:]), Storage_Error.None)
	got, ok = coin_stats_db_lookup(&db, hash_a, 300)
	testing.expect(t, ok && got == rec, "reorged-out block by hash")
	got, ok = coin_stats_db_lookup(&db, hash_b, 300)
	testing.expect(t, ok && got == rec_b, "new block by height")
}

// Index record v4 carries the header's merkle root (getblockheader for blocks
// with no body on disk); a v3 record (117 bytes) still loads, root unknown.
@(test)
test_index_record_v4_merkle_root :: proc(t: ^testing.T) {
	rec := Block_Index_Record{height = 7, timestamp = 1234, status = {.Valid_Header}}
	for i in 0 ..< 32 {
		rec.hash[i] = u8(i + 1)
		rec.merkle_root[i] = u8(0xa0 + i)
	}
	buf: [BLOCK_INDEX_RECORD_SIZE]byte
	_serialize_index_record(&buf, rec)
	testing.expect_value(t, len(buf), BLOCK_INDEX_RECORD_SIZE)
	testing.expect_value(t, BLOCK_INDEX_RECORD_SIZE, 149)

	back, ok := _deserialize_index_record(buf[:])
	testing.expect(t, ok, "v4 record decodes")
	testing.expect(t, back.merkle_root == rec.merkle_root, "merkle root round-trips")
	testing.expect_value(t, back.height, rec.height)

	old, old_ok := _deserialize_index_record(buf[:BLOCK_INDEX_RECORD_SIZE_V3])
	testing.expect(t, old_ok, "v3 record still decodes")
	testing.expect(t, old.merkle_root == crypto.Hash256{}, "v3 record has no merkle root")
	testing.expect(t, old.hash == rec.hash, "v3 fields intact")
}

// Core's snapshot encodings (serialize.h VARINT, compressor.cpp), with the
// values of Core's own compress_tests / serialize_tests.
@(test)
test_snapshot_encodings :: proc(t: ^testing.T) {
	enc :: proc(v: u64) -> string {
		b := make([dynamic]byte, 0, 10, context.temp_allocator)
		snapshot_write_varint(&b, v)
		return string(b[:])
	}
	testing.expect_value(t, enc(0), "\x00")
	testing.expect_value(t, enc(0x7f), "\x7f")
	testing.expect_value(t, enc(0x80), "\x80\x00")
	testing.expect_value(t, enc(0x1234), "\xa3\x34")
	testing.expect_value(t, enc(0xffff), "\x82\xfe\x7f")
	testing.expect_value(t, enc(0x123456), "\xc7\xe7\x56")
	testing.expect_value(t, enc(0x80123456), "\x86\xff\xc7\xe7\x56")
	testing.expect_value(t, enc(0xffffffff), "\x8e\xfe\xfe\xfe\x7f")

	// compress_tests.cpp: CENT, COIN, 50 COIN, 21M COIN.
	testing.expect_value(t, snapshot_compress_amount(0), u64(0x0))
	testing.expect_value(t, snapshot_compress_amount(1), u64(0x1))
	testing.expect_value(t, snapshot_compress_amount(1_000_000), u64(0x7))
	testing.expect_value(t, snapshot_compress_amount(100_000_000), u64(0x9))
	testing.expect_value(t, snapshot_compress_amount(50 * 100_000_000), u64(0x32))
	testing.expect_value(t, snapshot_compress_amount(21_000_000 * 100_000_000), u64(0x1406f40))

	script :: proc(spk: []byte) -> []byte {
		b := make([dynamic]byte, 0, 80, context.temp_allocator)
		snapshot_write_script(&b, spk)
		return b[:]
	}
	p2pkh := make([]byte, 25, context.temp_allocator)
	p2pkh[0], p2pkh[1], p2pkh[2], p2pkh[23], p2pkh[24] = 0x76, 0xa9, 20, 0x88, 0xac
	for i in 3 ..< 23 { p2pkh[i] = byte(i) }
	c1 := script(p2pkh)
	testing.expect_value(t, len(c1), 21)
	testing.expect(t, c1[0] == 0x00 && c1[1] == 3 && c1[20] == 22)

	p2sh := make([]byte, 23, context.temp_allocator)
	p2sh[0], p2sh[1], p2sh[22] = 0xa9, 20, 0x87
	c2 := script(p2sh)
	testing.expect(t, len(c2) == 21 && c2[0] == 0x01)

	p2pk := make([]byte, 35, context.temp_allocator)
	p2pk[0], p2pk[1], p2pk[34] = 33, 0x03, 0xac
	c3 := script(p2pk)
	testing.expect(t, len(c3) == 33 && c3[0] == 0x03)

	// An uncompressed "key" that is not on the curve stays uncompressed.
	bad := make([]byte, 67, context.temp_allocator)
	bad[0], bad[1], bad[66] = 65, 0x04, 0xac
	c4 := script(bad)
	testing.expect_value(t, len(c4), 68)
	testing.expect_value(t, c4[0], byte(67 + 6))

	other := []byte{0x51}
	c5 := script(other)
	testing.expect(t, len(c5) == 2 && c5[0] == 7 && c5[1] == 0x51)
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
