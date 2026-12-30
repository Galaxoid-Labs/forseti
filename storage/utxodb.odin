package storage

import "core:c"
import "core:crypto/sha2"
import "core:slice"
import crypto "../crypto"
import "../wire"

UTXO_Coin :: struct {
	height:      u32,
	is_coinbase: bool,
	amount:      i64,
	script:      []byte,
}

UTXO_DB :: struct {
	store: ^LDB_Store,
}

// Initialize UTXO database backed by shared LevelDB store.
utxo_db_init :: proc(store: ^LDB_Store) -> UTXO_DB {
	return UTXO_DB{store = store}
}

// No-op — store is closed centrally.
utxo_db_close :: proc(db: ^UTXO_DB) {
}

// Retrieve a UTXO coin. Caller owns the returned script slice.
utxo_db_get :: proc(db: ^UTXO_DB, outpoint: wire.Outpoint, allocator := context.allocator) -> (coin: UTXO_Coin, found: bool) {
	key := _utxo_key(outpoint)
	value, ok := ldb_get(db.store.chainstate_db, db.store.read_opts, key[:], context.temp_allocator)
	if !ok {
		return {}, false
	}

	decoded, decode_ok := _utxo_decode_value(value, allocator)
	if !decode_ok {
		return {}, false
	}

	return decoded, true
}

// Store a UTXO coin.
utxo_db_put :: proc(db: ^UTXO_DB, outpoint: wire.Outpoint, coin: UTXO_Coin) -> Storage_Error {
	key := _utxo_key(outpoint)
	total_size := 13 + 5 + len(coin.script)
	value_buf: [10240]byte = --- // every byte used is written by the encoder; zeroing 10 KB per coin dominated the flush
	if total_size <= 10240 {
		value_len := _utxo_encode_value_into(value_buf[:], coin)
		return ldb_put(db.store.chainstate_db, db.store.write_opts, key[:], value_buf[:value_len])
	} else {
		heap_buf := make([]byte, total_size, context.temp_allocator)
		value_len := _utxo_encode_value_into(heap_buf, coin)
		return ldb_put(db.store.chainstate_db, db.store.write_opts, key[:], heap_buf[:value_len])
	}
}

// Delete a UTXO.
utxo_db_delete :: proc(db: ^UTXO_DB, outpoint: wire.Outpoint) -> Storage_Error {
	key := _utxo_key(outpoint)
	return ldb_del(db.store.chainstate_db, db.store.write_opts, key[:])
}

// No-op — sync handled by write options.
utxo_db_flush :: proc(db: ^UTXO_DB) -> Storage_Error {
	return .None
}

// Return the number of UTXOs stored (iterator scan).
utxo_db_count :: proc(db: ^UTXO_DB) -> u32 {
	iter := leveldb_create_iterator(db.store.chainstate_db, db.store.read_opts)
	defer leveldb_iter_destroy(iter)

	count: u32 = 0
	leveldb_iter_seek_to_first(iter)
	for leveldb_iter_valid(iter) != 0 {
		// Skip the "tip" meta key — only count UTXO entries (36-byte keys)
		klen: c.size_t
		_ = leveldb_iter_key(iter, &klen)
		if klen == 36 {
			count += 1
		}
		leveldb_iter_next(iter)
	}
	return count
}

// Scan all UTXOs to compute aggregate stats: count and total amount (satoshis).
// Warning: slow on large UTXO sets (millions of entries).
utxo_db_scan_stats :: proc(db: ^UTXO_DB) -> (count: u32, total_amount: i64) {
	iter := leveldb_create_iterator(db.store.chainstate_db, db.store.read_opts)
	defer leveldb_iter_destroy(iter)

	count = 0
	total_amount = 0
	leveldb_iter_seek_to_first(iter)
	for leveldb_iter_valid(iter) != 0 {
		klen: c.size_t
		_ = leveldb_iter_key(iter, &klen)
		if klen == 36 {
			// Decode value to extract amount
			vlen: c.size_t
			vptr := leveldb_iter_value(iter, &vlen)
			if vptr != nil && vlen >= 13 {
				val := ([^]byte)(vptr)[:vlen]
				// amount is at offset 5 (after 4-byte height + 1-byte is_coinbase), 8 bytes LE
				amt := u64(val[5]) | u64(val[6]) << 8 | u64(val[7]) << 16 | u64(val[8]) << 24 |
				       u64(val[9]) << 32 | u64(val[10]) << 40 | u64(val[11]) << 48 | u64(val[12]) << 56
				total_amount += transmute(i64)amt
			}
			count += 1
		}
		leveldb_iter_next(iter)
	}
	return
}

// Delete every UTXO whose stored creation-height > cutoff. Crash recovery uses
// this to GUARANTEE the chainstate converges to exactly @meta_tip after a
// partial background flush: a coin created above the tip cannot exist at the
// tip, so any such entry left in the DB is a partial-flush straggler the
// undo-rollback failed to remove. Iterates the read snapshot and batch-deletes;
// batch deletes are chunked so the WAL stays bounded. Returns entries deleted.
utxo_db_sweep_above_height :: proc(db: ^UTXO_DB, cutoff: int) -> (deleted: int) {
	iter := leveldb_create_iterator(db.store.chainstate_db, db.store.read_opts)
	defer leveldb_iter_destroy(iter)

	batch := ldb_batch_create()
	defer ldb_batch_destroy(batch)
	pending := 0

	leveldb_iter_seek_to_first(iter)
	for leveldb_iter_valid(iter) != 0 {
		klen: c.size_t
		kptr := leveldb_iter_key(iter, &klen)
		if klen == 36 {
			vlen: c.size_t
			vptr := leveldb_iter_value(iter, &vlen)
			if vptr != nil && vlen >= 4 {
				val := ([^]byte)(vptr)[:vlen]
				h := u32(val[0]) | u32(val[1]) << 8 | u32(val[2]) << 16 | u32(val[3]) << 24
				if int(h) > cutoff {
					// WriteBatch copies the key immediately, so passing the
					// transient iterator key slice is safe.
					ldb_batch_delete(batch, ([^]byte)(kptr)[:klen])
					deleted += 1
					pending += 1
					if pending >= 100_000 {
						_ = ldb_batch_write(db.store.chainstate_db, db.store.write_opts, batch)
						ldb_batch_destroy(batch)
						batch = ldb_batch_create()
						pending = 0
					}
				}
			}
		}
		leveldb_iter_next(iter)
	}
	if pending > 0 {
		_ = ldb_batch_write(db.store.chainstate_db, db.store.write_opts, batch)
	}
	return
}

// Add a put to a WriteBatch (for coins_cache_flush).
utxo_db_batch_put :: proc(db: ^UTXO_DB, batch: LDB_WriteBatch, outpoint: wire.Outpoint, coin: UTXO_Coin) {
	key := _utxo_key(outpoint)
	total_size := 13 + 5 + len(coin.script)
	value_buf: [10240]byte
	if total_size <= 10240 {
		value_len := _utxo_encode_value_into(value_buf[:], coin)
		ldb_batch_put(batch, key[:], value_buf[:value_len])
	} else {
		heap_buf := make([]byte, total_size, context.temp_allocator)
		value_len := _utxo_encode_value_into(heap_buf, coin)
		ldb_batch_put(batch, key[:], heap_buf[:value_len])
	}
}

// Add a delete to a WriteBatch (for coins_cache_flush).
utxo_db_batch_delete :: proc(db: ^UTXO_DB, batch: LDB_WriteBatch, outpoint: wire.Outpoint) {
	key := _utxo_key(outpoint)
	ldb_batch_delete(batch, key[:])
}

// --- Key/Value encoding ---

// Key: txid[32] || vout[4 LE] = 36 bytes
_utxo_key :: proc(outpoint: wire.Outpoint) -> [36]byte {
	key: [36]byte
	h := outpoint.hash
	for i in 0 ..< 32 {
		key[i] = h[i]
	}
	key[32] = byte(outpoint.index)
	key[33] = byte(outpoint.index >> 8)
	key[34] = byte(outpoint.index >> 16)
	key[35] = byte(outpoint.index >> 24)
	return key
}

// Value: height[4 LE] || is_coinbase[1] || amount[8 LE] || script_len[CompactSize] || script[...]
_utxo_encode_value_into :: proc(buf: []byte, coin: UTXO_Coin) -> int {
	off := 0

	// height (4 LE)
	buf[off] = byte(coin.height); off += 1
	buf[off] = byte(coin.height >> 8); off += 1
	buf[off] = byte(coin.height >> 16); off += 1
	buf[off] = byte(coin.height >> 24); off += 1

	// is_coinbase (1)
	buf[off] = coin.is_coinbase ? 1 : 0; off += 1

	// amount (8 LE)
	amt := transmute(u64)coin.amount
	buf[off] = byte(amt); off += 1
	buf[off] = byte(amt >> 8); off += 1
	buf[off] = byte(amt >> 16); off += 1
	buf[off] = byte(amt >> 24); off += 1
	buf[off] = byte(amt >> 32); off += 1
	buf[off] = byte(amt >> 40); off += 1
	buf[off] = byte(amt >> 48); off += 1
	buf[off] = byte(amt >> 56); off += 1

	// script_len (CompactSize) + script
	cs_buf, cs_size := wire.compact_size_encode(u64(len(coin.script)))
	if off + cs_size + len(coin.script) > len(buf) {
		return -1
	}
	for i in 0 ..< cs_size {
		buf[off] = cs_buf[i]; off += 1
	}
	for i in 0 ..< len(coin.script) {
		buf[off] = coin.script[i]; off += 1
	}

	return off
}

_utxo_decode_value :: proc(data: []byte, allocator := context.allocator) -> (coin: UTXO_Coin, ok: bool) {
	if len(data) < 13 { // 4 + 1 + 8 minimum
		return {}, false
	}

	off := 0

	// height (4 LE)
	coin.height = u32(data[off]) | u32(data[off + 1]) << 8 | u32(data[off + 2]) << 16 | u32(data[off + 3]) << 24
	off += 4

	// is_coinbase (1)
	coin.is_coinbase = data[off] != 0
	off += 1

	// amount (8 LE)
	amt := u64(data[off]) | u64(data[off + 1]) << 8 | u64(data[off + 2]) << 16 | u64(data[off + 3]) << 24 |
	       u64(data[off + 4]) << 32 | u64(data[off + 5]) << 40 | u64(data[off + 6]) << 48 | u64(data[off + 7]) << 56
	coin.amount = transmute(i64)amt
	off += 8

	// script_len (CompactSize)
	remaining := data[off:]
	script_len, cs_size, cs_err := wire.compact_size_decode(remaining)
	if cs_err != nil {
		return {}, false
	}
	off += cs_size

	// Compare unsigned: int(script_len) of a corrupt value >= 2^63 is negative
	// and slipped through `off + n > len`, then make() trapped.
	if script_len > u64(len(data) - off) {
		return {}, false
	}

	// Clone script
	coin.script = make([]byte, int(script_len), allocator)
	for i in 0 ..< int(script_len) {
		coin.script[i] = data[off + i]
	}

	return coin, true
}

// Public wrapper for decoding a raw UTXO DB value (used by scantxoutset's
// direct LevelDB iteration).
utxo_db_decode_value :: proc(data: []byte, allocator := context.allocator) -> (coin: UTXO_Coin, ok: bool) {
	return _utxo_decode_value(data, allocator)
}

// Whole-set statistics, as Bitcoin Core's gettxoutsetinfo reports them.
UTXO_Set_Stats :: struct {
	txouts:       u64,
	transactions: u64, // distinct txids with at least one unspent output
	bogosize:     u64,
	total_amount: i64,
	hash:         [32]byte, // hash_serialized_3 (internal byte order); zero unless requested
	muhash:       [32]byte, // MuHash3072 of the set (internal byte order); zero unless requested
}

// One pass over the UTXO database (the coins cache must have been flushed).
// With want_hash, also computes Core's `hash_serialized_3` — a line port of
// kernel/coinstats.cpp (v26+): double-SHA256 over every coin, ordered by txid
// bytes then output index, each serialized as
//   txid || vout (u32 LE) || height*2 + coinbase (u32 LE) || amount (i64 LE)
//   || CompactSize(script length) || script.
// Keys are txid || vout(LE), so LevelDB already yields txids in Core's order;
// outputs of one txid are re-sorted numerically (LE bytes do not sort that way).
// With want_muhash, computes Core's `muhash` instead/as well: MuHash3072 over
// the same per-coin serialization (order-independent).
utxo_db_scan_set :: proc(db: ^UTXO_DB, want_hash: bool, want_muhash := false) -> (stats: UTXO_Set_Stats) {
	iter := leveldb_create_iterator(db.store.chainstate_db, db.store.read_opts)
	defer leveldb_iter_destroy(iter)

	Pending :: struct {
		vout:   u32,
		offset: int,
		length: int,
	}
	group := make([dynamic]Pending, 0, 16)
	defer delete(group)
	buf := make([dynamic]byte, 0, 4096)
	defer delete(buf)
	cur_txid: [32]byte
	have_group := false

	ctx: sha2.Context_256
	sha2.init_256(&ctx)
	mu: crypto.MuHash
	crypto.muhash_init(&mu)
	need_bytes := want_hash || want_muhash

	flush_group :: proc(ctx: ^sha2.Context_256, group: ^[dynamic]Pending, buf: ^[dynamic]byte, stats: ^UTXO_Set_Stats, want_hash: bool) {
		if len(group) == 0 {
			return
		}
		stats.transactions += 1
		if want_hash {
			if len(group) > 1 {
				slice.sort_by(group[:], proc(a, b: Pending) -> bool { return a.vout < b.vout })
			}
			for p in group {
				sha2.update(ctx, buf[p.offset:p.offset + p.length])
			}
		}
		clear(group)
		clear(buf)
	}

	leveldb_iter_seek_to_first(iter)
	for leveldb_iter_valid(iter) != 0 {
		klen: c.size_t
		kptr := leveldb_iter_key(iter, &klen)
		if klen == 36 && kptr != nil {
			key := ([^]byte)(kptr)[:36]
			vlen: c.size_t
			vptr := leveldb_iter_value(iter, &vlen)
			if vptr != nil && vlen >= 14 {
				val := ([^]byte)(vptr)[:vlen]
				if !have_group || !slice.equal(key[:32], cur_txid[:]) {
					flush_group(&ctx, &group, &buf, &stats, want_hash)
					copy(cur_txid[:], key[:32])
					have_group = true
				}
				height := u32(val[0]) | u32(val[1]) << 8 | u32(val[2]) << 16 | u32(val[3]) << 24
				code := height << 1 | (val[4] != 0 ? 1 : 0)
				amt := u64(val[5]) | u64(val[6]) << 8 | u64(val[7]) << 16 | u64(val[8]) << 24 |
				       u64(val[9]) << 32 | u64(val[10]) << 40 | u64(val[11]) << 48 | u64(val[12]) << 56
				// Script length = value minus header, amount and the
				// CompactSize prefix (1, 3, 5 or 9 bytes).
				prefix := 1
				switch val[13] {
				case 0xfd: prefix = 3
				case 0xfe: prefix = 5
				case 0xff: prefix = 9
				}
				script_len := int(vlen) - 13 - prefix
				stats.txouts += 1
				stats.total_amount += transmute(i64)amt
				stats.bogosize += u64(32 + 4 + 4 + 8 + 2 + max(script_len, 0))
				if need_bytes {
					start := len(buf)
					append(&buf, ..key[:36])
					append(&buf, byte(code), byte(code >> 8), byte(code >> 16), byte(code >> 24))
					append(&buf, ..val[5:]) // amount || CompactSize || script: already CTxOut's encoding
					vout := u32(key[32]) | u32(key[33]) << 8 | u32(key[34]) << 16 | u32(key[35]) << 24
					append(&group, Pending{vout, start, len(buf) - start})
					if want_muhash {
						crypto.muhash_insert(&mu, buf[start:])
					}
				} else if len(group) == 0 {
					append(&group, Pending{}) // marks "this txid has outputs" for the count
				}
			}
		}
		leveldb_iter_next(iter)
	}
	flush_group(&ctx, &group, &buf, &stats, want_hash)

	if want_muhash {
		stats.muhash = crypto.muhash_finalize(&mu)
	}
	if want_hash {
		first: [32]byte
		sha2.final(&ctx, first[:])
		second: sha2.Context_256
		sha2.init_256(&second)
		sha2.update(&second, first[:])
		sha2.final(&second, stats.hash[:])
	}
	return
}
