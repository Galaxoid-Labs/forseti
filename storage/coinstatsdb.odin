package storage

import "core:log"
import "core:os"

// Standalone LevelDB for the coin statistics index (--coinstatsindex), a port
// of Bitcoin Core's index/coinstatsindex.cpp. Located at
// <datadir>/coinstatsindex/.
//
// Keys:  'h' + height[4 BE] → block_hash[32] || record[144]   (active chain)
//        'H' + block_hash   → record[144]                     (blocks reorged out)
//        "state"            → best_hash[32] || best_height[4 LE] || muhash numerator[384]
//
// The record and the running state are written in ONE batch per block, so the
// state always belongs to the best block (Core writes the MuHash at commit
// time and verifies it against the best record at startup).

COIN_STATS_RECORD_SIZE :: 144
COIN_STATS_NUMERATOR_SIZE :: 384

// Everything is cumulative from genesis to the block (Core's DBVal).
Coin_Stats_Record :: struct {
	muhash:                  [32]byte, // internal byte order
	txouts:                  u64,
	bogosize:                u64,
	total_amount:            i64,
	total_subsidy:           i64,
	prevout_spent:           u128,
	new_outputs_ex_coinbase: u128,
	coinbase:                u128,
	unspendables_genesis:    i64,
	unspendables_bip30:      i64,
	unspendables_scripts:    i64,
	unspendables_unclaimed:  i64,
}

Coin_Stats_DB :: struct {
	db:         LDB,
	cache:      LDB_Cache,
	read_opts:  LDB_ReadOptions,
	write_opts: LDB_WriteOptions,
}

coin_stats_db_open :: proc(data_dir: string) -> (cdb: Coin_Stats_DB, err: Storage_Error) {
	cdb.read_opts = leveldb_readoptions_create()
	cdb.write_opts = leveldb_writeoptions_create()

	opts := leveldb_options_create()
	leveldb_options_set_create_if_missing(opts, 1)
	leveldb_options_set_compression(opts, 0)
	leveldb_options_set_write_buffer_size(opts, 4 * 1024 * 1024)
	cdb.cache = leveldb_cache_create_lru(4 * 1024 * 1024)
	leveldb_options_set_cache(opts, cdb.cache)

	path_buf: [512]byte
	path_len := _bprint_path(path_buf[:], data_dir, "/coinstatsindex")
	path_buf[path_len] = 0
	os.make_directory(string(path_buf[:path_len]))

	errptr: cstring = nil
	cdb.db = leveldb_open(opts, cstring(&path_buf[0]), &errptr)
	leveldb_options_destroy(opts)
	if cdb.db == nil {
		log.errorf("Failed to open coinstatsindex LevelDB: %s", errptr)
		if errptr != nil { leveldb_free(rawptr(errptr)) }
		_coin_stats_db_cleanup(&cdb)
		return cdb, .IO_Error
	}
	log.infof("Coin stats index DB opened at %s", string(path_buf[:path_len]))
	return cdb, .None
}

_coin_stats_db_cleanup :: proc(cdb: ^Coin_Stats_DB) {
	if cdb.read_opts != nil { leveldb_readoptions_destroy(cdb.read_opts); cdb.read_opts = nil }
	if cdb.write_opts != nil { leveldb_writeoptions_destroy(cdb.write_opts); cdb.write_opts = nil }
	if cdb.cache != nil { leveldb_cache_destroy(cdb.cache); cdb.cache = nil }
}

coin_stats_db_close :: proc(cdb: ^Coin_Stats_DB) {
	if cdb.db != nil {
		leveldb_close(cdb.db)
		cdb.db = nil
	}
	_coin_stats_db_cleanup(cdb)
}

@(private = "file")
_put_le :: proc(buf: []byte, v: u128, n: int) {
	for i in 0 ..< n {
		buf[i] = byte(v >> (uint(i) * 8))
	}
}

@(private = "file")
_get_le :: proc(buf: []byte, n: int) -> (v: u128) {
	for i in 0 ..< n {
		v |= u128(buf[i]) << (uint(i) * 8)
	}
	return
}

coin_stats_record_encode :: proc(r: ^Coin_Stats_Record) -> (out: [COIN_STATS_RECORD_SIZE]byte) {
	copy(out[0:32], r.muhash[:])
	_put_le(out[32:], u128(r.txouts), 8)
	_put_le(out[40:], u128(r.bogosize), 8)
	_put_le(out[48:], u128(u64(r.total_amount)), 8)
	_put_le(out[56:], u128(u64(r.total_subsidy)), 8)
	_put_le(out[64:], r.prevout_spent, 16)
	_put_le(out[80:], r.new_outputs_ex_coinbase, 16)
	_put_le(out[96:], r.coinbase, 16)
	_put_le(out[112:], u128(u64(r.unspendables_genesis)), 8)
	_put_le(out[120:], u128(u64(r.unspendables_bip30)), 8)
	_put_le(out[128:], u128(u64(r.unspendables_scripts)), 8)
	_put_le(out[136:], u128(u64(r.unspendables_unclaimed)), 8)
	return
}

coin_stats_record_decode :: proc(buf: []byte) -> (r: Coin_Stats_Record, ok: bool) {
	if len(buf) != COIN_STATS_RECORD_SIZE {
		return {}, false
	}
	copy(r.muhash[:], buf[0:32])
	r.txouts = u64(_get_le(buf[32:], 8))
	r.bogosize = u64(_get_le(buf[40:], 8))
	r.total_amount = i64(u64(_get_le(buf[48:], 8)))
	r.total_subsidy = i64(u64(_get_le(buf[56:], 8)))
	r.prevout_spent = _get_le(buf[64:], 16)
	r.new_outputs_ex_coinbase = _get_le(buf[80:], 16)
	r.coinbase = _get_le(buf[96:], 16)
	r.unspendables_genesis = i64(u64(_get_le(buf[112:], 8)))
	r.unspendables_bip30 = i64(u64(_get_le(buf[120:], 8)))
	r.unspendables_scripts = i64(u64(_get_le(buf[128:], 8)))
	r.unspendables_unclaimed = i64(u64(_get_le(buf[136:], 8)))
	return r, true
}

@(private = "file")
_height_key :: proc(height: int) -> (key: [5]byte) {
	h := u32(height)
	key = {'h', byte(h >> 24), byte(h >> 16), byte(h >> 8), byte(h)}
	return
}

@(private = "file")
_hash_key :: proc(hash: Hash256) -> (key: [33]byte) {
	key[0] = 'H'
	h := hash
	copy(key[1:], h[:])
	return
}

@(private = "file")
_batch_put_state :: proc(batch: LDB_WriteBatch, best_hash: Hash256, best_height: int, numerator: []byte) {
	val: [36 + COIN_STATS_NUMERATOR_SIZE]byte
	bh := best_hash
	copy(val[:32], bh[:])
	_put_le(val[32:], u128(u32(best_height)), 4)
	copy(val[36:], numerator)
	ldb_batch_put(batch, transmute([]byte)string("state"), val[:])
}

// Store a newly connected block's record and move the state to it.
coin_stats_db_put :: proc(cdb: ^Coin_Stats_DB, height: int, hash: Hash256, rec: ^Coin_Stats_Record, numerator: []byte) -> Storage_Error {
	assert(len(numerator) == COIN_STATS_NUMERATOR_SIZE)
	batch := ldb_batch_create()
	defer ldb_batch_destroy(batch)

	val: [32 + COIN_STATS_RECORD_SIZE]byte
	h := hash
	copy(val[:32], h[:])
	enc := coin_stats_record_encode(rec)
	copy(val[32:], enc[:])
	key := _height_key(height)
	ldb_batch_put(batch, key[:], val[:])
	_batch_put_state(batch, hash, height, numerator)
	return ldb_batch_write(cdb.db, cdb.write_opts, batch)
}

// A block left the chain: keep its record reachable by hash (its height slot
// will be overwritten by the new branch) and move the state to its parent.
coin_stats_db_revert :: proc(
	cdb: ^Coin_Stats_DB,
	hash: Hash256,
	rec: ^Coin_Stats_Record,
	parent_hash: Hash256,
	parent_height: int,
	numerator: []byte,
) -> Storage_Error {
	assert(len(numerator) == COIN_STATS_NUMERATOR_SIZE)
	batch := ldb_batch_create()
	defer ldb_batch_destroy(batch)
	key := _hash_key(hash)
	enc := coin_stats_record_encode(rec)
	ldb_batch_put(batch, key[:], enc[:])
	_batch_put_state(batch, parent_hash, parent_height, numerator)
	return ldb_batch_write(cdb.db, cdb.write_opts, batch)
}

// Forget everything the state says (the index is rebuilt from genesis; old
// records are overwritten as it goes and never trusted without a hash match).
coin_stats_db_reset :: proc(cdb: ^Coin_Stats_DB) -> Storage_Error {
	batch := ldb_batch_create()
	defer ldb_batch_destroy(batch)
	ldb_batch_delete(batch, transmute([]byte)string("state"))
	return ldb_batch_write(cdb.db, cdb.write_opts, batch)
}

coin_stats_db_get_height :: proc(cdb: ^Coin_Stats_DB, height: int) -> (hash: Hash256, rec: Coin_Stats_Record, found: bool) {
	if height < 0 {
		return
	}
	key := _height_key(height)
	val, ok := ldb_get(cdb.db, cdb.read_opts, key[:], context.temp_allocator)
	if !ok || len(val) != 32 + COIN_STATS_RECORD_SIZE {
		return
	}
	copy(hash[:], val[:32])
	rec, found = coin_stats_record_decode(val[32:])
	return
}

coin_stats_db_get_hash :: proc(cdb: ^Coin_Stats_DB, hash: Hash256) -> (rec: Coin_Stats_Record, found: bool) {
	key := _hash_key(hash)
	val, ok := ldb_get(cdb.db, cdb.read_opts, key[:], context.temp_allocator)
	if !ok {
		return
	}
	return coin_stats_record_decode(val)
}

// The record of one block: its height slot if that still holds this block,
// otherwise the by-hash copy made when it was reorged out (Core's LookUpOne).
coin_stats_db_lookup :: proc(cdb: ^Coin_Stats_DB, hash: Hash256, height: int) -> (rec: Coin_Stats_Record, found: bool) {
	if h, r, ok := coin_stats_db_get_height(cdb, height); ok && h == hash {
		return r, true
	}
	return coin_stats_db_get_hash(cdb, hash)
}

// The running state, or found=false for a fresh index.
coin_stats_db_state :: proc(cdb: ^Coin_Stats_DB) -> (best_hash: Hash256, best_height: int, numerator: [COIN_STATS_NUMERATOR_SIZE]byte, found: bool) {
	val, ok := ldb_get(cdb.db, cdb.read_opts, transmute([]byte)string("state"), context.temp_allocator)
	if !ok || len(val) != 36 + COIN_STATS_NUMERATOR_SIZE {
		return {}, -1, {}, false
	}
	copy(best_hash[:], val[:32])
	best_height = int(u32(_get_le(val[32:], 4)))
	copy(numerator[:], val[36:])
	return best_hash, best_height, numerator, true
}
