package storage

import "core:c"
import "core:log"
import "core:os"

// Standalone LevelDB for BIP 158 compact block filter storage.
// Independent from LDB_Store (own handle, cache, options).
// Located at <datadir>/blocks/filter/.

Filter_DB :: struct {
	db:         LDB,
	cache:      LDB_Cache,
	bloom:      LDB_FilterPolicy,
	read_opts:  LDB_ReadOptions,
	write_opts: LDB_WriteOptions,
}

// Key prefixes for filter DB.
_FILTER_KEY_PREFIX :: 'f'  // 'f' || block_hash[32] → serialized filter (CompactSize(N) || GCS)
_HEADER_KEY_PREFIX :: 'h'  // 'h' || block_hash[32] → filter_header[32]
_HASH_KEY_PREFIX   :: 'x'  // 'x' || block_hash[32] → filter_hash[32] (sha256d of the serialized filter)
_FILTER_VERSION_KEY :: "V" // format version
_FILTER_BEST_KEY    :: "B" // best block: hash[32] || height u32le — everything up to it is indexed

// Format 2: filters are stored in the BIP158 serialized form (with the element
// count), with their hash. Format 1 stored the bare Golomb-Rice bits, so its
// hashes and headers did not match any other implementation — a v1 index is
// discarded and rebuilt.
FILTER_DB_VERSION :: u8(2)

filter_db_open :: proc(data_dir: string) -> (fdb: Filter_DB, err: Storage_Error) {
	fdb.bloom = leveldb_filterpolicy_create_bloom(10)
	fdb.read_opts = leveldb_readoptions_create()
	fdb.write_opts = leveldb_writeoptions_create()

	opts := leveldb_options_create()
	leveldb_options_set_create_if_missing(opts, 1)
	leveldb_options_set_compression(opts, 0)
	leveldb_options_set_write_buffer_size(opts, 2 * 1024 * 1024) // 2 MB
	fdb.cache = leveldb_cache_create_lru(2 * 1024 * 1024) // 2 MB LRU
	leveldb_options_set_cache(opts, fdb.cache)
	leveldb_options_set_filter_policy(opts, fdb.bloom)

	// Ensure parent directories exist.
	blocks_buf: [512]byte
	blocks_len := _bprint_path(blocks_buf[:], data_dir, "/blocks")
	os.make_directory(string(blocks_buf[:blocks_len]))

	path_buf: [512]byte
	path_len := _bprint_path(path_buf[:], data_dir, "/blocks/filter")
	path_buf[path_len] = 0
	os.make_directory(string(path_buf[:path_len]))

	errptr: cstring = nil
	fdb.db = leveldb_open(opts, cstring(&path_buf[0]), &errptr)
	if fdb.db == nil {
		log.errorf("Failed to open filter LevelDB: %s", errptr)
		if errptr != nil { leveldb_free(rawptr(errptr)) }
		leveldb_options_destroy(opts)
		_filter_db_cleanup(&fdb)
		return fdb, .IO_Error
	}
	// Discard an index written in an older format (or an unversioned one that
	// already holds data): open → check → wipe the directory → reopen.
	ver, has_ver := ldb_get(fdb.db, fdb.read_opts, transmute([]byte)string(_FILTER_VERSION_KEY), context.temp_allocator)
	stale := has_ver && (len(ver) != 1 || ver[0] != FILTER_DB_VERSION)
	if !has_ver {
		it := leveldb_create_iterator(fdb.db, fdb.read_opts)
		leveldb_iter_seek_to_first(it)
		stale = leveldb_iter_valid(it) != 0
		leveldb_iter_destroy(it)
	}
	if stale {
		log.warnf("Filter DB is in an old format — discarding it; the index will be rebuilt")
		leveldb_close(fdb.db)
		fdb.db = nil
		errptr = nil
		leveldb_destroy_db(opts, cstring(&path_buf[0]), &errptr)
		if errptr != nil { leveldb_free(rawptr(errptr)); errptr = nil }
		fdb.db = leveldb_open(opts, cstring(&path_buf[0]), &errptr)
		if fdb.db == nil {
			log.errorf("Failed to reopen filter LevelDB: %s", errptr)
			if errptr != nil { leveldb_free(rawptr(errptr)) }
			leveldb_options_destroy(opts)
			_filter_db_cleanup(&fdb)
			return fdb, .IO_Error
		}
	}
	leveldb_options_destroy(opts)
	if !has_ver || stale {
		v := [1]byte{FILTER_DB_VERSION}
		errptr = nil
		leveldb_put(fdb.db, fdb.write_opts, raw_data(string(_FILTER_VERSION_KEY)), c.size_t(1), raw_data(v[:]), c.size_t(1), &errptr)
		if errptr != nil { leveldb_free(rawptr(errptr)) }
	}

	log.infof("Filter DB opened at %s", string(path_buf[:path_len]))
	return fdb, .None
}

// Best indexed block (hash, height). found=false on a fresh index.
filter_db_best :: proc(fdb: ^Filter_DB) -> (hash: [32]byte, height: int, found: bool) {
	data, ok := ldb_get(fdb.db, fdb.read_opts, transmute([]byte)string(_FILTER_BEST_KEY), context.temp_allocator)
	if !ok || len(data) != 36 {
		return {}, -1, false
	}
	copy(hash[:], data[:32])
	height = int(u32(data[32]) | u32(data[33]) << 8 | u32(data[34]) << 16 | u32(data[35]) << 24)
	return hash, height, true
}

@(private)
_filter_batch_put_best :: proc(batch: LDB_WriteBatch, hash: [32]byte, height: int) {
	hash := hash
	val: [36]byte
	copy(val[:32], hash[:])
	h := u32(height)
	val[32] = u8(h); val[33] = u8(h >> 8); val[34] = u8(h >> 16); val[35] = u8(h >> 24)
	leveldb_writebatch_put(batch, raw_data(string(_FILTER_BEST_KEY)), c.size_t(1), raw_data(val[:]), c.size_t(36))
}

// Get the filter hash for a block.
filter_db_get_hash :: proc(fdb: ^Filter_DB, block_hash: [32]byte) -> ([32]byte, bool) {
	block_hash := block_hash
	key: [33]byte
	key[0] = _HASH_KEY_PREFIX
	copy(key[1:], block_hash[:])
	data, found := ldb_get(fdb.db, fdb.read_opts, key[:], context.temp_allocator)
	if !found || len(data) != 32 {
		return {}, false
	}
	result: [32]byte
	copy(result[:], data)
	return result, true
}

filter_db_close :: proc(fdb: ^Filter_DB) {
	if fdb.db != nil {
		leveldb_close(fdb.db)
		fdb.db = nil
	}
	_filter_db_cleanup(fdb)
}

// Store a block's serialized filter, its hash and its header, and advance the
// best-block marker to (block_hash, height) — all in one atomic batch.
filter_db_put :: proc(fdb: ^Filter_DB, block_hash: [32]byte, filter: []byte, filter_hash: [32]byte, header: [32]byte, height: int) -> Storage_Error {
	block_hash := block_hash
	filter_hash := filter_hash
	batch := leveldb_writebatch_create()
	defer leveldb_writebatch_destroy(batch)

	// Filter: 'f' || block_hash → filter_bytes
	fkey: [33]byte
	fkey[0] = _FILTER_KEY_PREFIX
	copy(fkey[1:], block_hash[:])
	leveldb_writebatch_put(batch, raw_data(fkey[:]), c.size_t(33), raw_data(filter), c.size_t(len(filter)))

	// Header: 'h' || block_hash → filter_header
	hkey: [33]byte
	hkey[0] = _HEADER_KEY_PREFIX
	copy(hkey[1:], block_hash[:])
	header := header
	leveldb_writebatch_put(batch, raw_data(hkey[:]), c.size_t(33), raw_data(header[:]), c.size_t(32))

	// Hash: 'x' || block_hash → filter_hash
	xkey: [33]byte
	xkey[0] = _HASH_KEY_PREFIX
	copy(xkey[1:], block_hash[:])
	leveldb_writebatch_put(batch, raw_data(xkey[:]), c.size_t(33), raw_data(filter_hash[:]), c.size_t(32))

	_filter_batch_put_best(batch, block_hash, height)

	errptr: cstring = nil
	leveldb_write(fdb.db, fdb.write_opts, batch, &errptr)
	if errptr != nil {
		log.errorf("filter_db_put failed: %s", errptr)
		leveldb_free(rawptr(errptr))
		return .IO_Error
	}
	return .None
}

// Get the filter bytes for a block.
filter_db_get_filter :: proc(fdb: ^Filter_DB, block_hash: [32]byte, allocator := context.allocator) -> ([]byte, bool) {
	block_hash := block_hash
	fkey: [33]byte
	fkey[0] = _FILTER_KEY_PREFIX
	copy(fkey[1:], block_hash[:])
	return ldb_get(fdb.db, fdb.read_opts, fkey[:], allocator)
}

// Get the filter header for a block.
filter_db_get_header :: proc(fdb: ^Filter_DB, block_hash: [32]byte) -> ([32]byte, bool) {
	block_hash := block_hash
	hkey: [33]byte
	hkey[0] = _HEADER_KEY_PREFIX
	copy(hkey[1:], block_hash[:])

	data, found := ldb_get(fdb.db, fdb.read_opts, hkey[:], context.temp_allocator)
	if !found || len(data) != 32 {
		return {}, false
	}
	result: [32]byte
	copy(result[:], data)
	return result, true
}

// Delete a block's filter records (used on disconnect) and move the best-block
// marker back to its parent (prev_height < 0: clear the marker).
filter_db_delete :: proc(fdb: ^Filter_DB, block_hash: [32]byte, prev_hash: [32]byte = {}, prev_height: int = -1) -> Storage_Error {
	block_hash := block_hash
	batch := leveldb_writebatch_create()
	defer leveldb_writebatch_destroy(batch)

	fkey: [33]byte
	fkey[0] = _FILTER_KEY_PREFIX
	copy(fkey[1:], block_hash[:])
	leveldb_writebatch_delete(batch, raw_data(fkey[:]), c.size_t(33))

	hkey: [33]byte
	hkey[0] = _HEADER_KEY_PREFIX
	copy(hkey[1:], block_hash[:])
	leveldb_writebatch_delete(batch, raw_data(hkey[:]), c.size_t(33))

	xkey: [33]byte
	xkey[0] = _HASH_KEY_PREFIX
	copy(xkey[1:], block_hash[:])
	leveldb_writebatch_delete(batch, raw_data(xkey[:]), c.size_t(33))

	if prev_height >= 0 {
		_filter_batch_put_best(batch, prev_hash, prev_height)
	} else {
		leveldb_writebatch_delete(batch, raw_data(string(_FILTER_BEST_KEY)), c.size_t(1))
	}

	errptr: cstring = nil
	leveldb_write(fdb.db, fdb.write_opts, batch, &errptr)
	if errptr != nil {
		log.errorf("filter_db_delete failed: %s", errptr)
		leveldb_free(rawptr(errptr))
		return .IO_Error
	}
	return .None
}

@(private)
_filter_db_cleanup :: proc(fdb: ^Filter_DB) {
	if fdb.read_opts != nil {
		leveldb_readoptions_destroy(fdb.read_opts)
		fdb.read_opts = nil
	}
	if fdb.write_opts != nil {
		leveldb_writeoptions_destroy(fdb.write_opts)
		fdb.write_opts = nil
	}
	if fdb.bloom != nil {
		leveldb_filterpolicy_destroy(fdb.bloom)
		fdb.bloom = nil
	}
	if fdb.cache != nil {
		leveldb_cache_destroy(fdb.cache)
		fdb.cache = nil
	}
}
