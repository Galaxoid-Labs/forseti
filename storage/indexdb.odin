package storage

import "core:c"
import "core:log"

Block_Status_Flag :: enum u8 {
	Has_Data,
	Has_Undo,
	Valid_Header,
	Valid_Transactions,
	Valid_Chain,
	Failed,
}

Block_Status :: bit_set[Block_Status_Flag; u8]

Block_Index_Record :: struct {
	hash:        Hash256,
	prev_hash:   Hash256,
	height:      i32,
	file_num:    u32,
	data_offset: u32,
	data_size:   u32,
	version:     i32,
	timestamp:   u32,
	bits:        u32,
	nonce:       u32,
	status:      Block_Status,
	num_tx:      u32,
	undo_file_num: u32,
	undo_offset:   u32,
	undo_size:     u32,
	merkle_root:   Hash256, // v4; all-zero = unknown (record written before v4)
}

// Fixed size of a record on disk:
// length(4) + hash(32) + prev_hash(32) + height(4) + file_num(4) + data_offset(4) + data_size(4) +
// version(4) + timestamp(4) + bits(4) + nonce(4) + status(1) + num_tx(4) = 105 bytes
BLOCK_INDEX_RECORD_SIZE :: 149 // v4: + merkle root, so a header is complete without its block
BLOCK_INDEX_RECORD_SIZE_V3 :: 117 // undo location (3×u32), no merkle root
BLOCK_INDEX_RECORD_SIZE_V2 :: 105 // num_tx, no undo location

// Legacy record size (before num_tx was added). Used for backward-compatible deserialization.
BLOCK_INDEX_RECORD_SIZE_LEGACY :: 101

Index_DB :: struct {
	store:   ^LDB_Store,
	records: map[Hash256]Block_Index_Record,
}

// Initialize index database, loading all records from LevelDB into memory.
index_db_init :: proc(store: ^LDB_Store, allocator := context.allocator) -> (db: Index_DB, err: Storage_Error) {
	db.store = store

	// First pass: count records so we can pre-allocate the map.
	log.infof("Scanning block index...")
	iter := leveldb_create_iterator(store.index_db, store.read_opts)

	count := 0
	leveldb_iter_seek_to_first(iter)
	for leveldb_iter_valid(iter) != 0 {
		count += 1
		leveldb_iter_next(iter)
	}
	leveldb_iter_destroy(iter)

	log.infof("Found %d block index records, loading...", count)

	// Pre-allocate map to avoid repeated resizing (1024 → 861k = ~10 rehashes).
	db.records = make(map[Hash256]Block_Index_Record, max(count * 2, 1024), allocator)

	// Second pass: load records.
	iter = leveldb_create_iterator(store.index_db, store.read_opts)
	defer leveldb_iter_destroy(iter)

	loaded := 0
	leveldb_iter_seek_to_first(iter)
	for leveldb_iter_valid(iter) != 0 {
		// Block records are keyed by their 32-byte hash; skip metadata keys
		// (e.g. "dcu"+height drivechain undo records).
		klen: c.size_t
		_ = leveldb_iter_key(iter, &klen)
		if klen != 32 {
			leveldb_iter_next(iter)
			continue
		}
		vlen: c.size_t
		vptr := leveldb_iter_value(iter, &vlen)
		if vlen >= c.size_t(BLOCK_INDEX_RECORD_SIZE_LEGACY) {
			data := vptr[:vlen]
			rec, ok := _deserialize_index_record(data)
			if ok {
				db.records[rec.hash] = rec
				loaded += 1
			}
		}
		leveldb_iter_next(iter)
	}
	log.infof("Loaded %d block index records", loaded)

	return db, .None
}

// Free the in-memory records map.
index_db_close :: proc(db: ^Index_DB) {
	delete(db.records)
}

// Clear the in-memory records map to free memory after block_index_load
// has copied all data into Block_Index.entries. Subsequent index_db_put/
// index_db_batch_put calls still update the map (for test compatibility),
// but it only holds entries from the current session.
index_db_clear_records :: proc(db: ^Index_DB) {
	delete(db.records)
	db.records = make(map[Hash256]Block_Index_Record, 64)
}

// Write a record to LevelDB and update the in-memory map.
index_db_put :: proc(db: ^Index_DB, record: Block_Index_Record) -> Storage_Error {
	buf: [BLOCK_INDEX_RECORD_SIZE]byte
	_serialize_index_record(&buf, record)

	hash := record.hash
	perr := ldb_put(db.store.index_db, db.store.write_opts, hash[:], buf[:])
	if perr != .None {
		return perr
	}

	db.records[record.hash] = record
	return .None
}

// Add a record to a WriteBatch and update the in-memory map (for batch header sync).
index_db_batch_put :: proc(db: ^Index_DB, batch: LDB_WriteBatch, record: Block_Index_Record) {
	buf: [BLOCK_INDEX_RECORD_SIZE]byte
	_serialize_index_record(&buf, record)
	hash := record.hash
	ldb_batch_put(batch, hash[:], buf[:])
	db.records[record.hash] = record
}

// Lookup a record by block hash (from in-memory map).
index_db_get :: proc(db: ^Index_DB, hash: Hash256) -> (^Block_Index_Record, bool) {
	rec, ok := &db.records[hash]
	if !ok {
		return nil, false
	}
	return rec, true
}

// Return the number of unique records.
index_db_count :: proc(db: ^Index_DB) -> int {
	return len(db.records)
}

// --- Internal helpers ---

_bprint_path :: proc(buf: []byte, parts: ..string) -> int {
	pos := 0
	for part in parts {
		for i in 0 ..< len(part) {
			if pos < len(buf) {
				buf[pos] = part[i]
				pos += 1
			}
		}
	}
	return pos
}

_serialize_index_record :: proc(buf: ^[BLOCK_INDEX_RECORD_SIZE]byte, rec: Block_Index_Record) {
	off := 0

	// length (4 LE) — payload size after length field
	payload_size := u32(BLOCK_INDEX_RECORD_SIZE - 4)
	buf[off] = byte(payload_size); off += 1
	buf[off] = byte(payload_size >> 8); off += 1
	buf[off] = byte(payload_size >> 16); off += 1
	buf[off] = byte(payload_size >> 24); off += 1

	// hash (32)
	h := rec.hash
	for i in 0 ..< 32 {
		buf[off + i] = h[i]
	}
	off += 32

	// prev_hash (32)
	ph := rec.prev_hash
	for i in 0 ..< 32 {
		buf[off + i] = ph[i]
	}
	off += 32

	// height (4 LE)
	height := transmute(u32)rec.height
	buf[off] = byte(height); off += 1
	buf[off] = byte(height >> 8); off += 1
	buf[off] = byte(height >> 16); off += 1
	buf[off] = byte(height >> 24); off += 1

	// file_num (4 LE)
	buf[off] = byte(rec.file_num); off += 1
	buf[off] = byte(rec.file_num >> 8); off += 1
	buf[off] = byte(rec.file_num >> 16); off += 1
	buf[off] = byte(rec.file_num >> 24); off += 1

	// data_offset (4 LE)
	buf[off] = byte(rec.data_offset); off += 1
	buf[off] = byte(rec.data_offset >> 8); off += 1
	buf[off] = byte(rec.data_offset >> 16); off += 1
	buf[off] = byte(rec.data_offset >> 24); off += 1

	// data_size (4 LE)
	buf[off] = byte(rec.data_size); off += 1
	buf[off] = byte(rec.data_size >> 8); off += 1
	buf[off] = byte(rec.data_size >> 16); off += 1
	buf[off] = byte(rec.data_size >> 24); off += 1

	// version (4 LE)
	ver := transmute(u32)rec.version
	buf[off] = byte(ver); off += 1
	buf[off] = byte(ver >> 8); off += 1
	buf[off] = byte(ver >> 16); off += 1
	buf[off] = byte(ver >> 24); off += 1

	// timestamp (4 LE)
	buf[off] = byte(rec.timestamp); off += 1
	buf[off] = byte(rec.timestamp >> 8); off += 1
	buf[off] = byte(rec.timestamp >> 16); off += 1
	buf[off] = byte(rec.timestamp >> 24); off += 1

	// bits (4 LE)
	buf[off] = byte(rec.bits); off += 1
	buf[off] = byte(rec.bits >> 8); off += 1
	buf[off] = byte(rec.bits >> 16); off += 1
	buf[off] = byte(rec.bits >> 24); off += 1

	// nonce (4 LE)
	buf[off] = byte(rec.nonce); off += 1
	buf[off] = byte(rec.nonce >> 8); off += 1
	buf[off] = byte(rec.nonce >> 16); off += 1
	buf[off] = byte(rec.nonce >> 24); off += 1

	// status (1)
	buf[off] = transmute(u8)rec.status
	off += 1

	// num_tx (4 LE)
	buf[off] = byte(rec.num_tx); off += 1
	buf[off] = byte(rec.num_tx >> 8); off += 1
	buf[off] = byte(rec.num_tx >> 16); off += 1
	buf[off] = byte(rec.num_tx >> 24); off += 1

	// undo location (3×4 LE) — v3. Memory-only before this: any undo use
	// across a restart (crash-recovery rollback, deep reorg) was impossible.
	for v in ([3]u32{rec.undo_file_num, rec.undo_offset, rec.undo_size}) {
		buf[off] = byte(v); off += 1
		buf[off] = byte(v >> 8); off += 1
		buf[off] = byte(v >> 16); off += 1
		buf[off] = byte(v >> 24); off += 1
	}

	// merkle root (32) — v4. The only header field the index did not keep:
	// without it a block known by header alone could not be served.
	mr := rec.merkle_root
	copy(buf[off:off + 32], mr[:])
}

_deserialize_index_record :: proc(data: []byte) -> (rec: Block_Index_Record, ok: bool) {
	if len(data) < BLOCK_INDEX_RECORD_SIZE_LEGACY {
		return {}, false
	}

	off := 0

	// length (4 LE) — skip, already validated
	off += 4

	// hash (32)
	for i in 0 ..< 32 {
		rec.hash[i] = data[off + i]
	}
	off += 32

	// prev_hash (32)
	for i in 0 ..< 32 {
		rec.prev_hash[i] = data[off + i]
	}
	off += 32

	// height (4 LE)
	rec.height = transmute(i32)(u32(data[off]) | u32(data[off + 1]) << 8 | u32(data[off + 2]) << 16 | u32(data[off + 3]) << 24)
	off += 4

	// file_num (4 LE)
	rec.file_num = u32(data[off]) | u32(data[off + 1]) << 8 | u32(data[off + 2]) << 16 | u32(data[off + 3]) << 24
	off += 4

	// data_offset (4 LE)
	rec.data_offset = u32(data[off]) | u32(data[off + 1]) << 8 | u32(data[off + 2]) << 16 | u32(data[off + 3]) << 24
	off += 4

	// data_size (4 LE)
	rec.data_size = u32(data[off]) | u32(data[off + 1]) << 8 | u32(data[off + 2]) << 16 | u32(data[off + 3]) << 24
	off += 4

	// version (4 LE)
	rec.version = transmute(i32)(u32(data[off]) | u32(data[off + 1]) << 8 | u32(data[off + 2]) << 16 | u32(data[off + 3]) << 24)
	off += 4

	// timestamp (4 LE)
	rec.timestamp = u32(data[off]) | u32(data[off + 1]) << 8 | u32(data[off + 2]) << 16 | u32(data[off + 3]) << 24
	off += 4

	// bits (4 LE)
	rec.bits = u32(data[off]) | u32(data[off + 1]) << 8 | u32(data[off + 2]) << 16 | u32(data[off + 3]) << 24
	off += 4

	// nonce (4 LE)
	rec.nonce = u32(data[off]) | u32(data[off + 1]) << 8 | u32(data[off + 2]) << 16 | u32(data[off + 3]) << 24
	off += 4

	// status (1)
	rec.status = transmute(Block_Status)data[off]
	off += 1

	// num_tx (4 LE) — v2+
	if len(data) >= BLOCK_INDEX_RECORD_SIZE_V2 {
		rec.num_tx = u32(data[off]) | u32(data[off + 1]) << 8 | u32(data[off + 2]) << 16 | u32(data[off + 3]) << 24
		off += 4
	}

	// undo location — v3+ (older records read as zeros = unknown)
	if len(data) >= BLOCK_INDEX_RECORD_SIZE_V3 {
		rec.undo_file_num = u32(data[off]) | u32(data[off + 1]) << 8 | u32(data[off + 2]) << 16 | u32(data[off + 3]) << 24
		off += 4
		rec.undo_offset = u32(data[off]) | u32(data[off + 1]) << 8 | u32(data[off + 2]) << 16 | u32(data[off + 3]) << 24
		off += 4
		rec.undo_size = u32(data[off]) | u32(data[off + 1]) << 8 | u32(data[off + 2]) << 16 | u32(data[off + 3]) << 24
		off += 4
	}

	// merkle root — v4+ (older records read as zeros = unknown)
	if len(data) >= BLOCK_INDEX_RECORD_SIZE {
		copy(rec.merkle_root[:], data[off:off + 32])
	}

	return rec, true
}
