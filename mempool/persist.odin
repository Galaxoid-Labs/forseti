package mempool

import "core:fmt"
import "core:log"
import "core:math/rand"
import "core:os"
import "core:slice"
import "core:sys/posix"
import "core:time"
import "../wire"

// mempool.dat is Bitcoin Core's format (kernel/mempool_persist.cpp), so a
// file written by either node loads in the other (startup, or `importmempool`):
//
//   u64 version                      1 = plain, 2 = obfuscated (what we write)
//   [version 2] CompactSize(8) + 8-byte XOR key; every byte AFTER the key is
//               XORed with key[file_offset % 8]
//   u64 count
//   count x { tx (witness serialization), i64 time, i64 fee_delta }
//   map<txid, i64> prioritisation deltas of transactions not in the pool
//   set<txid> unbroadcast transactions (we write none and ignore it)
//
// Forseti up to 2026-12 wrote its own layout under version 1
// ([fee][time][u32 size][tx]); such a file is still read (it can never parse
// as Core's v1: its first entry would be a transaction with a zero-input
// marker and a bad witness flag).

MEMPOOL_DUMP_VERSION_NO_XOR :: u64(1)
MEMPOOL_DUMP_VERSION        :: u64(2)

Mempool_Load_Options :: struct {
	use_current_time: bool, // entry time = now instead of the saved time (importmempool default)
	apply_fee_deltas: bool, // restore prioritisetransaction deltas from the file
}

// What a node does with its own file at startup (Core's LoadMempool defaults).
MEMPOOL_LOAD_AT_STARTUP :: Mempool_Load_Options{use_current_time = false, apply_fee_deltas = true}

mempool_dat_path :: proc(data_dir: string, allocator := context.temp_allocator) -> string {
	return fmt.aprintf("%s/mempool.dat", data_dir, allocator = allocator)
}

// Serialize the pool in Core's version-2 layout. `key` is the XOR key (all
// zero = effectively plain, which Core also accepts).
mempool_dump_bytes :: proc(mp: ^Mempool, xor_key: [8]byte, allocator := context.temp_allocator) -> []byte {
	key := xor_key
	// Parents before children: Core's loader makes ONE pass, so a child
	// written ahead of its unconfirmed parent is simply dropped there.
	// Deterministic base order (time, txid), then each entry is emitted after
	// the in-pool transactions it spends from.
	sorted := make([dynamic]^Mempool_Entry, 0, len(mp.entries), context.temp_allocator)
	for _, entry in mp.entries {
		append(&sorted, entry)
	}
	slice.sort_by(sorted[:], proc(a, b: ^Mempool_Entry) -> bool {
		if a.time != b.time { return a.time < b.time }
		return string(a.txid[:]) < string(b.txid[:])
	})
	order := make([dynamic]^Mempool_Entry, 0, len(sorted), context.temp_allocator)
	emitted := make(map[Hash256]bool, len(sorted), context.temp_allocator)
	stack := make([dynamic]^Mempool_Entry, 0, 32, context.temp_allocator)
	for root in sorted {
		if root.txid in emitted { continue }
		append(&stack, root)
		for len(stack) > 0 {
			top := stack[len(stack) - 1]
			if top.txid in emitted {
				pop(&stack)
				continue
			}
			pushed := false
			for inp in top.tx.inputs {
				parent, in_pool := mp.entries[inp.previous_output.hash]
				if in_pool && parent.txid not_in emitted {
					append(&stack, parent)
					pushed = true
				}
			}
			if !pushed {
				emitted[top.txid] = true
				append(&order, top)
				pop(&stack)
			}
		}
	}

	w := wire.writer_init(allocator)
	wire.write_u64le(&w, MEMPOOL_DUMP_VERSION)
	wire.write_compact_size(&w, 8)
	wire.write_bytes(&w, key[:])
	body_start := len(w.buf)

	wire.write_u64le(&w, u64(len(order)))
	for entry in order {
		wire.serialize_tx(&w, &entry.tx)
		wire.write_u64le(&w, transmute(u64)entry.time)
		wire.write_u64le(&w, transmute(u64)mp.fee_deltas[entry.txid])
	}
	// Deltas for transactions that are not (or no longer) in the pool.
	extra := 0
	for txid, _ in mp.fee_deltas {
		if txid not_in mp.entries { extra += 1 }
	}
	wire.write_compact_size(&w, u64(extra))
	for txid, delta in mp.fee_deltas {
		if txid in mp.entries { continue }
		t := txid
		wire.write_bytes(&w, t[:])
		wire.write_u64le(&w, transmute(u64)delta)
	}
	wire.write_compact_size(&w, 0) // unbroadcast set

	for i in body_start ..< len(w.buf) {
		w.buf[i] ~= key[i % 8]
	}
	return w.buf[:]
}

// Save all mempool entries to <data_dir>/mempool.dat.
// Writes to a temp file and renames for crash safety.
mempool_save :: proc(mp: ^Mempool, data_dir: string) -> bool {
	tmp_path := fmt.tprintf("%s/mempool.dat.new", data_dir)
	final_path := mempool_dat_path(data_dir)

	key: [8]byte
	k := rand.uint64()
	for i in 0 ..< 8 { key[i] = byte(k >> uint(i * 8)) }
	data := mempool_dump_bytes(mp, key)

	fd, ferr := os.open(tmp_path, os.O_WRONLY | os.O_CREATE | os.O_TRUNC, os.Permissions_Read_All + {.Write_User})
	if ferr != nil {
		log.warnf("Failed to open %s for writing: %v", tmp_path, ferr)
		return false
	}
	wrote := _write_bytes(fd, data)
	os.close(fd)
	if !wrote {
		log.warnf("Failed to write %s", tmp_path)
		return false
	}

	// Atomic rename for crash safety.
	tmp_cstr := fmt.ctprintf("%s", tmp_path)
	final_cstr := fmt.ctprintf("%s", final_path)
	if posix.rename(tmp_cstr, final_cstr) != 0 {
		log.warnf("Failed to rename mempool.dat.new to mempool.dat")
		return false
	}

	if len(mp.entries) > 0 {
		log.infof("Saved %d mempool entries to %s", len(mp.entries), final_path)
	}
	return true
}

// Load mempool entries from <data_dir>/mempool.dat.
// Re-validates each tx via mempool_add (UTXOs may have changed).
// Returns (loaded, skipped) counts. No-op if file doesn't exist.
mempool_load :: proc(mp: ^Mempool, data_dir: string) -> (loaded: int, skipped: int) {
	path := mempool_dat_path(data_dir)
	if !os.exists(path) {
		return 0, 0
	}
	loaded, skipped, _ = mempool_load_file(mp, path, MEMPOOL_LOAD_AT_STARTUP)
	return
}

_Persist_File :: struct {
	entries: [dynamic]_Persist_Entry,
	deltas:  [dynamic]_Persist_Delta,
}

_Persist_Delta :: struct {
	txid:  Hash256,
	delta: i64,
}

// Core's layout, after any de-obfuscation; `r` is positioned at the count.
_parse_core_dump :: proc(r: ^wire.Wire_Reader) -> (file: _Persist_File, ok: bool) {
	count, cerr := wire.read_u64le(r)
	if cerr != nil || count > u64(len(r.data)) / 60 + 1 {
		return {}, false
	}
	file.entries = make([dynamic]_Persist_Entry, 0, int(count), context.temp_allocator)
	file.deltas = make([dynamic]_Persist_Delta, 0, 16, context.temp_allocator)
	for _ in 0 ..< count {
		start := r.pos
		tx, terr := wire.deserialize_tx(r, context.temp_allocator)
		if terr != nil { return {}, false }
		end := r.pos
		t, e1 := wire.read_u64le(r)
		d, e2 := wire.read_u64le(r)
		if e1 != nil || e2 != nil { return {}, false }
		append(&file.entries, _Persist_Entry{time = transmute(i64)t, data = r.data[start:end]})
		if d != 0 {
			append(&file.deltas, _Persist_Delta{txid = wire.tx_id(&tx), delta = transmute(i64)d})
		}
	}
	n_deltas, derr := wire.read_compact_size(r)
	if derr != nil || n_deltas > u64(len(r.data) - r.pos) / 40 {
		return {}, false
	}
	for _ in 0 ..< n_deltas {
		if r.pos + 40 > len(r.data) { return {}, false }
		pd: _Persist_Delta
		copy(pd.txid[:], r.data[r.pos:r.pos + 32])
		r.pos += 32
		d, _ := wire.read_u64le(r)
		pd.delta = transmute(i64)d
		append(&file.deltas, pd)
	}
	// The unbroadcast set follows; nothing here uses it (and old Core files
	// end before it).
	return file, true
}

// Forseti's pre-2026-12 layout: [count] then [fee][time][u32 size][tx] each.
_parse_legacy_dump :: proc(r: ^wire.Wire_Reader) -> (file: _Persist_File, ok: bool) {
	count, cerr := wire.read_u64le(r)
	if cerr != nil { return {}, false }
	file.entries = make([dynamic]_Persist_Entry, 0, 64, context.temp_allocator)
	for _ in 0 ..< count {
		_, fee_err := wire.read_i64le(r)
		if fee_err != nil { break }
		orig_time, time_err := wire.read_i64le(r)
		if time_err != nil { break }
		tx_size, size_err := wire.read_u32le(r)
		if size_err != nil { break }
		if r.pos + int(tx_size) > len(r.data) {
			log.warnf("mempool.dat truncated at entry %d", len(file.entries))
			break
		}
		append(&file.entries, _Persist_Entry{time = orig_time, data = r.data[r.pos:r.pos + int(tx_size)]})
		r.pos += int(tx_size)
	}
	return file, true
}

// Load a mempool.dat (Core's v1/v2, or Forseti's old layout) from any path.
// ok=false: the file could not be read or understood (nothing was changed).
mempool_load_file :: proc(mp: ^Mempool, path: string, opts: Mempool_Load_Options) -> (loaded: int, skipped: int, ok: bool) {
	data, read_err := os.read_entire_file(path, context.temp_allocator)
	if read_err != nil {
		log.warnf("Failed to read %s", path)
		return 0, 0, false
	}
	if len(data) < 16 {
		log.warnf("mempool.dat too short (%d bytes)", len(data))
		return 0, 0, false
	}

	r := wire.reader_init(data)
	version, _ := wire.read_u64le(&r)
	file: _Persist_File
	parsed := false
	switch version {
	case MEMPOOL_DUMP_VERSION:
		klen, kerr := wire.read_compact_size(&r)
		if kerr != nil || klen != 8 || r.pos + 8 > len(data) {
			log.warnf("mempool.dat: bad obfuscation key")
			return 0, 0, false
		}
		key: [8]byte
		copy(key[:], data[r.pos:r.pos + 8])
		r.pos += 8
		for i in r.pos ..< len(data) {
			data[i] ~= key[i % 8]
		}
		file, parsed = _parse_core_dump(&r)
	case MEMPOOL_DUMP_VERSION_NO_XOR:
		file, parsed = _parse_core_dump(&r)
		if !parsed {
			r.pos = 8
			file, parsed = _parse_legacy_dump(&r)
		}
	case:
		log.warnf("mempool.dat unknown version %d, skipping", version)
		return 0, 0, false
	}
	if !parsed {
		log.warnf("%s is not a readable mempool file", path)
		return 0, 0, false
	}
	ok = true

	now := time.to_unix_seconds(time.now())
	expiry := i64(mp.config.mempool_expiry_hours) * 3600

	// Deltas first: they count towards a transaction's fee when it is accepted.
	if opts.apply_fee_deltas {
		for pd in file.deltas {
			mempool_prioritise(mp, pd.txid, pd.delta)
		}
	}

	// A well-formed file lists parents first, but nothing guarantees it:
	// Missing_Inputs entries are retried until a pass makes no progress.
	deferred := make([dynamic]_Persist_Entry, 0, 64, context.temp_allocator)
	err_counts: [Mempool_Error]int
	expired := 0

	for pe in file.entries {
		entry := pe
		if opts.use_current_time {
			entry.time = now
		} else if expiry > 0 && entry.time < now - expiry {
			expired += 1
			continue
		}
		if _load_one(mp, entry.data, entry.time, &err_counts, &deferred) {
			loaded += 1
		}
	}

	// Retry passes for ordering-dependent failures.
	for len(deferred) > 0 {
		progress := 0
		still := make([dynamic]_Persist_Entry, 0, len(deferred), context.temp_allocator)
		for pe in deferred {
			tx_reader := wire.reader_init(pe.data)
			tx, tx_err := wire.deserialize_tx(&tx_reader, context.temp_allocator)
			if tx_err != nil { continue }
			mp_err := mempool_add(mp, &tx)
			if mp_err == .None {
				txid := wire.tx_id(&tx)
				if entry, found := mp.entries[txid]; found { entry.time = pe.time }
				loaded += 1
				progress += 1
			} else if mp_err == .Missing_Inputs {
				append(&still, pe)
			} else {
				err_counts[mp_err] += 1
			}
		}
		deferred = still
		if progress == 0 { break }
	}
	for _ in deferred { err_counts[.Missing_Inputs] += 1 }

	skipped = expired
	if expired > 0 {
		log.infof("mempool.dat: %d entries skipped: expired", expired)
	}
	for err in Mempool_Error {
		if err == .None { continue }
		if err_counts[err] > 0 {
			skipped += err_counts[err]
			log.infof("mempool.dat: %d entries skipped: %v", err_counts[err], err)
		}
	}

	if loaded > 0 || skipped > 0 {
		log.infof("Loaded %d mempool entries (%d skipped) from %s", loaded, skipped, path)
	}
	return
}

// --- File I/O helpers ---

_write_u64le :: proc(fd: ^os.File, val: u64) -> bool {
	buf: [8]byte
	for i in 0 ..< 8 {
		buf[i] = byte(val >> uint(i * 8))
	}
	return _write_bytes(fd, buf[:])
}

_write_bytes :: proc(fd: ^os.File, data: []byte) -> bool {
	off := 0
	for off < len(data) {
		n, err := os.write(fd, data[off:])
		if err != nil || n <= 0 {
			return false
		}
		off += n
	}
	return true
}

_Persist_Entry :: struct {
	time: i64,
	data: []byte,
}

// Try one saved entry: returns true if accepted, defers Missing_Inputs for a
// retry pass (unconfirmed parent may appear later in the file), tallies
// everything else.
_load_one :: proc(mp: ^Mempool, tx_data: []byte, orig_time: i64, err_counts: ^[Mempool_Error]int, deferred: ^[dynamic]_Persist_Entry) -> bool {
	tx_reader := wire.reader_init(tx_data)
	tx, tx_err := wire.deserialize_tx(&tx_reader, context.temp_allocator)
	if tx_err != nil {
		err_counts[.Non_Standard] += 1
		return false
	}

	mp_err := mempool_add(mp, &tx)
	if mp_err == .None {
		txid := wire.tx_id(&tx)
		if entry, found := mp.entries[txid]; found { entry.time = orig_time }
		return true
	}
	if mp_err == .Missing_Inputs {
		append(deferred, _Persist_Entry{time = orig_time, data = tx_data})
		return false
	}
	err_counts[mp_err] += 1
	// Forensics for the first few failures: enough detail to identify the
	// rejecting rule without a debugger.
	@(static) logged := 0
	if logged < 5 {
		logged += 1
		txid := wire.tx_id(&tx)
		log.infof("mempool.dat reject #%d: err=%v version=%d vin=%d vout=%d witness=%v locktime=%d txid=%02x%02x%02x%02x...",
			logged, mp_err, tx.version, len(tx.inputs), len(tx.outputs), len(tx.witness) > 0, tx.locktime,
			txid[31], txid[30], txid[29], txid[28])
	}
	return false
}
