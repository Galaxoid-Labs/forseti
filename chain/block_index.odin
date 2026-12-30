package chain

import "core:log"

import "../consensus"
import "core:mem"
import "../storage"
import "../wire"

SKIP_LIST_MAX :: 20

Block_Index_Entry :: struct {
	hash:       Hash256,
	prev_hash:  Hash256,
	height:     int,
	version:    i32,
	timestamp:  u32,
	bits:       u32,
	nonce:      u32,
	status:     storage.Block_Status,
	file_num:   u32,
	data_offset: u32,
	data_size:  u32,
	undo_file_num: u32,
	undo_offset:   u32,
	undo_size:     u32,
	merkle_root:   Hash256, // all-zero = unknown (index record older than v4 and block not read since)
	num_tx:     u32,      // Number of transactions in this block (0 if not yet populated)
	chain_work: [32]byte, // Cumulative PoW from genesis (big-endian u256); derived from headers, not persisted
	chain_tx:   i64,      // Cumulative tx count from genesis to this block (computed at runtime)
	buffered:   bool,     // block bytes staged in Chain_State.block_buffer (RAM), not yet on disk; NOT persisted
	prev:       ^Block_Index_Entry,
	skip:       [SKIP_LIST_MAX]^Block_Index_Entry,
}

Block_Index :: struct {
	entries:     map[Hash256]^Block_Index_Entry,
	by_prev:     map[Hash256]^Block_Index_Entry, // prev_hash -> child entry (for O(1) next-block lookup)
	// Parents with more than one child (forks — rare): every child, including
	// the one in by_prev. Lets block_index_next find a sibling that has data
	// when the remembered child never gets any.
	siblings:    map[Hash256][dynamic]^Block_Index_Entry,
	genesis:     ^Block_Index_Entry,
	best_header: ^Block_Index_Entry,
	allocator:   mem.Allocator,
	slab:        []Block_Index_Entry, // bulk storage for load-time entries (fast startup path)
}

block_index_init :: proc(capacity: int = 1024, allocator := context.allocator) -> Block_Index {
	idx: Block_Index
	idx.entries = make(map[Hash256]^Block_Index_Entry, max(capacity, 1024), allocator)
	idx.by_prev = make(map[Hash256]^Block_Index_Entry, max(capacity, 1024), allocator)
	idx.siblings = make(map[Hash256][dynamic]^Block_Index_Entry, 16, allocator)
	idx.allocator = allocator
	return idx
}

block_index_destroy :: proc(idx: ^Block_Index) {
	slab_lo := len(idx.slab) > 0 ? uintptr(&idx.slab[0]) : 0
	slab_hi := len(idx.slab) > 0 ? uintptr(&idx.slab[len(idx.slab) - 1]) : 0
	for _, entry in idx.entries {
		ep := uintptr(entry)
		if slab_lo != 0 && ep >= slab_lo && ep <= slab_hi {
			continue // slab-backed; freed wholesale below
		}
		free(entry, idx.allocator)
	}
	delete(idx.slab)
	delete(idx.entries)
	delete(idx.by_prev)
	for _, list in idx.siblings {
		delete(list)
	}
	delete(idx.siblings)
}

MAX_PLAUSIBLE_HEIGHT :: 100_000_000 // ~1,900 years of 10-minute blocks

// Load all records from Index_DB, link prev pointers, build skip lists.
block_index_load :: proc(idx: ^Block_Index, db: ^storage.Index_DB) {
	n := len(db.records)
	if n == 0 {
		return
	}

	// One slab instead of n individual news — ~1M fewer heap allocations
	// and contiguous memory for the pointer-chasing passes below.
	idx.slab = make([]Block_Index_Entry, n, idx.allocator)

	// Create entries for all records.
	i := 0
	for hash, rec in db.records {
		entry := &idx.slab[i]
		i += 1
		// A corrupt record's height sizes the counting-sort table below; an
		// absurd value was a multi-gigabyte allocation (or a negative index).
		if int(rec.height) < 0 || int(rec.height) > MAX_PLAUSIBLE_HEIGHT {
			log.errorf("Block index: skipping corrupt record with height %d", rec.height)
			continue // the slab slot stays unused
		}
		entry.hash = hash
		entry.prev_hash = rec.prev_hash
		entry.height = int(rec.height)
		entry.version = rec.version
		entry.timestamp = rec.timestamp
		entry.bits = rec.bits
		entry.nonce = rec.nonce
		entry.status = rec.status
		entry.file_num = rec.file_num
		entry.data_offset = rec.data_offset
		entry.data_size = rec.data_size
		entry.num_tx = rec.num_tx
		entry.undo_file_num = rec.undo_file_num
		entry.undo_offset = rec.undo_offset
		entry.undo_size = rec.undo_size
		entry.merkle_root = rec.merkle_root
		idx.entries[hash] = entry
	}
	n = len(idx.entries) // skipped corrupt records leave slab slots unused

	// Link prev pointers, find genesis, build by_prev index.
	max_h := 0
	for _, entry in idx.entries {
		if entry.prev_hash == HASH_ZERO {
			idx.genesis = entry
		} else {
			parent, found := idx.entries[entry.prev_hash]
			if found {
				entry.prev = parent
			}
			_index_link_child(idx, entry)
		}
		if entry.height > max_h { max_h = entry.height }
	}

	// Order entries by ascending height (counting sort — no per-height
	// allocations), then do skip lists, chainwork, and best-header in ONE
	// parents-first walk. Skip lists copy from ancestors' skip lists, so
	// random map order silently truncated them (get_ancestor degraded from
	// O(log n) toward O(n)); chainwork accumulates from prev the same way.
	counts := make([]int, max_h + 2, context.temp_allocator)
	for _, entry in idx.entries {
		counts[entry.height + 1] += 1
	}
	for h in 1 ..< len(counts) {
		counts[h] += counts[h - 1]
	}
	ordered := make([]^Block_Index_Entry, n, context.temp_allocator)
	for _, entry in idx.entries {
		ordered[counts[entry.height]] = entry
		counts[entry.height] += 1
	}
	// work_from_bits is a bit-serial 256-bit division (~75µs) and nBits
	// only changes per retarget period (~475 distinct values over 957k
	// mainnet blocks) — memoizing it is the difference between a 71-second
	// and a ~2-second index build.
	work_cache := make(map[u32][32]byte, 1024, context.temp_allocator)
	for entry in ordered {
		_build_skip_list(entry)
		own, cached := work_cache[entry.bits]
		if !cached {
			own = consensus.work_from_bits(entry.bits)
			work_cache[entry.bits] = own
		}
		if entry.prev != nil {
			entry.chain_work = consensus.u256_add(entry.prev.chain_work, own)
		} else {
			entry.chain_work = own
		}
		if .Valid_Header in entry.status {
			if idx.best_header == nil || consensus.u256_compare(entry.chain_work, idx.best_header.chain_work) > 0 {
				idx.best_header = entry
			}
		}
	}

	// by_prev keeps ONE child per parent, and the map-order build above
	// picks a random sibling at every fork — a stale mainnet block can
	// shadow the real chain, and connect_pending_blocks (which walks
	// by_prev from the tip) stops dead at it after a restart. Force the
	// links along the best-work chain so forward walks always follow it.
	for e := idx.best_header; e != nil && e.prev != nil; e = e.prev {
		idx.by_prev[e.prev_hash] = e
	}
}

// Add a new block header to the index.
block_index_add :: proc(idx: ^Block_Index, header: ^wire.Block_Header, height: int, status: storage.Block_Status) -> ^Block_Index_Entry {
	hash := wire.block_header_hash(header)

	// Check if already exists
	existing, found := idx.entries[hash]
	if found {
		return existing
	}

	entry := new(Block_Index_Entry, idx.allocator)
	entry.hash = hash
	entry.prev_hash = header.prev_hash
	entry.height = height
	entry.version = header.version
	entry.timestamp = header.timestamp
	entry.bits = header.bits
	entry.nonce = header.nonce
	entry.merkle_root = header.merkle_root
	entry.status = status

	// Link to parent
	parent, parent_found := idx.entries[header.prev_hash]
	if parent_found {
		entry.prev = parent
	}

	// Cumulative chainwork: parent's plus this header's contribution.
	own_work := consensus.work_from_bits(header.bits)
	if parent_found {
		entry.chain_work = consensus.u256_add(parent.chain_work, own_work)
	} else {
		entry.chain_work = own_work
	}

	idx.entries[hash] = entry
	// First child seen keeps the slot (a later sibling must not hide it);
	// the best-header branch below takes it over when this one leads to more
	// work. block_index_next is what forward walks should use.
	_index_link_child(idx, entry)

	// Set genesis if height 0
	if height == 0 {
		idx.genesis = entry
	}

	_build_skip_list(entry)

	// Update best header tracking — most cumulative WORK, not height: fork
	// choice by height follows the wrong branch when a heavier competing
	// chain exists. Ties keep first-seen (Core parity).
	if .Valid_Header in status {
		if idx.best_header == nil || consensus.u256_compare(entry.chain_work, idx.best_header.chain_work) > 0 {
			idx.best_header = entry
			idx.by_prev[header.prev_hash] = entry
		}
	}

	return entry
}

// Record `entry` as a child of its parent: the first child takes the by_prev
// slot; from the second on, all of them are also listed in `siblings`.
_index_link_child :: proc(idx: ^Block_Index, entry: ^Block_Index_Entry) {
	first, has := idx.by_prev[entry.prev_hash]
	if !has || first == nil {
		idx.by_prev[entry.prev_hash] = entry
		return
	}
	if first == entry {
		return
	}
	list := idx.siblings[entry.prev_hash]
	if list == nil {
		list = make([dynamic]^Block_Index_Entry, 0, 2, idx.allocator)
		append(&list, first)
	}
	for e in list {
		if e == entry { return }
	}
	append(&list, entry)
	idx.siblings[entry.prev_hash] = list
}

// The block that follows `tip` (at `tip_height`) on the way forward: the child
// that leads to the best header when the best header descends from the tip,
// otherwise the remembered child. by_prev alone holds ONE child per block, so
// at a fork it can point at a sibling that will never get data and hide the
// one that has it; a block with data (on disk or staged) is preferred.
// Blocks marked Failed are never returned.
block_index_next :: proc(idx: ^Block_Index, tip_hash: Hash256, tip_height: int) -> ^Block_Index_Entry {
	has_data :: proc(e: ^Block_Index_Entry) -> bool {
		return e != nil && (.Has_Data in e.status || e.buffered)
	}
	on_best: ^Block_Index_Entry
	if bh := idx.best_header; bh != nil && bh.height > tip_height {
		if a := block_index_get_ancestor(bh, tip_height + 1); a != nil && a.prev_hash == tip_hash && .Failed not_in a.status {
			on_best = a
		}
	}
	remembered := idx.by_prev[tip_hash]
	if remembered != nil && .Failed in remembered.status {
		remembered = nil
	}
	if has_data(on_best) { return on_best }
	if has_data(remembered) { return remembered }
	for e in idx.siblings[tip_hash] {
		if .Failed not_in e.status && has_data(e) { return e }
	}
	return on_best != nil ? on_best : remembered
}

// O(log n) ancestor lookup via skip list.
block_index_get_ancestor :: proc(entry: ^Block_Index_Entry, target_height: int) -> ^Block_Index_Entry {
	if entry == nil || target_height < 0 || target_height > entry.height {
		return nil
	}

	current := entry
	for current != nil && current.height != target_height {
		// Find the highest skip that doesn't overshoot
		jumped := false
		for i := SKIP_LIST_MAX - 1; i >= 0; i -= 1 {
			if current.skip[i] != nil && current.skip[i].height >= target_height {
				current = current.skip[i]
				jumped = true
				break
			}
		}
		if !jumped {
			// Fall back to prev
			current = current.prev
		}
	}

	return current
}

// Convert a Block_Index_Entry to a Block_Index_Record for persistence.
block_index_to_record :: proc(entry: ^Block_Index_Entry) -> storage.Block_Index_Record {
	return storage.Block_Index_Record {
		hash        = entry.hash,
		prev_hash   = entry.prev_hash,
		height      = i32(entry.height),
		version     = entry.version,
		timestamp   = entry.timestamp,
		bits        = entry.bits,
		nonce       = entry.nonce,
		status      = entry.status,
		file_num    = entry.file_num,
		data_offset = entry.data_offset,
		data_size   = entry.data_size,
		num_tx      = entry.num_tx,
		undo_file_num = entry.undo_file_num,
		undo_offset   = entry.undo_offset,
		undo_size     = entry.undo_size,
		merkle_root   = entry.merkle_root,
	}
}

// Build skip list for an entry.
// skip[0] = prev, skip[i] = skip[i-1].skip[i-1]
_build_skip_list :: proc(entry: ^Block_Index_Entry) {
	if entry == nil {
		return
	}

	entry.skip[0] = entry.prev

	for i in 1 ..< SKIP_LIST_MAX {
		if entry.skip[i - 1] != nil {
			entry.skip[i] = entry.skip[i - 1].skip[i - 1]
		} else {
			break
		}
	}
}
