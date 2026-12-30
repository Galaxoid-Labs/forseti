package chain

import "core:log"
import "core:slice"
import "../consensus"
import crypto "../crypto"
import "../storage"
import "../wire"

// BIP 158 basic filter type constant.
FILTER_TYPE_BASIC :: u8(0)

// Build a BIP158 basic block filter from block data.
// Elements: every output scriptPubKey (coinbase included) except empty ones
// and those starting with OP_RETURN, plus every spent scriptPubKey except
// empty ones — each exactly once.
// Returns the SERIALIZED filter (CompactSize(N) || Golomb-Rice bits; a block
// with no elements serializes to the single byte 0x00), its hash
// (sha256d of the serialized filter — what filter headers commit to) and N.
build_basic_filter :: proc(
	block: ^wire.Block,
	block_hash: Hash256,
	spent_scripts: [][]byte,
	allocator := context.allocator,
) -> (filter: []byte, filter_hash: Hash256, n: u64) {
	elements := make([dynamic][]byte, 0, 64, context.temp_allocator)

	for tx_idx in 0 ..< len(block.txs) {
		for out_idx in 0 ..< len(block.txs[tx_idx].outputs) {
			spk := block.txs[tx_idx].outputs[out_idx].script_pubkey
			if len(spk) > 0 && spk[0] != 0x6a { // not empty, not OP_RETURN
				append(&elements, spk)
			}
		}
	}
	for i in 0 ..< len(spent_scripts) {
		if len(spent_scripts[i]) > 0 {
			append(&elements, spent_scripts[i])
		}
	}

	deduped := _dedup_scripts(elements[:])
	n = u64(len(deduped))
	filter = crypto.gcs_serialize_filter(block_hash, deduped, allocator)
	filter_hash = crypto.sha256d(filter)
	return filter, filter_hash, n
}

// Compute the filter header for a block: SHA256d(filter_hash || prev_filter_header).
compute_filter_header :: proc(filter_hash: Hash256, prev_filter_header: Hash256) -> Hash256 {
	filter_hash := filter_hash
	prev_filter_header := prev_filter_header
	buf: [64]byte
	copy(buf[:32], filter_hash[:])
	copy(buf[32:], prev_filter_header[:])
	return crypto.sha256d(buf[:])
}

// Connect a block's filter: build, chain the header onto the parent's, store.
// Returns false if the parent's filter header is missing — the index is then
// not contiguous and must not be extended (a header built on a made-up
// previous header would be wrong for this block and every block after it).
_connect_block_filter :: proc(cs: ^Chain_State, block: ^wire.Block, entry: ^Block_Index_Entry, spent_scripts: [][]byte) -> bool {
	if cs.filter_db == nil {
		return true
	}

	prev_filter_header: Hash256
	if entry.prev != nil {
		prev_header, found := storage.filter_db_get_header(cs.filter_db, entry.prev.hash)
		if !found && entry.prev.prev == nil && _index_genesis_filter(cs, entry.prev) {
			// Block 1 of a fresh sync: genesis is never downloaded or
			// connected like other blocks, so its filter is made here.
			prev_header, found = storage.filter_db_get_header(cs.filter_db, entry.prev.hash)
		}
		if !found {
			if cs.filter_index_synced {
				log.errorf("blockfilterindex: no filter header for the parent of block %d — index is no longer serving; restart to rebuild", entry.height)
			}
			cs.filter_index_synced = false
			return false
		}
		prev_filter_header = prev_header
	}

	filter, filter_hash, _ := build_basic_filter(block, entry.hash, spent_scripts, context.temp_allocator)
	header := compute_filter_header(filter_hash, prev_filter_header)
	if storage.filter_db_put(cs.filter_db, entry.hash, filter, filter_hash, header, entry.height) != .None {
		cs.filter_index_synced = false
		return false
	}
	return true
}

// Index the genesis block's filter from the rebuilt genesis transaction (the
// body is normally not in the block files). False if this network's genesis
// cannot be rebuilt.
@(private)
_index_genesis_filter :: proc(cs: ^Chain_State, genesis: ^Block_Index_Entry) -> bool {
	tx, ok := consensus.genesis_coinbase_tx(cs.params, context.temp_allocator)
	if !ok {
		return false
	}
	txs := make([]wire.Tx, 1, context.temp_allocator)
	txs[0] = tx
	block := wire.Block{header = cs.params.genesis_header, txs = txs}
	filter, filter_hash, _ := build_basic_filter(&block, genesis.hash, nil, context.temp_allocator)
	header := compute_filter_header(filter_hash, HASH_ZERO)
	return storage.filter_db_put(cs.filter_db, genesis.hash, filter, filter_hash, header, 0) == .None
}

// Disconnect a block's filter: delete it and move the best marker to the parent.
_disconnect_block_filter :: proc(cs: ^Chain_State, block_hash: Hash256) {
	if cs.filter_db == nil {
		return
	}
	if entry, found := cs.block_index.entries[block_hash]; found && entry.prev != nil {
		storage.filter_db_delete(cs.filter_db, block_hash, entry.prev.hash, entry.prev.height)
		return
	}
	storage.filter_db_delete(cs.filter_db, block_hash)
}

// Bring the filter index up to the chain tip at startup: build filters for
// every active-chain block above the highest one already indexed, reading
// block and undo data from disk. Handles an index enabled on an existing
// datadir (builds from genesis), a discarded old-format index, and a marker
// that is ahead of / off the active chain after a crash or offline reorg.
// Returns false if the data needed is gone (pruned) — the caller must not
// serve filters from a partial index.
blockfilter_index_catchup :: proc(cs: ^Chain_State) -> bool {
	if cs.filter_db == nil {
		return true
	}
	_, tip_height := chain_tip(cs)
	if tip_height < 0 {
		cs.filter_index_synced = true
		return true
	}

	// Highest active-chain block that already has a filter header. Records
	// are keyed by block hash, so a header present for the active block at h
	// means h (and, by construction, everything below it) is indexed.
	start := 0
	if best_hash, best_height, found := storage.filter_db_best(cs.filter_db); found {
		h := min(best_height, tip_height)
		if !(best_height <= tip_height && cs.active_chain[best_height] == best_hash) {
			log.warnf("blockfilterindex: best marker (height %d) is not the active chain's block — locating the fork", best_height)
		}
		for h >= 0 {
			if _, ok := storage.filter_db_get_header(cs.filter_db, cs.active_chain[h]); ok {
				break
			}
			h -= 1
		}
		start = h + 1
	}

	if start > tip_height {
		cs.filter_index_synced = true
		return true
	}

	log.infof("blockfilterindex: building filters for blocks %d..%d", start, tip_height)
	Boot_Height = start
	Boot_Target = tip_height
	for h in start ..= tip_height {
		entry, found := cs.block_index.entries[cs.active_chain[h]]
		if found && h == 0 && .Has_Data not_in entry.status {
			if !_index_genesis_filter(cs, entry) {
				log.error("blockfilterindex: cannot rebuild this network's genesis block — cannot build the index")
				return false
			}
			free_all(context.temp_allocator)
			continue
		}
		if !found || .Has_Data not_in entry.status {
			log.errorf("blockfilterindex: block %d is not on disk (pruned?) — cannot build the index", h)
			return false
		}
		block, rerr := _read_block_from_disk(cs, entry)
		if rerr != .None {
			log.errorf("blockfilterindex: failed to read block %d", h)
			return false
		}
		// Spent scripts come from the undo record. A block with only a
		// coinbase spends nothing; genesis has no undo record at all.
		spent: [dynamic][]byte
		if len(block.txs) > 1 {
			undo, uerr := read_block_undo(&cs.undo_files, entry, context.temp_allocator)
			if uerr != .None {
				log.errorf("blockfilterindex: undo data for block %d unavailable (%v) — cannot build the index", h, uerr)
				return false
			}
			spent = make([dynamic][]byte, 0, len(undo.spent_coins), context.temp_allocator)
			for uc in undo.spent_coins {
				append(&spent, uc.coin.script)
			}
		}
		if !_connect_block_filter(cs, &block, entry, spent[:]) {
			log.errorf("blockfilterindex: could not index block %d", h)
			return false
		}
		Boot_Height = h
		if h % 20_000 == 0 && h > start {
			log.infof("blockfilterindex: %d / %d", h, tip_height)
		}
		free_all(context.temp_allocator)
	}
	log.infof("blockfilterindex: synced to height %d", tip_height)
	cs.filter_index_synced = true
	return true
}

// Deduplicate script elements: sort by raw bytes, drop consecutive duplicates.
@(private)
_dedup_scripts :: proc(elements: [][]byte) -> [][]byte {
	if len(elements) <= 1 {
		return elements
	}
	// (An insertion sort here was quadratic — a block with tens of thousands
	// of outputs spent seconds in it.)
	slice.sort_by(elements, _bytes_less)

	result := make([dynamic][]byte, 0, len(elements), context.temp_allocator)
	append(&result, elements[0])
	for i in 1 ..< len(elements) {
		if !_bytes_equal(elements[i], elements[i - 1]) {
			append(&result, elements[i])
		}
	}
	return result[:]
}

@(private)
_bytes_less :: proc(a, b: []byte) -> bool {
	min_len := min(len(a), len(b))
	for i in 0 ..< min_len {
		if a[i] < b[i] { return true }
		if a[i] > b[i] { return false }
	}
	return len(a) < len(b)
}

@(private)
_bytes_equal :: proc(a, b: []byte) -> bool {
	if len(a) != len(b) { return false }
	for i in 0 ..< len(a) {
		if a[i] != b[i] { return false }
	}
	return true
}
