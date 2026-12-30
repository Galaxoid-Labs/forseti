package chain

import "core:log"
import "core:mem/virtual"
import "../consensus"
import "../storage"
import "../wire"

// Chain reorganization: switch the active chain to the most-work branch.
//
// Cheap no-op when the active tip already is the best-work header. Called
// after block connects/stores so a competing branch that overtakes our tip
// gets activated instead of wedging the node at a stale tip.
//
// Safety properties:
//   - Pre-flight: the entire branch (fork+1 .. candidate) must have block
//     data on disk before anything is disconnected; otherwise we do nothing
//     and let sync fetch the missing blocks first.
//   - Disconnects are newest-first, each applying its undo record.
//   - If a branch block fails validation mid-connect, the branch is marked
//     Failed and the original chain is reconnected from disk.
//   - All UTXO changes stay in the write-back cache: a crash mid-reorg
//     recovers to the last flush point exactly like any other crash.
activate_best_chain :: proc(cs: ^Chain_State, allow_tie := false) -> Chain_Error {
	candidate := cs.block_index.best_header
	if candidate == nil || len(cs.active_chain) == 0 {
		return .None
	}
	tip_hash, _ := chain_tip(cs)
	tip, tip_found := cs.block_index.entries[tip_hash]
	if !tip_found || candidate == tip {
		return .None
	}
	cmp := consensus.u256_compare(candidate.chain_work, tip.chain_work)
	if cmp < 0 || (cmp == 0 && !allow_tie) {
		return .None // active chain is already (at least tied for) best
	}

	// Same-lineage gate: if the active tip is an ancestor of the candidate,
	// there is no branch to switch — we are simply behind on downloads (the
	// permanent state during IBD). O(log n) via the skip list; keeps this
	// proc a cheap no-op when called after every block.
	if candidate.height > tip.height && block_index_get_ancestor(candidate, tip.height) == tip {
		return .None
	}

	// If the candidate simply extends the active tip, the normal connect
	// path handles it — this proc only exists for actual branch switches.
	// (Still handled correctly below: fork == tip, zero disconnects.)

	// Find the fork point: candidate's ancestor at tip height, then walk
	// both back until they meet.
	fork := block_index_get_ancestor(candidate, min(tip.height, candidate.height))
	walk_tip := tip
	if walk_tip.height > candidate.height {
		walk_tip = block_index_get_ancestor(tip, candidate.height)
	}
	for fork != nil && walk_tip != nil && fork != walk_tip {
		fork = fork.prev
		walk_tip = walk_tip.prev
	}
	if fork == nil {
		log.errorf("Reorg: no common ancestor between tip %d and candidate %d", tip.height, candidate.height)
		return .Invalid_Prev_Block
	}

	// Collect the branch to connect (fork+1 .. candidate), newest-first walk
	// then reversed. Pre-flight: every block must be on disk.
	branch := make([dynamic]^Block_Index_Entry, 0, candidate.height - fork.height, context.temp_allocator)
	for e := candidate; e != nil && e != fork; e = e.prev {
		if .Has_Data not_in e.status && !e.buffered {
			// Branch not fully downloaded yet — sync will fetch it; retry later.
			return .None
		}
		append(&branch, e)
	}
	// Reverse to ascending height.
	for i in 0 ..< len(branch) / 2 {
		branch[i], branch[len(branch) - 1 - i] = branch[len(branch) - 1 - i], branch[i]
	}

	// Write any staged (RAM-buffered) branch blocks to disk in ascending order
	// before we touch the active chain, so the connect loop below can read them
	// and blk*.dat stays ordered. If a write fails, bail with the active chain
	// still fully intact (no partial reorg).
	for e in branch {
		if merr := materialize_block(cs, e); merr != .None {
			log.warnf("Reorg: cannot write staged branch block at height %d to disk (%v) — deferring reorg", e.height, merr)
			return .None
		}
	}

	to_disconnect := tip.height - fork.height
	log.infof("Reorg: fork at height %d — disconnecting %d block(s), connecting %d block(s) (work %x... > %x...)",
		fork.height, to_disconnect, len(branch),
		candidate.chain_work[24:28], tip.chain_work[24:28])

	// Disconnect the active chain down to the fork, newest first.
	disconnected := make([dynamic]^Block_Index_Entry, 0, to_disconnect, context.temp_allocator)
	for len(cs.active_chain) - 1 > fork.height {
		h := cs.active_chain[len(cs.active_chain) - 1]
		entry, found := cs.block_index.entries[h]
		if !found {
			log.errorf("Reorg: active chain hash missing from index at height %d", len(cs.active_chain) - 1)
			return .Invalid_Prev_Block
		}
		block, rerr := _read_block_from_disk(cs, entry)
		if rerr != .None {
			log.errorf("Reorg: cannot read active block %d for disconnect: %v", entry.height, rerr)
			return rerr
		}
		derr := disconnect_block(cs, &block, entry)
		if derr != .None {
			log.errorf("Reorg: disconnect failed at height %d: %v", entry.height, derr)
			return derr
		}
		append(&disconnected, entry)
	}

	// Connect the new branch, oldest first.
	for entry, i in branch {
		block, rerr := _read_block_from_disk(cs, entry)
		cerr := rerr != .None ? Chain_Error.Storage_Error : connect_block(cs, &block, entry)
		if cerr != .None {
			// Warn, not error: a peer feeding us an invalid branch is a handled
			// condition — the chain is restored below. (Also: the test runner
			// fails any test that logs at error level.)
			log.warnf("Reorg: branch block at height %d failed (%v) — marking branch Failed, restoring original chain",
				entry.height, cerr)
			// Mark the failing block and the rest of the branch Failed.
			for j in i ..< len(branch) {
				branch[j].status += {.Failed}
				branch[j].status -= {.Valid_Chain}
				frec := block_index_to_record(branch[j])
				storage.index_db_put(&cs.index_db, frec)
			}
			// Undo the branch blocks we already connected (newest first).
			for j := i - 1; j >= 0; j -= 1 {
				b, _ := _read_block_from_disk(cs, branch[j])
				disconnect_block(cs, &b, branch[j])
			}
			// Reconnect the original chain (oldest first).
			for k := len(disconnected) - 1; k >= 0; k -= 1 {
				ob, oerr := _read_block_from_disk(cs, disconnected[k])
				if oerr != .None || connect_block(cs, &ob, disconnected[k]) != .None {
					log.errorf("Reorg: FAILED to restore original chain at height %d — node needs restart recovery", disconnected[k].height)
					return .Invalid_Prev_Block
				}
			}
			// Best-header must stop pointing at the failed branch.
			_recompute_best_header(cs)
			return cerr
		}
	}

	log.infof("Reorg complete: new tip height %d (%d disconnected, %d connected)",
		candidate.height, to_disconnect, len(branch))
	return .None
}

// Re-derive best_header by cumulative work, excluding Failed branches.
_recompute_best_header :: proc(cs: ^Chain_State) {
	cs.block_index.best_header = nil
	for _, entry in cs.block_index.entries {
		if .Valid_Header not_in entry.status || .Failed in entry.status {
			continue
		}
		if cs.block_index.best_header == nil ||
		   consensus.u256_compare(entry.chain_work, cs.block_index.best_header.chain_work) > 0 {
			cs.block_index.best_header = entry
		}
	}
}

// Read and deserialize a block from the flat files.
_read_block_from_disk :: proc(cs: ^Chain_State, entry: ^Block_Index_Entry) -> (block: wire.Block, err: Chain_Error) {
	loc := storage.Block_Location{
		file_num    = entry.file_num,
		data_offset = entry.data_offset,
		data_size   = entry.data_size,
	}
	raw, rerr := storage.block_db_read_raw(&cs.block_db, loc, context.temp_allocator)
	if rerr != .None {
		return {}, .Storage_Error
	}
	r := wire.reader_init(raw)
	blk, derr := wire.deserialize_block(&r, context.temp_allocator)
	if derr != nil {
		return {}, .Invalid_Prev_Block
	}
	return blk, .None
}

// Is `e` the block `anc` or one of its descendants?
_descends_from :: proc(e: ^Block_Index_Entry, anc: ^Block_Index_Entry) -> bool {
	return e.height >= anc.height && block_index_get_ancestor(e, anc.height) == anc
}

// Write the whole coins cache to disk now, so the database alone describes
// the UTXO set at the current tip (after a manual chain change; before a
// full UTXO-set scan). Returns false if the write failed.
flush_chainstate :: proc(cs: ^Chain_State) -> bool {
	coins_cache_flush_join(&cs.coins)
	tip_hash, tip_height := chain_tip(cs)
	dc_blob := dc_flush_blob(cs, context.temp_allocator)
	if ferr := coins_cache_flush(&cs.coins, tip_hash, tip_height, dc_blob); ferr != .None {
		log.errorf("Chainstate flush failed at height %d: %v", tip_height, ferr)
		return false
	}
	cs.last_flush_height = tip_height
	return true
}

// invalidateblock: permanently mark a block (and everything built on it)
// invalid, as if it had failed validation. If it is on the active chain, the
// chain is rolled back to its parent, and the node then moves to the best
// remaining chain it has data for. Undone by reconsider_block.
// Caller holds the node lock.
invalidate_block :: proc(cs: ^Chain_State, target: ^Block_Index_Entry) -> Chain_Error {
	if target == nil || target.height == 0 {
		return .Invalid_Prev_Block // the genesis block cannot be invalidated
	}

	// Roll the active chain back to the parent, newest block first.
	on_active := target.height < len(cs.active_chain) && cs.active_chain[target.height] == target.hash
	disconnected := 0
	if on_active {
		// A deep rollback (dumptxoutset rolls back tens of thousands of
		// blocks) must not grow without bound: each block's scratch memory
		// lives in an arena that is emptied per block — the caller's temp
		// allocator is not ours to reset — and the coins cache, which gains
		// an entry for every coin restored or removed, is flushed whenever
		// it passes its budget. (Before this, rolling signet back 105,000
		// blocks held 93 million cache entries and 12 GB.) A flush in the
		// middle is safe: disconnect_block persists each block's index
		// change, so the tip marker and the index agree at every step.
		scratch: virtual.Arena
		if aerr := virtual.arena_init_growing(&scratch); aerr != nil {
			return .Storage_Error
		}
		defer virtual.arena_destroy(&scratch)
		for len(cs.active_chain) - 1 >= target.height {
			entry, found := cs.block_index.entries[cs.active_chain[len(cs.active_chain) - 1]]
			if !found {
				return .Invalid_Prev_Block
			}
			{
				context.temp_allocator = virtual.arena_allocator(&scratch)
				block, rerr := _read_block_from_disk(cs, entry)
				if rerr != .None {
					log.errorf("invalidateblock: cannot read block %d to disconnect it: %v", entry.height, rerr)
					return rerr
				}
				if derr := disconnect_block(cs, &block, entry); derr != .None {
					log.errorf("invalidateblock: disconnect failed at height %d: %v", entry.height, derr)
					return derr
				}
				if coins_cache_should_flush(&cs.coins) {
					if !flush_chainstate(cs) {
						return .Storage_Error
					}
				}
			}
			virtual.arena_free_all(&scratch)
			disconnected += 1
			if disconnected % 5000 == 0 {
				log.infof("invalidateblock: %d block(s) disconnected, now at height %d", disconnected, len(cs.active_chain) - 1)
			}
		}
	}

	// Mark the block and all of its descendants, durably.
	marked := 0
	for _, e in cs.block_index.entries {
		if !_descends_from(e, target) {
			continue
		}
		e.status += {.Failed}
		e.status -= {.Valid_Chain}
		rec := block_index_to_record(e)
		storage.index_db_put(&cs.index_db, rec)
		marked += 1
	}
	log.warnf("invalidateblock: %02x%02x%02x%02x... at height %d marked invalid (%d block(s) marked, %d disconnected)",
		target.hash[31], target.hash[30], target.hash[29], target.hash[28], target.height, marked, disconnected)

	// Move to the best chain that is left.
	_recompute_best_header(cs)
	if aerr := activate_best_chain(cs, allow_tie = true); aerr != .None {
		log.warnf("invalidateblock: could not activate the next-best chain: %v", aerr)
	}
	for {
		n, cerr := connect_pending_blocks(cs)
		if n == 0 || cerr != .None {
			break
		}
		// Reconnecting a long branch: keep the coins cache within budget.
		if coins_cache_should_flush(&cs.coins) {
			if !flush_chainstate(cs) {
				break
			}
		}
	}
	if on_active {
		flush_chainstate(cs)
	}
	return .None
}

// reconsiderblock: remove the invalid mark from a block, its ancestors and
// its descendants, and let the best chain win again. A block that really is
// invalid simply fails validation again when it is reconnected.
// Caller holds the node lock.
reconsider_block :: proc(cs: ^Chain_State, target: ^Block_Index_Entry) -> Chain_Error {
	if target == nil {
		return .Invalid_Prev_Block
	}
	cleared := 0
	clear_mark :: proc(cs: ^Chain_State, e: ^Block_Index_Entry) -> int {
		if .Failed not_in e.status {
			return 0
		}
		e.status -= {.Failed}
		rec := block_index_to_record(e)
		storage.index_db_put(&cs.index_db, rec)
		return 1
	}
	for a := target.prev; a != nil; a = a.prev {
		cleared += clear_mark(cs, a)
	}
	for _, e in cs.block_index.entries {
		if _descends_from(e, target) {
			cleared += clear_mark(cs, e)
		}
	}
	log.infof("reconsiderblock: %02x%02x%02x%02x... at height %d — %d invalid mark(s) removed", target.hash[31], target.hash[30], target.hash[29], target.hash[28], target.height, cleared)

	_recompute_best_header(cs)
	if aerr := activate_best_chain(cs, allow_tie = true); aerr != .None {
		log.warnf("reconsiderblock: could not activate the best chain: %v", aerr)
	}
	for {
		n, cerr := connect_pending_blocks(cs)
		if n == 0 || cerr != .None {
			break
		}
		// Reconnecting a long branch: keep the coins cache within budget.
		if coins_cache_should_flush(&cs.coins) {
			if !flush_chainstate(cs) {
				break
			}
		}
	}
	return .None
}
