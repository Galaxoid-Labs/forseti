package chain

// Coin statistics index (--coinstatsindex): a port of Bitcoin Core's
// index/coinstatsindex.cpp. For every block it records the MuHash3072 of the
// UTXO set and the running totals behind `gettxoutsetinfo` (outputs, amount,
// bogosize, subsidy, spent/created amounts, unspendable amounts by cause), so
// that RPC can answer for any height — and instantly for the tip.
//
// The index is its own view of the chain, built from blocks + undo data with
// Core's rules. It differs from the node's UTXO database in the same two
// places Core's does: the genesis coinbase is counted as unspendable, and the
// two coinbases later overwritten by BIP30 duplicates (mainnet 91722, 91812)
// are counted as unspendable from the start.
//
// Updated in connect_block/disconnect_block; caught up at startup from the
// block files, so it can be enabled on an existing datadir. Works with
// pruning as long as it was enabled before the blocks it needs were pruned.

import "core:log"
import crypto "../crypto"
import "../consensus"
import "../storage"
import "../wire"

Coin_Stats_Index :: struct {
	db:          storage.Coin_Stats_DB,
	mu:          crypto.MuHash,             // the UTXO set at `best`
	cur:         storage.Coin_Stats_Record, // totals at `best`
	best_hash:   Hash256,
	best_height: int, // -1 = empty
	// False once the index and the chain disagree (a failed write, a block it
	// was not told about). It then stops updating and stops answering; the
	// next start repairs it.
	synced:      bool,
}

coin_stats_index_open :: proc(data_dir: string) -> (ix: ^Coin_Stats_Index, ok: bool) {
	db, err := storage.coin_stats_db_open(data_dir)
	if err != .None {
		return nil, false
	}
	ix = new(Coin_Stats_Index)
	ix.db = db
	_coin_stats_reset_memory(ix)
	return ix, true
}

coin_stats_index_close :: proc(ix: ^Coin_Stats_Index) {
	storage.coin_stats_db_close(&ix.db)
	free(ix)
}

@(private = "file")
_coin_stats_reset_memory :: proc(ix: ^Coin_Stats_Index) {
	crypto.muhash_init(&ix.mu)
	ix.cur = {}
	ix.best_hash = {}
	ix.best_height = -1
}

// Core's IsBIP30Unspendable: the two mainnet coinbases that a later block
// duplicated (and so overwrote) before either was spent.
@(private = "file")
_is_bip30_unspendable :: proc(hash: Hash256, height: int) -> bool {
	if height != 91722 && height != 91812 {
		return false
	}
	// Internal (little-endian) byte order of
	// 00000000000271a2dc26e7667f8419f2e15416dc6955e5a6c6cdf3f2574dd08e and
	// 00000000000af0aed4792b1acee3d966af36cf5def14935db8de83d6f9306f2f.
	@(static, rodata) H91722 := Hash256 {
		0x8e, 0xd0, 0x4d, 0x57, 0xf2, 0xf3, 0xcd, 0xc6, 0xa6, 0xe5, 0x55, 0x69, 0xdc, 0x16, 0x54, 0xe1,
		0xf2, 0x19, 0x84, 0x7f, 0x66, 0xe7, 0x26, 0xdc, 0xa2, 0x71, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	@(static, rodata) H91812 := Hash256 {
		0x2f, 0x6f, 0x30, 0xf9, 0xd6, 0x83, 0xde, 0xb8, 0x5d, 0x93, 0x14, 0xf0, 0x5d, 0xcf, 0x36, 0xaf,
		0x66, 0xd9, 0xe3, 0xce, 0x1a, 0x2b, 0x79, 0xd4, 0xae, 0xf0, 0x0a, 0x00, 0x00, 0x00, 0x00, 0x00,
	}
	return (height == 91722 && hash == H91722) || (height == 91812 && hash == H91812)
}

// Core's GetBogoSize.
@(private = "file")
_bogo_size :: proc(script_len: int) -> u64 {
	return u64(32 + 4 + 4 + 8 + 2 + script_len)
}

// The bytes MuHash commits to for one coin (Core's TxOutSer): outpoint,
// height<<1|coinbase, amount, script — identical to hash_serialized_3's.
_coin_bytes :: proc(buf: ^[dynamic]byte, op: wire.Outpoint, height: u32, is_coinbase: bool, amount: i64, script: []byte) -> []byte {
	clear(buf)
	h := op.hash
	append(buf, ..h[:])
	append(buf, byte(op.index), byte(op.index >> 8), byte(op.index >> 16), byte(op.index >> 24))
	code := height << 1 | u32(is_coinbase)
	append(buf, byte(code), byte(code >> 8), byte(code >> 16), byte(code >> 24))
	a := u64(amount)
	for i in 0 ..< 8 {
		append(buf, byte(a >> (uint(i) * 8)))
	}
	n := u64(len(script))
	switch {
	case n < 0xfd:
		append(buf, byte(n))
	case n <= 0xffff:
		append(buf, 0xfd, byte(n), byte(n >> 8))
	case n <= 0xffff_ffff:
		append(buf, 0xfe, byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24))
	case:
		append(buf, 0xff)
		for i in 0 ..< 8 {
			append(buf, byte(n >> (uint(i) * 8)))
		}
	}
	append(buf, ..script)
	return buf[:]
}

// Core's CustomAppend. `block` is nil for genesis (its coinbase is not
// spendable and it is not in the block files of a synced datadir).
// `spent` is the block's undo list: every coin its non-coinbase inputs spent.
@(private = "file")
_coin_stats_append :: proc(
	ix: ^Coin_Stats_Index,
	params: ^consensus.Chain_Params,
	height: int,
	hash: Hash256,
	block: ^wire.Block,
	txids: []Hash256,
	spent: []Undo_Coin,
) -> bool {
	r := &ix.cur
	subsidy := consensus.get_block_subsidy(height, params)
	r.total_subsidy += subsidy

	if height > 0 {
		buf := make([dynamic]byte, 0, 256, context.temp_allocator)
		bip30 := _is_bip30_unspendable(hash, height)
		for &tx, i in block.txs {
			is_coinbase := i == 0
			if is_coinbase && bip30 {
				r.unspendables_bip30 += subsidy
				continue
			}
			for out, j in tx.outputs {
				if _is_unspendable(out.script_pubkey) {
					r.unspendables_scripts += out.value
					continue
				}
				op := wire.Outpoint{hash = txids[i], index = u32(j)}
				crypto.muhash_insert(&ix.mu, _coin_bytes(&buf, op, u32(height), is_coinbase, out.value, out.script_pubkey))
				if is_coinbase {
					r.coinbase += u128(out.value)
				} else {
					r.new_outputs_ex_coinbase += u128(out.value)
				}
				r.txouts += 1
				r.total_amount += out.value
				r.bogosize += _bogo_size(len(out.script_pubkey))
			}
		}
		for uc in spent {
			c := uc.coin
			crypto.muhash_remove(&ix.mu, _coin_bytes(&buf, uc.outpoint, c.height, c.is_coinbase, c.amount, c.script))
			r.prevout_spent += u128(c.amount)
			r.txouts -= 1
			r.total_amount -= c.amount
			r.bogosize -= _bogo_size(len(c.script))
		}
	} else {
		r.unspendables_genesis += subsidy
	}

	// Whatever of (spent + subsidy) did not reappear as an output or an
	// already-counted unspendable is block reward the miner left unclaimed.
	unspendable := r.unspendables_genesis + r.unspendables_bip30 + r.unspendables_scripts + r.unspendables_unclaimed
	unclaimed := (r.prevout_spent + u128(r.total_subsidy)) - (r.new_outputs_ex_coinbase + r.coinbase + u128(unspendable))
	r.unspendables_unclaimed += i64(u64(unclaimed))

	r.muhash = crypto.muhash_finalize(&ix.mu)
	numerator := crypto.num3072_to_bytes(&ix.mu.numerator)
	if err := storage.coin_stats_db_put(&ix.db, height, hash, r, numerator[:]); err != .None {
		log.errorf("coinstatsindex: failed to write block %d", height)
		return false
	}
	ix.best_hash = hash
	ix.best_height = height
	return true
}

// Core's CustomRemove + RevertBlock: take the best block back out.
@(private = "file")
_coin_stats_revert :: proc(
	ix: ^Coin_Stats_Index,
	block: ^wire.Block,
	height: int,
	hash: Hash256,
	prev_hash: Hash256,
	spent: []Undo_Coin,
) -> bool {
	prev: storage.Coin_Stats_Record
	if height > 0 {
		found: bool
		prev, found = storage.coin_stats_db_lookup(&ix.db, prev_hash, height - 1)
		if !found {
			log.errorf("coinstatsindex: no record for the parent of block %d", height)
			return false
		}
	}

	if height > 0 {
		buf := make([dynamic]byte, 0, 256, context.temp_allocator)
		bip30 := _is_bip30_unspendable(hash, height)
		for &tx, i in block.txs {
			is_coinbase := i == 0
			if is_coinbase && bip30 {
				continue
			}
			txid := wire.tx_id(&tx)
			for out, j in tx.outputs {
				if _is_unspendable(out.script_pubkey) {
					continue
				}
				op := wire.Outpoint{hash = txid, index = u32(j)}
				crypto.muhash_remove(&ix.mu, _coin_bytes(&buf, op, u32(height), is_coinbase, out.value, out.script_pubkey))
			}
		}
		for uc in spent {
			c := uc.coin
			crypto.muhash_insert(&ix.mu, _coin_bytes(&buf, uc.outpoint, c.height, c.is_coinbase, c.amount, c.script))
		}
	} else {
		crypto.muhash_init(&ix.mu)
	}

	got := crypto.muhash_finalize(&ix.mu)
	if height > 0 && got != prev.muhash {
		log.errorf("coinstatsindex: reverting block %d does not give its parent's MuHash — index is corrupt", height)
		return false
	}

	removed := ix.cur
	numerator := crypto.num3072_to_bytes(&ix.mu.numerator)
	if height > 0 {
		if err := storage.coin_stats_db_revert(&ix.db, hash, &removed, prev_hash, height - 1, numerator[:]); err != .None {
			log.errorf("coinstatsindex: failed to write the revert of block %d", height)
			return false
		}
		ix.cur = prev
		ix.best_hash = prev_hash
		ix.best_height = height - 1
	} else {
		if err := storage.coin_stats_db_reset(&ix.db); err != .None {
			return false
		}
		_coin_stats_reset_memory(ix)
	}
	return true
}

// connect_block hook.
_coin_stats_connect :: proc(cs: ^Chain_State, block: ^wire.Block, entry: ^Block_Index_Entry, txids: []Hash256, spent: []Undo_Coin) {
	ix := cs.coin_stats
	if !ix.synced {
		return
	}
	// Genesis is promoted without being connected (peers do not serve it):
	// index it when its first child arrives.
	if ix.best_height == -1 && entry.height == 1 {
		if !_coin_stats_append(ix, cs.params, 0, entry.prev_hash, nil, nil, nil) {
			ix.synced = false
			return
		}
	}
	in_order := entry.height == ix.best_height + 1 && (entry.height == 0 || ix.best_hash == entry.prev_hash)
	if !in_order {
		log.errorf("coinstatsindex: block %d does not follow the indexed tip (%d) — index stops until restart", entry.height, ix.best_height)
		ix.synced = false
		return
	}
	if !_coin_stats_append(ix, cs.params, entry.height, entry.hash, block, txids, spent) {
		ix.synced = false
	}
}

// disconnect_block hook.
_coin_stats_disconnect :: proc(cs: ^Chain_State, block: ^wire.Block, entry: ^Block_Index_Entry, spent: []Undo_Coin) {
	ix := cs.coin_stats
	if !ix.synced {
		return
	}
	if ix.best_hash != entry.hash || ix.best_height != entry.height {
		log.errorf("coinstatsindex: disconnected block %d is not the indexed tip (%d) — index stops until restart", entry.height, ix.best_height)
		ix.synced = false
		return
	}
	if !_coin_stats_revert(ix, block, entry.height, entry.hash, entry.prev_hash, spent) {
		ix.synced = false
	}
}

// Load the index and bring it to the active tip: rewind it off any block that
// is no longer on the active chain (a crash, or a reorg while the flag was
// off), then index forward from the block files. If the stored state cannot
// be trusted or rewound it is rebuilt from genesis. Returns false only when
// the block data needed is gone (pruned).
// NOTE: frees the temp allocator per block.
coin_stats_index_catchup :: proc(cs: ^Chain_State) -> bool {
	ix := cs.coin_stats
	ix.synced = false
	_, tip_height := chain_tip(cs)

	_coin_stats_reset_memory(ix)
	if best_hash, best_height, numerator, found := storage.coin_stats_db_state(&ix.db); found {
		rec, rec_ok := storage.coin_stats_db_lookup(&ix.db, best_hash, best_height)
		ix.mu.numerator = crypto.num3072_from_bytes(numerator[:])
		// The state and the record were written together; the MuHash is the check.
		if rec_ok && crypto.muhash_finalize(&ix.mu) == rec.muhash {
			ix.cur = rec
			ix.best_hash = best_hash
			ix.best_height = best_height
		} else {
			log.warn("coinstatsindex: stored state does not match its block record — rebuilding from genesis")
			_coin_stats_reset_memory(ix)
		}
	}

	// Rewind while the indexed tip is not on the active chain.
	rewound := false
	for ix.best_height >= 0 {
		on_chain := ix.best_height < len(cs.active_chain) && cs.active_chain[ix.best_height] == ix.best_hash
		if on_chain {
			break
		}
		if !rewound {
			log.infof("coinstatsindex: indexed tip %d is not on the active chain — rewinding", ix.best_height)
			rewound = true
		}
		ok := false
		if entry, found := cs.block_index.entries[ix.best_hash]; found && entry.height == ix.best_height && .Has_Data in entry.status {
			if block, rerr := _read_block_from_disk(cs, entry); rerr == .None {
				spent: []Undo_Coin
				undo_ok := true
				if len(block.txs) > 1 {
					undo, uerr := read_block_undo(&cs.undo_files, entry, context.temp_allocator)
					undo_ok = uerr == .None
					spent = undo.spent_coins
				}
				if undo_ok {
					ok = _coin_stats_revert(ix, &block, entry.height, entry.hash, entry.prev_hash, spent)
				}
			}
		}
		free_all(context.temp_allocator)
		if !ok {
			log.warnf("coinstatsindex: cannot rewind from height %d — rebuilding from genesis", ix.best_height)
			if storage.coin_stats_db_reset(&ix.db) != .None {
				return false
			}
			_coin_stats_reset_memory(ix)
		}
	}

	if rewound {
		log.infof("coinstatsindex: rewound to height %d", ix.best_height)
	}

	if len(cs.active_chain) == 0 {
		ix.synced = true // nothing connected yet; the connect hook starts at genesis
		return true
	}

	start := ix.best_height + 1
	if start <= tip_height {
		log.infof("coinstatsindex: indexing blocks %d..%d", start, tip_height)
	}
	for h in start ..= tip_height {
		hash := cs.active_chain[h]
		if h == 0 {
			if !_coin_stats_append(ix, cs.params, 0, hash, nil, nil, nil) {
				return false
			}
			continue
		}
		entry, found := cs.block_index.entries[hash]
		if !found || .Has_Data not_in entry.status {
			log.errorf("coinstatsindex: block %d is not on disk (pruned?) — cannot build the index", h)
			return false
		}
		block, rerr := _read_block_from_disk(cs, entry)
		if rerr != .None {
			log.errorf("coinstatsindex: failed to read block %d", h)
			return false
		}
		spent: []Undo_Coin
		if len(block.txs) > 1 {
			undo, uerr := read_block_undo(&cs.undo_files, entry, context.temp_allocator)
			if uerr != .None {
				log.errorf("coinstatsindex: undo data for block %d unavailable (%v) — cannot build the index", h, uerr)
				return false
			}
			spent = undo.spent_coins
		}
		txids := make([]Hash256, len(block.txs), context.temp_allocator)
		for i in 0 ..< len(block.txs) {
			txids[i] = wire.tx_id(&block.txs[i])
		}
		if !_coin_stats_append(ix, cs.params, h, hash, &block, txids, spent) {
			return false
		}
		if h % 10_000 == 0 {
			log.infof("coinstatsindex: %d / %d", h, tip_height)
			Boot_Height = h
			Boot_Target = tip_height
		}
		free_all(context.temp_allocator)
	}
	if start <= tip_height {
		log.infof("coinstatsindex: synced to height %d", tip_height)
	}
	ix.synced = true
	return true
}

// Is the index usable and at the chain tip?
coin_stats_index_synced :: proc(cs: ^Chain_State) -> bool {
	ix := cs.coin_stats
	if ix == nil || !ix.synced {
		return false
	}
	tip_hash, tip_height := chain_tip(cs)
	return ix.best_height == tip_height && ix.best_hash == tip_hash
}

// The cumulative statistics at one block (any block the index has seen).
coin_stats_index_lookup :: proc(cs: ^Chain_State, hash: Hash256, height: int) -> (rec: storage.Coin_Stats_Record, found: bool) {
	ix := cs.coin_stats
	if ix == nil || !ix.synced {
		return
	}
	return storage.coin_stats_db_lookup(&ix.db, hash, height)
}
