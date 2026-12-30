package chain

import "base:intrinsics"
import "core:log"
import "core:mem"
import "core:mem/virtual"
import "core:os"
import "core:sync"
import "core:thread"
import "core:time"
import "../consensus"
import "../drivechain"
import "../script"
import "../storage"
import "../wire"

Chain_State :: struct {
	block_index:    Block_Index,
	store:          storage.LDB_Store,
	index_db:       storage.Index_DB,
	block_db:       storage.Block_DB,
	utxo_db:        storage.UTXO_DB,
	coins:          Coins_Cache,
	active_chain:   [dynamic]Hash256,
	// Block staging buffer: downloaded-but-not-yet-connected blocks held in RAM
	// (serialized bytes, keyed by hash). connect_pending_blocks writes each to the
	// flat files at CONNECT time, in strict chain order, so blk*.dat is ordered for
	// Core-compatible readers (electrs blk-file mode). Bounded by the P2P download
	// window (~BLOCK_DOWNLOAD_WINDOW blocks ahead of the connected tip). NEVER
	// persisted: on crash, un-connected buffered blocks are simply re-downloaded
	// (Has_Data is only set once a block is actually on disk), so the recovery
	// invariant — every connected/persisted block has on-disk data — is unchanged.
	block_buffer:       map[Hash256][]byte,
	block_buffer_bytes: int,
	undo_files:     storage.Flat_File_Manager,
	params:         ^consensus.Chain_Params,
	// Per-input verification arena (growing, serial path). BIP342 tapscripts have
	// no script size cap, so a fixed arena can be exhausted by a single input
	// (mainnet 899747: 3.95MB single-input tx) — silent alloc failures then panic.
	verify_arena:   virtual.Arena,
	pending_arena:  virtual.Arena, // per-block scratch of connect_pending_blocks (lazily created)
	pending_arena_ready: bool,
	verify_alloc:   mem.Allocator,
	// Parallel script verification
	verify_pool:    thread.Pool,
	verify_wg:      sync.Wait_Group,
	script_threads: int, // >= 2 = parallel (pool active), < 2 = serial (no pool)
	prevout_fetch_threads: int, // >= 2 = parallel UTXO prefetch (I/O), independent of script_threads
	// Growing-arena pool for parallel workers (avoids alloc/free per check)
	arena_pool_arenas: []virtual.Arena, // one growing arena per worker thread
	arena_pool_stack:  [dynamic]int,    // indices of available arenas (protected by mutex)
	arena_pool_mu:     sync.Mutex,
	// BIP 158 compact block filter index (nil when disabled)
	filter_db: ^storage.Filter_DB,
	filter_index_synced: bool, // filter index is contiguous from genesis to the tip — safe to serve (BIP157)
	// Transaction index (--txindex; nil when disabled, prune-incompatible)
	tx_index: ^storage.Tx_Index_DB,
	coin_stats: ^Coin_Stats_Index, // --coinstatsindex (nil = off)
	// Address (scripthash) index (--index-addresses; nil when disabled, prune-incompatible)
	addr_index: ^storage.Addr_Index_DB,
	// Esplora REST server status (set once at startup by main; read by the status
	// tick for the GUI/TUI wallet-backend panel). esplora_requests is an atomic
	// counter the Esplora server bumps per request.
	esplora_enabled:  bool,
	esplora_addr:     string, // "ip:port" (heap-owned, read-only after startup)
	esplora_requests: int,    // atomic
	// Performance profiling counters (cumulative, logged every 1000 blocks)
	prof: Block_Profile,
	// Pruning: target bytes for blk+rev files (0 = keep everything);
	// prune_height = lowest height whose block data is still on disk;
	// last_flush_height = durable UTXO state (never prune above it).
	prune_target:      int,
	prune_height:      int,
	last_flush_height: int,
	last_halt_log_height: int, // rate-limits the validation-halt error log
	halt_height: int,         // 0 = healthy; else validation is stuck at this height
	halt_error:  Chain_Error, // why
	recovery_failed: bool, // crash recovery could not reconcile — refuse to run
	abandon_on_destroy: bool, // TESTS ONLY: chain_state_destroy skips the final flush, like a killed process
	// BIP300/301 drivechain (off = zero-cost, no state touched)
	// Optional observer of every block connected to / disconnected from the
	// active chain (ZMQ `sequence`). Called with the node lock held, after the
	// chain has changed; must not call back into the chain.
	// `block` is the block itself (valid only for the duration of the call).
	block_event:      proc(user: rawptr, hash: Hash256, block: ^wire.Block, connected: bool),
	block_event_user: rawptr,
	dc_mode:  drivechain.Mode,
	dc_params: drivechain.Params,
	dc_state: drivechain.State,
}

Block_Profile :: struct {
	blocks:      int,          // blocks since last log
	t_read:      time.Duration, // disk read + deserialize
	t_prefetch:  time.Duration, // UTXO prefetch (parallel LevelDB reads)
	t_txid:      time.Duration, // txid computation
	t_utxo:      time.Duration, // Phase 1: UTXO lookups + spends + adds
	t_scripts:   time.Duration, // Phase 2: script verification
	t_undo:      time.Duration, // undo data write
	t_index:     time.Duration, // index update + chain append
	t_total:     time.Duration, // total connect_block time
}

// Initialize chain state. Caller allocates Chain_State and passes pointer.
// script_threads: 0 or 1 = serial verification, >= 2 = parallel with N worker threads.
// Live startup stage for loading screens. cstring of static literals only —
// a single aligned pointer store/load is atomic on our targets, so the GUI
// thread reads it lock-free while init runs.
Boot_Stage: cstring = ""

// Recovery rollback progress for loading screens (plain ints — single
// writer, torn reads impossible on aligned word stores).
Boot_Rollback_Done: int
Boot_Rollback_Total: int

// Current block height the boot phase is working at (rollback cursor or
// pending-connect tip), and the target frontier it is climbing toward. Read
// lock-free by the GUI/TUI and the warmup getnodestatus RPC to show a real
// progress bar during a long recovery. Single writer (the node thread during
// init), aligned int stores — same torn-read-free rationale as above.
Boot_Height: int
Boot_Target: int

// Set true when the FINAL UTXO flush in chain_state_destroy fails (LevelDB
// corruption, disk full, EIO). The on-disk UTXO set is then behind the chain
// tip and the next startup runs crash recovery to reconcile — so the shutdown
// was NOT clean, and main.odin reports it as such instead of "Shutdown complete."
// Data stays safe: the flush writes the tip marker LAST, so a failed flush never
// advances meta_tip past unwritten data (recovery rolls back to the old tip).
Shutdown_Flush_Failed: bool

// Set (atomically) when the node has been asked to stop: by SIGINT/SIGTERM,
// the `stop` RPC or the dashboard window. It is the ONLY thing a signal
// handler touches. The P2P tick and main's wait loop act on it; the startup
// drain below checks it so a stop requested during a long boot is honoured.
Shutdown_Requested: bool

request_shutdown :: proc "contextless" () {
	intrinsics.atomic_store(&Shutdown_Requested, true)
}

shutdown_requested :: proc "contextless" () -> bool {
	return intrinsics.atomic_load(&Shutdown_Requested)
}

// Coins-cache budget ceiling during startup recovery (undo rollback AND the
// pending-block reconnect drain). Both walk thousands of blocks cold and would
// otherwise grow the cache to the full (possibly huge) --dbcache before the
// budget-flush fires — on a box whose RAM is smaller than --dbcache that spills
// into swap and thrashes indefinitely (24 GiB dbcache on a 31 GiB box wedged the
// startup drain for 20+ min, 2026-07-16). Capping forces periodic flush+evict so
// recovery memory stays bounded regardless of --dbcache. min() so a smaller
// configured budget is left untouched. Restored to --dbcache once recovery ends.
RECOVERY_COINS_BUDGET_CAP :: 2 * 1024 * 1024 * 1024 // 2 GiB

chain_state_init :: proc(cs: ^Chain_State, data_dir: string, params: ^consensus.Chain_Params, db_cache_mb: int = 450, script_threads: int = 0, prune_target: int = 0, dc_mode: drivechain.Mode = .Off, prevout_fetch_threads: int = 0) -> Chain_Error {
	cs.params = params
	cs.prune_target = prune_target
	cs.dc_mode = dc_mode
	cs.dc_params = dc_params_for(params)

	// Ensure data_dir exists
	os.make_directory(data_dir)

	// Open shared LevelDB store (chainstate + block index)
	Boot_Stage = "Opening databases (replaying write-ahead log if needed)"
	store, store_err := storage.ldb_open(data_dir, db_cache_mb)
	if store_err != .None {
		return .Storage_Error
	}
	cs.store = store

	// Init Index DB (backed by LevelDB)
	idx_db, idx_err := storage.index_db_init(&cs.store)
	if idx_err != .None {
		storage.ldb_close(&cs.store)
		return .Storage_Error
	}
	cs.index_db = idx_db

	// Open block DB (flat files — unchanged)
	blk_db, blk_err := storage.block_db_open(data_dir, params.network_magic)
	if blk_err != .None {
		storage.index_db_close(&cs.index_db)
		storage.ldb_close(&cs.store)
		return .Storage_Error
	}
	cs.block_db = blk_db

	// Init UTXO DB (backed by LevelDB)
	cs.utxo_db = storage.utxo_db_init(&cs.store)

	// Initialize coins cache with budget from LevelDB store's cache split
	cs.coins = coins_cache_init(&cs.utxo_db, cs.store.coins_cache_budget)

	// Open undo flat files
	undo_files, undo_err := storage.flat_file_open(data_dir, "rev")
	if undo_err != .None {
		storage.index_db_close(&cs.index_db)
		storage.block_db_close(&cs.block_db)
		storage.ldb_close(&cs.store)
		return .Storage_Error
	}
	cs.undo_files = undo_files
	// Every UTXO flush fsyncs these before it writes a tip marker.
	cs.coins.sync_files = {&cs.block_db.files, &cs.undo_files}

	// Staging buffer for downloaded-but-not-yet-connected blocks (see field docs).
	cs.block_buffer = make(map[Hash256][]byte)

	// Build in-memory block index — pre-allocate maps to avoid rehashing.
	cs.block_index = block_index_init(capacity = len(cs.index_db.records) * 2)
	Boot_Stage = "Building block index"
	log.infof("Building block index (%d records)...", len(cs.index_db.records))
	block_index_load(&cs.block_index, &cs.index_db)
	log.infof("Block index loaded: %d entries, best header height %d",
		len(cs.block_index.entries),
		cs.block_index.best_header != nil ? cs.block_index.best_header.height : 0)

	// Free the redundant in-memory records map — all data is now in block_index.entries.
	storage.index_db_clear_records(&cs.index_db)

	// Seed genesis block header if not already in index
	if cs.block_index.genesis == nil {
		genesis_hdr := params.genesis_header
		entry := block_index_add(&cs.block_index, &genesis_hdr, 0, {.Valid_Header})
		rec := block_index_to_record(entry)
		storage.index_db_put(&cs.index_db, rec)
	}

	// Rebuild active chain from genesis to tip
	cs.active_chain = make([dynamic]Hash256, 0, 1024)

	// Crash recovery: read meta tip and truncate active chain if needed
	Boot_Stage = "Rebuilding active chain"
	_recover_from_meta(cs)
	if cs.recovery_failed {
		return .Storage_Error
	}

	_rebuild_active_chain(cs)
	log.infof("Active chain rebuilt: %d blocks", len(cs.active_chain))

	// The recovered tip IS the durable flush point (pending blocks connected
	// below are beyond it and must not be pruned until the next flush).
	{
		_, flushed_h := chain_tip(cs)
		cs.last_flush_height = flushed_h
	}

	// Compute cumulative chain_tx for the active chain
	_compute_chain_tx(cs)

	// Load drivechain state (must precede connect_pending_blocks, which
	// re-applies blocks above the flush point through connect_block).
	Boot_Stage = "Loading drivechain state"
	_dc_load(cs)

	// Rolling UTXO stats: the persisted counters are atomic with the meta
	// tip (same batch), so after recovery they match the rebuilt chain and
	// the pending-block replay advances them through the normal cache hooks.
	// Fresh datadirs track from genesis; legacy datadirs (no key, non-empty
	// chain) keep the slow-scan gettxoutsetinfo until a resync.
	{
		key := transmute([]byte)string(UTXO_STATS_KEY)
		blob, found := storage.ldb_get(cs.store.chainstate_db, cs.store.read_opts, key, context.temp_allocator)
		_, stats_tip := chain_tip(cs)
		if found && len(blob) >= 16 {
			c, a := u64(0), u64(0)
			for i in 0 ..< 8 {
				c |= u64(blob[i]) << uint(i * 8)
				a |= u64(blob[8 + i]) << uint(i * 8)
			}
			cs.coins.stat_count = transmute(i64)c
			cs.coins.stat_amount = transmute(i64)a
			cs.coins.stats_valid = true
			log.infof("UTXO stats loaded: %d coins, %d sat", cs.coins.stat_count, cs.coins.stat_amount)
		} else if stats_tip < 0 {
			cs.coins.stats_valid = true // fresh datadir — tracked from genesis
		} else {
			log.info("UTXO stats: not tracked for this datadir (predates rolling stats); gettxoutsetinfo will scan — resync to enable instant stats")
		}
	}

	// Persistent per-input verification arena (growing; starts at 8 MB, grows for
	// oversized tapscripts, overflow blocks released on each free_all)
	if verr := virtual.arena_init_growing(&cs.verify_arena, 8 * 1024 * 1024); verr != nil {
		return .Storage_Error
	}
	cs.verify_alloc = virtual.arena_allocator(&cs.verify_arena)

	// Initialize the shared worker pool. It backs BOTH parallel script
	// verification (script_threads) and parallel UTXO prefetch
	// (prevout_fetch_threads) — the latter is I/O-bound and independent, so
	// the pool is sized to whichever wants more workers. This lets prefetch
	// run even when script verification is serial (e.g. --par=1 or assumevalid).
	cs.script_threads = script_threads
	cs.prevout_fetch_threads = prevout_fetch_threads
	pool_size := max(script_threads, prevout_fetch_threads)
	if pool_size >= 2 {
		thread.pool_init(&cs.verify_pool, context.allocator, pool_size)
		thread.pool_start(&cs.verify_pool)
	}

	// One growing arena per POOL thread. Every pool task (script check, prevout
	// prefetch, address-index build) acquires one, so the arena count must
	// follow the pool size, not script_threads: with --par=1 (or any 2-3 core
	// box, where auto-par resolves to 1) the pool still ran prefetch workers
	// but NO arenas existed, and each worker spun forever in
	// _arena_pool_acquire — the node hung at 100% CPU on the first block with
	// uncached inputs. With arenas == threads, acquire can never starve.
	if pool_size >= 2 {
		cs.arena_pool_arenas = make([]virtual.Arena, pool_size)
		cs.arena_pool_stack = make([dynamic]int, 0, pool_size)
		for i in 0 ..< pool_size {
			if verr := virtual.arena_init_growing(&cs.arena_pool_arenas[i], 8 * 1024 * 1024); verr != nil {
				return .Storage_Error
			}
			append(&cs.arena_pool_stack, i)
		}
	}

	// Connect any stored-but-not-connected blocks from a previous session. Drain
	// the WHOLE on-disk backlog here, looping past connect_pending_blocks' 256/call
	// batch cap. After crash recovery there can be thousands of blocks that were
	// connected before the crash but rolled back to the flush point — they still
	// have data on disk. If we only connected one batch, the tip would sit far below
	// the on-disk frontier: the sync won't re-download those blocks (they have data)
	// and the download window won't request anything past tip+WINDOW, so nothing
	// would re-trigger connect and the node would wedge below its own on-disk tip.
	Boot_Stage = "Connecting pending blocks"
	log.infof("Connecting pending blocks (if any)...")

	// Find the on-disk frontier the drain is climbing toward, so the log line
	// and the remote dashboard can show a real "H / target (pct%)" bar instead
	// of a bare height. Cheap forward pointer-chase over the by_prev index from
	// the current tip while the next block has data (on disk or staged in RAM).
	start_tip_hash, start_tip_height := chain_tip(cs)
	Boot_Height = start_tip_height
	{
		frontier := start_tip_height
		h := start_tip_hash
		for {
			nxt := block_index_next(&cs.block_index, h, frontier)
			if nxt == nil || !(.Has_Data in nxt.status || nxt.buffered) {
				break
			}
			frontier = nxt.height
			h = nxt.hash
		}
		Boot_Target = frontier
	}

	// Bound the coins cache during the reconnect. After a crash-recovery rollback
	// there can be thousands of on-disk blocks to re-connect here; at the full
	// --dbcache that cold reconnect grows the cache past physical RAM and thrashes
	// into swap (2026-07-16). Cap it so flush+evict fires periodically. Restored
	// via defer (runs at function exit — the only work after the drain is pruning,
	// which doesn't grow the cache) so a future early return inside the loop can't
	// leave normal operation pinned at the cap. See RECOVERY_COINS_BUDGET_CAP.
	saved_drain_budget := cs.coins.budget
	cs.coins.budget = min(cs.coins.budget, RECOVERY_COINS_BUDGET_CAP)
	defer cs.coins.budget = saved_drain_budget

	pending_connected := 0
	last_logged := start_tip_height
	for {
		if shutdown_requested() {
			log.info("Shutdown requested: leaving the remaining pending blocks for the next start")
			break
		}
		n, cerr := connect_pending_blocks(cs)
		pending_connected += n
		tip_hash, tip_height := chain_tip(cs)
		Boot_Height = tip_height

		// Flush+evict when over the (capped) budget. CRITICAL: connect_block does
		// NOT auto-flush — normal IBD flushes from the P2P sync loop, which is not
		// running yet during this startup drain. Without this the coins cache grows
		// UNBOUNDED across a large post-recovery reconnect and the process is
		// OOM-killed (2026-07-18: 25.8 GB on a 31 GB box). The 2 GiB budget cap
		// above is inert on its own — nothing enforced it here — this is what makes
		// it real. Synchronous flush (single-threaded, pre-P2P); it also advances
		// the durable tip, shortening any recovery if we crash mid-drain. The check
		// runs once per <=256-block batch, so peak overshoot is one batch (~hundreds
		// of MB), not gigabytes.
		if coins_cache_should_flush(&cs.coins) {
			dc_blob := dc_flush_blob(cs, context.temp_allocator)
			if ferr := coins_cache_flush(&cs.coins, tip_hash, tip_height, dc_blob); ferr != .None {
				log.errorf("Pending-block drain: flush failed at height %d (%v) — stopping drain; the next start resumes it", tip_height, ferr)
				break
			}
			cs.last_flush_height = tip_height
		}

		// Progress every ~2000 blocks — the drain can be tens of thousands of
		// blocks after a crash-recovery rollback and is otherwise silent between
		// the 1000-block PROFILE lines (no target/percentage there).
		if Boot_Target > start_tip_height && tip_height-last_logged >= 2000 {
			last_logged = tip_height
			pct := f64(tip_height-start_tip_height) / f64(Boot_Target-start_tip_height) * 100.0
			log.infof("Connecting pending blocks: %d / %d (%.1f%%)", tip_height, Boot_Target, pct)
		}
		if n == 0 || cerr != .None {
			break
		}
	}
	if pending_connected > 0 {
		_, tip_height := chain_tip(cs)
		log.infof("Connected %d pending blocks on startup (tip now at height %d)", pending_connected, tip_height)
	}

	// Reclaim disk from any files that became prunable before the last shutdown.
	Boot_Stage = "Pruning old block files"
	prune_block_files(cs, cs.last_flush_height)

	Boot_Stage = ""
	return .None
}

// Destroy chain state, flushing everything to disk.
chain_state_destroy :: proc(cs: ^Chain_State) {
	// Shut down the shared worker pool before flushing (exists if either
	// script verification or prevout prefetch requested >= 2 workers).
	if max(cs.script_threads, cs.prevout_fetch_threads) >= 2 {
		thread.pool_join(&cs.verify_pool)
		thread.pool_destroy(&cs.verify_pool)
	}
	// Worker arenas exist whenever the pool does.
	if len(cs.arena_pool_arenas) > 0 {
		for &arena in cs.arena_pool_arenas {
			virtual.arena_destroy(&arena)
		}
		delete(cs.arena_pool_arenas)
		delete(cs.arena_pool_stack)
	}

	// Drop staged (un-connected) blocks — they were never persisted and are
	// re-downloaded on next start.
	for _, raw in cs.block_buffer {
		delete(raw)
	}
	delete(cs.block_buffer)

	tip_hash, tip_height := chain_tip(cs)
	dc_blob := dc_flush_blob(cs, context.temp_allocator)
	// Final flush. DON'T swallow the error: a failed final flush leaves the
	// on-disk UTXO set behind the tip, and reporting "Shutdown complete." anyway
	// hides that the next start must run crash recovery (the 2026-07-16 incident —
	// a LevelDB torn-SST failed this flush, yet shutdown looked clean). Retry once:
	// the flush is idempotent (absolute-value puts, tip marker written LAST), so a
	// transient failure (disk full, EIO) may clear and save an unnecessary
	// recovery; a hard failure (corruption) fails again and we flag it loudly.
	ferr: Chain_Error
	if !cs.abandon_on_destroy { // tests only: behave like a killed process
		ferr = coins_cache_flush(&cs.coins, tip_hash, tip_height, dc_blob)
		if ferr != .None {
			log.errorf("Final UTXO flush failed at height %d (%v) — retrying once...", tip_height, ferr)
			ferr = coins_cache_flush(&cs.coins, tip_hash, tip_height, dc_blob)
		}
	}
	if ferr != .None {
		Shutdown_Flush_Failed = true
		log.errorf("Final UTXO flush FAILED (%v). The on-disk UTXO set is behind the chain tip (height %d); this is NOT a clean shutdown. Data is intact (the tip marker was not advanced past unwritten data) — the next startup will run crash recovery to reconcile. If this repeats, check disk health (LevelDB corruption / I/O errors).", ferr, tip_height)
	}
	coins_cache_destroy(&cs.coins)
	drivechain.state_destroy(&cs.dc_state)
	// LevelDB close can trigger compaction after a large flush — log so a slow
	// shutdown here doesn't look like a hang.
	Boot_Stage = "Closing databases"
	log.info("Closing databases...")
	if cs.filter_db != nil {
		storage.filter_db_close(cs.filter_db)
		free(cs.filter_db)
		cs.filter_db = nil
	}
	if cs.coin_stats != nil {
		coin_stats_index_close(cs.coin_stats)
		cs.coin_stats = nil
	}
	if cs.tx_index != nil {
		storage.tx_index_db_close(cs.tx_index)
		free(cs.tx_index)
		cs.tx_index = nil
	}
	if cs.addr_index != nil {
		storage.addr_index_db_close(cs.addr_index)
		free(cs.addr_index)
		cs.addr_index = nil
	}
	storage.utxo_db_close(&cs.utxo_db)
	storage.block_db_close(&cs.block_db)
	storage.index_db_close(&cs.index_db)
	storage.ldb_close(&cs.store)
	storage.flat_file_close(&cs.undo_files)
	block_index_destroy(&cs.block_index)
	delete(cs.active_chain)
	virtual.arena_destroy(&cs.verify_arena)
	if cs.pending_arena_ready {
		virtual.arena_destroy(&cs.pending_arena)
		cs.pending_arena_ready = false
	}
}

// Get current tip hash and height.
chain_tip_hash :: proc(cs: ^Chain_State) -> Hash256 {
	h, _ := chain_tip(cs)
	return h
}

chain_tip :: proc(cs: ^Chain_State) -> (Hash256, int) {
	if len(cs.active_chain) == 0 {
		return HASH_ZERO, -1
	}
	tip_hash := cs.active_chain[len(cs.active_chain) - 1]
	return tip_hash, len(cs.active_chain) - 1
}

// Get current chain height.
chain_height :: proc(cs: ^Chain_State) -> int {
	return len(cs.active_chain) - 1
}

// Get the best header height (may be ahead of validated blocks during sync).
chain_header_height :: proc(cs: ^Chain_State) -> int {
	if cs.block_index.best_header != nil {
		return cs.block_index.best_header.height
	}
	return chain_height(cs)
}

// Connect a block to the active chain tip.
connect_block :: proc(cs: ^Chain_State, block: ^wire.Block, entry: ^Block_Index_Entry, precomputed_txids: []Hash256 = nil) -> Chain_Error {
	height := entry.height
	t_start := time.tick_now()

	// A block marked invalid (failed validation earlier, or invalidateblock)
	// never joins the active chain, whichever path asks.
	if .Failed in entry.status {
		log.warnf("Refusing to connect block %d: it is marked invalid", height)
		return .Consensus_Error
	}

	// A block connects only on top of the current tip. Every caller is meant
	// to guarantee that; applying a block anywhere else would spend and create
	// coins against the wrong UTXO set.
	if height != len(cs.active_chain) || (height > 0 && entry.prev_hash != cs.active_chain[height - 1]) {
		log.warnf("Refusing to connect block %d: it does not extend the active tip (%d)", height, len(cs.active_chain) - 1)
		return .Invalid_Prev_Block
	}

	// Use pre-computed txids (from raw-byte hashing during deserialization) when available.
	// Otherwise, compute by re-serializing each tx (slower fallback for accept_block path).
	txids: []Hash256
	if len(precomputed_txids) > 0 && len(precomputed_txids) == len(block.txs) {
		txids = precomputed_txids
	} else {
		computed := make([]Hash256, len(block.txs), context.temp_allocator)
		for i in 0 ..< len(block.txs) {
			tx := block.txs[i]
			computed[i] = wire.tx_id(&tx)
		}
		txids = computed
	}

	// 1. Context-free validation (pass txids to avoid recomputing for Merkle root)
	block_val := block^
	cerr := consensus.check_block(&block_val, height, cs.params, txids)
	if cerr != .None {
		log.errorf("check_block failed at height %d: %v", height, cerr)
		return .Consensus_Error
	}
	// 1b. BIP34: coinbase must commit to the block height.
	// (Genesis is exempt: it is never contextually checked and predates BIP34.)
	if height > 0 && height >= cs.params.bip34_height {
		coinbase := block.txs[0]
		if !consensus.check_coinbase_height(&coinbase, height) {
			log.errorf("Block %d: coinbase scriptSig does not start with the height (BIP34)", height)
			return .Bad_Coinbase_Height
		}
	}
	t_txid := time.tick_now()

	// 2. Check duplicate txids within block
	{
		seen := make(map[Hash256]bool, len(block.txs), context.temp_allocator)
		for i in 0 ..< len(block.txs) {
			if txids[i] in seen {
				return .Duplicate_Tx
			}
			seen[txids[i]] = true
		}
	}

	// 3. BIP30: Check no unspent UTXOs with same txids. After BIP34 activation,
	// duplicate txids are impossible (coinbase includes height), so skip the check.
	// Exception: blocks 91842 and 91880 on mainnet contain known duplicate coinbase
	// txids (duplicating blocks 91722 and 91812). Bitcoin Core exempts these two blocks.
	enforce_bip30 := height < cs.params.bip34_height && height != 91842 && height != 91880
	if enforce_bip30 {
		for i in 0 ..< len(block.txs) {
			tx := block.txs[i]
			for j in 0 ..< len(tx.outputs) {
				op := wire.Outpoint{hash = txids[i], index = u32(j)}
				if coins_cache_has(&cs.coins, op) {
					return .Bip30_Violation
				}
			}
		}
	}

	// 3b. BIP 113: Check transaction finality using MTP after csv_height.
	parent_entry: ^Block_Index_Entry
	mtp_current: u32
	if height > 0 {
		parent_entry = cs.block_index.entries[entry.prev_hash]
	}
	{
		block_time: u32
		if height >= cs.params.csv_height && parent_entry != nil {
			mtp_current = get_median_time_past(parent_entry)
			block_time = mtp_current
		} else {
			block_time = block.header.timestamp
		}
		for tx_idx in 0 ..< len(block.txs) {
			tx := block.txs[tx_idx]
			if !consensus.is_tx_final(&tx, height, block_time, cs.params.ecash_rules) {
				return .Non_Final_Tx
			}
		}
	}

	// 4. Two-phase block validation:
	//    Phase 1: Process UTXO updates sequentially (spend inputs, add outputs, collect fees).
	//             Collect script checks for deferred verification.
	//    Phase 2: Verify all script checks (parallel or serial).
	//    On failure, all UTXO changes are rolled back atomically.
	total_fees: i64 = 0
	script_flags := consensus.get_script_flags(height, cs.params)
	skip_scripts := cs.params.assumevalid_height > 0 && height <= cs.params.assumevalid_height

	// Block sigop cost: the legacy part from the block's own scripts, plus the
	// P2SH and witness parts added per transaction below (they need the spent
	// outputs). Enforced regardless of assumevalid, like Core.
	block_sigop_cost := consensus.count_block_sigops(block) * consensus.WITNESS_SCALE_FACTOR
	sigops_p2sh := .P2SH in script_flags
	sigops_witness := .Witness in script_flags

	undo_coins := make([dynamic]Undo_Coin, 0, 64, context.temp_allocator)
	applied_tx_indices := make([dynamic]int, 0, len(block.txs), context.temp_allocator)

	// Collect spent scriptPubKeys for BIP158 filter building.
	all_spent_scripts: [dynamic][]byte
	if cs.filter_db != nil {
		all_spent_scripts = make([dynamic][]byte, 0, 64, context.temp_allocator)
	}

	// Script check batch: pre-allocate capacity to avoid reallocation (keeps pointers stable).
	batch: Script_Check_Batch
	if !skip_scripts {
		batch.checks = make([dynamic]Script_Check, 0, 256, context.temp_allocator)
		batch.caches = make([dynamic]script.Sighash_Cache, 0, len(block.txs), context.temp_allocator)
	}

	// --- Phase 1: UTXO processing + check collection ---
	// Single pass: look up, validate, spend, collect script checks, add outputs.
	// Merges the separate get+spend into one operation to avoid double map lookups.
	for tx_idx in 0 ..< len(block.txs) {
		tx := block.txs[tx_idx]

		if consensus.is_coinbase_tx(&tx) {
			continue
		}

		// 4a. Look up + spend inputs in a single pass
		spent_outputs := make([]wire.Tx_Out, len(tx.inputs), context.temp_allocator)
		input_heights := make([]int, len(tx.inputs), context.temp_allocator)
		input_sum: i64 = 0

		for in_idx in 0 ..< len(tx.inputs) {
			prev_out := tx.inputs[in_idx].previous_output

			// coins_cache_spend does the lookup+spend atomically.
			// The returned coin's script is cloned to temp_allocator.
			spent_coin, ok := coins_cache_spend(&cs.coins, prev_out)
			if !ok {
				_rollback_applied_txs(cs, block, txids, applied_tx_indices[:], undo_coins[:])
				return .Inputs_Unavailable
			}

			if spent_coin.is_coinbase {
				if height - int(spent_coin.height) < consensus.coinbase_maturity(cs.params, int(spent_coin.height)) {
					// Restore the spent coin before rolling back
					coins_cache_restore(&cs.coins, prev_out, spent_coin)
					_rollback_applied_txs(cs, block, txids, applied_tx_indices[:], undo_coins[:])
					return .Coinbase_Not_Mature
				}
			}

			input_heights[in_idx] = int(spent_coin.height)

			// Script is already on temp_allocator from coins_cache_spend
			spent_outputs[in_idx] = wire.Tx_Out {
				value         = spent_coin.amount,
				script_pubkey = spent_coin.script,
			}
			input_sum += spent_coin.amount

			// Collect undo coins immediately
			append(&undo_coins, Undo_Coin{outpoint = prev_out, coin = spent_coin})

			// "bad-txns-inputvalues-outofrange": each spent value and the
			// running sum must stay within MoneyRange (also keeps the i64 sum
			// from ever overflowing).
			if spent_coin.amount < 0 || spent_coin.amount > consensus.MAX_MONEY || input_sum > consensus.MAX_MONEY {
				_rollback_applied_txs(cs, block, txids, applied_tx_indices[:], undo_coins[:])
				return .Bad_Txns_Input_Value
			}

			// Collect for BIP158 filter.
			if cs.filter_db != nil {
				append(&all_spent_scripts, spent_coin.script)
			}
		}

		// "bad-blk-sigops": P2SH + witness sigop cost of this tx's inputs.
		block_sigop_cost += consensus.tx_input_sigop_cost(&block.txs[tx_idx], spent_outputs, sigops_p2sh, sigops_witness)
		if block_sigop_cost > consensus.MAX_BLOCK_SIGOPS_COST {
			_rollback_applied_txs(cs, block, txids, applied_tx_indices[:], undo_coins[:])
			return .Bad_Block_Sigops
		}

		// 4a2. BIP 68: Check relative lock-time (sequence locks)
		if height >= cs.params.csv_height {
			if !check_sequence_locks(cs, &tx, height, input_heights, mtp_current) {
				_rollback_applied_txs(cs, block, txids, applied_tx_indices[:], undo_coins[:])
				return .Non_Final_Tx
			}
		}

		// 4b. Collect script checks (skipped under assumevalid, and for the
		// eCash repurpose set, whose scripts that chain does not check).
		if !skip_scripts && !consensus.is_ecash_repurpose_tx(cs.params, txids[tx_idx]) {
			cache_idx := len(batch.caches)
			append(&batch.caches, script.Sighash_Cache{})
			script.sighash_cache_precompute(&batch.caches[cache_idx], &block.txs[tx_idx], spent_outputs)

			for in_idx in 0 ..< len(tx.inputs) {
				witness: [][]byte
				if len(tx.witness) > in_idx {
					witness = tx.witness[in_idx]
				}
				append(&batch.checks, Script_Check{
					tx            = &block.txs[tx_idx],
					input_idx     = in_idx,
					amount        = spent_outputs[in_idx].value,
					flags         = script_flags,
					spent_outputs = spent_outputs,
					sighash_cache = &batch.caches[cache_idx],
					script_sig    = tx.inputs[in_idx].script_sig,
					script_pubkey = spent_outputs[in_idx].script_pubkey,
					witness       = witness,
					tx_idx        = tx_idx,
					height        = height,
				})
			}
		}

		// 4c. Fees
		output_sum: i64 = 0
		for out_idx in 0 ..< len(tx.outputs) {
			output_sum += tx.outputs[out_idx].value
		}
		// Core Consensus::CheckTxInputs "bad-txns-in-belowout": EVERY tx must
		// cover its own outputs. Summing (in - out) across the block without
		// this let one tx create coins from nothing as long as another tx's
		// fee, or an under-claiming coinbase, absorbed the difference.
		if input_sum < output_sum {
			log.errorf("Block %d tx %d: inputs %d < outputs %d", height, tx_idx, input_sum, output_sum)
			_rollback_applied_txs(cs, block, txids, applied_tx_indices[:], undo_coins[:])
			return .Bad_Txns_In_Below_Out
		}
		tx_fee := input_sum - output_sum
		total_fees += tx_fee
		// "bad-txns-fee-outofrange" / "bad-txns-accumulated-fee-outofrange"
		if tx_fee > consensus.MAX_MONEY || total_fees > consensus.MAX_MONEY {
			_rollback_applied_txs(cs, block, txids, applied_tx_indices[:], undo_coins[:])
			return .Bad_Txns_Input_Value
		}

		// 4d. Add outputs (available for later txs in same block)
		for out_idx in 0 ..< len(tx.outputs) {
			if _is_unspendable(tx.outputs[out_idx].script_pubkey) {
				continue
			}
			op := wire.Outpoint{hash = txids[tx_idx], index = u32(out_idx)}
			coin := storage.UTXO_Coin {
				height      = u32(height),
				is_coinbase = false,
				amount      = tx.outputs[out_idx].value,
				script      = tx.outputs[out_idx].script_pubkey,
			}
			coins_cache_add(&cs.coins, op, coin)
		}

		append(&applied_tx_indices, tx_idx)
	}

	t_utxo := time.tick_now()

	// --- Phase 2: Script verification (all checks at once) ---
	if !skip_scripts && len(batch.checks) > 0 {
		serr: script.Script_Error
		if cs.script_threads >= 2 && len(batch.checks) >= PARALLEL_THRESHOLD {
			serr = verify_checks_parallel(cs, &cs.verify_pool, &cs.verify_wg, batch.checks[:], height)
		} else {
			serr = verify_checks_serial(cs, batch.checks[:], height)
		}
		if serr != .None {
			_rollback_applied_txs(cs, block, txids, applied_tx_indices[:], undo_coins[:])
			return .Bad_Script
		}
	}

	t_scripts := time.tick_now()

	// From here on, order matters for atomicity: every step that can FAIL runs
	// before the first step that cannot be undone by _rollback_applied_txs, and
	// every failure rolls the UTXO changes back. (Previously a coinbase that
	// over-claimed, or a failed undo write — disk full — returned with the
	// whole block's spends and adds still in the coins cache under the OLD tip;
	// the next flush then persisted a UTXO set matching no block.)

	// 5. Verify coinbase value <= subsidy + total_fees
	{
		coinbase := block.txs[0]
		coinbase_value: i64 = 0
		for i in 0 ..< len(coinbase.outputs) {
			coinbase_value += coinbase.outputs[i].value
		}
		max_coinbase := consensus.get_block_subsidy(height, cs.params) + total_fees
		if coinbase_value > max_coinbase {
			_rollback_applied_txs(cs, block, txids, applied_tx_indices[:], undo_coins[:])
			return .Bad_Coinbase_Value
		}
	}

	// 6. Write undo data (before any coinbase output is added, so a failed
	// write leaves nothing beyond what the rollback restores).
	undo := Block_Undo{spent_coins = undo_coins[:]}
	uerr := write_block_undo(&cs.undo_files, entry, undo)
	if uerr != .None {
		_rollback_applied_txs(cs, block, txids, applied_tx_indices[:], undo_coins[:])
		return uerr
	}

	// 7. Drivechain (BIP300/301): validate against + apply to D1/D2. In
	// enforce mode a violation rejects the block (DC state already restored
	// inside the hook; UTXO changes rolled back here). LAST fallible step:
	// nothing after it can fail, so applied DC state never outlives a
	// rejected block.
	if cs.dc_mode != .Off {
		if !_dc_connect(cs, block, entry, txids) {
			_rollback_applied_txs(cs, block, txids, applied_tx_indices[:], undo_coins[:])
			return .Drivechain_Violation
		}
	}

	// 8. Add coinbase outputs
	{
		coinbase := block.txs[0]
		for out_idx in 0 ..< len(coinbase.outputs) {
			if _is_unspendable(coinbase.outputs[out_idx].script_pubkey) {
				continue
			}
			op := wire.Outpoint{hash = txids[0], index = u32(out_idx)}
			coin := storage.UTXO_Coin {
				height      = u32(height),
				is_coinbase = true,
				amount      = coinbase.outputs[out_idx].value,
				script      = coinbase.outputs[out_idx].script_pubkey,
			}
			coins_cache_add(&cs.coins, op, coin)
		}
	}

	t_undo := time.tick_now()

	// 9. Update entry status and append to active chain
	entry.status += {.Valid_Transactions, .Valid_Chain}
	entry.num_tx = u32(len(block.txs))
	prev_chain_tx: i64 = 0
	if entry.prev != nil {
		prev_chain_tx = entry.prev.chain_tx
		if entry.prev.height == 0 && prev_chain_tx == 0 {
			prev_chain_tx = 1 // the genesis coinbase
			entry.prev.chain_tx = 1
		}
	}
	entry.chain_tx = prev_chain_tx + i64(entry.num_tx)

	// Persist updated index record (an entry loaded from a pre-v4 record
	// learns its merkle root here).
	entry.merkle_root = block.header.merkle_root
	rec := block_index_to_record(entry)
	storage.index_db_put(&cs.index_db, rec)

	append(&cs.active_chain, entry.hash)
	if cs.block_event != nil {
		cs.block_event(cs.block_event_user, entry.hash, block, true)
	}

	// 9. Build and store BIP158 compact block filter (if enabled).
	if cs.filter_db != nil {
		_connect_block_filter(cs, block, entry, all_spent_scripts[:])
	}

	// 9b. Transaction index (if enabled).
	if cs.tx_index != nil {
		_tx_index_connect(cs, entry, txids)
	}

	// 9b'. Coin statistics index (if enabled).
	if cs.coin_stats != nil {
		_coin_stats_connect(cs, block, entry, txids, undo_coins[:])
	}

	// 9c. Address (scripthash) index (if enabled). undo_coins is the block's
	// spent-coin list in the same order the undo file persists.
	if cs.addr_index != nil {
		_addr_index_connect(cs, block, entry, txids, undo_coins[:])
	}

	t_end := time.tick_now()

	// Accumulate profiling data.
	cs.prof.blocks += 1
	cs.prof.t_txid    += time.tick_diff(t_start, t_txid)
	cs.prof.t_utxo    += time.tick_diff(t_txid, t_utxo)
	cs.prof.t_scripts += time.tick_diff(t_utxo, t_scripts)
	cs.prof.t_undo    += time.tick_diff(t_scripts, t_undo)
	cs.prof.t_index   += time.tick_diff(t_undo, t_end)
	cs.prof.t_total   += time.tick_diff(t_start, t_end)

	// Global correctness tripwire: the live UTXO set's total value can never
	// exceed the cumulative block subsidy at this height (coins are only created
	// by coinbases; spends only shrink the set). A breach is proof of an
	// inflation / UTXO-accounting bug (e.g. leaked stale coins) — halt LOUDLY
	// rather than silently build on a corrupt set, which is how the 2026-07-09
	// recovery leak went unnoticed. Cheap O(halvings), only acts on violation.
	if verr := check_supply_invariant(cs, entry.height); verr != .None {
		return verr
	}

	return .None
}

// Verify the rolling UTXO-set total does not exceed the maximum possible supply
// at `height`. Only meaningful when the rolling stats are valid (from-genesis or
// loaded); a no-op otherwise. Returns .Supply_Invariant_Violation on breach.
check_supply_invariant :: proc(cs: ^Chain_State, height: int) -> Chain_Error {
	if !cs.coins.stats_valid {
		return .None
	}
	if cs.coins.stat_amount < 0 || cs.coins.stat_count < 0 {
		log.errorf("SUPPLY INVARIANT VIOLATED at height %d: negative UTXO stats (count=%d amount=%d) — UTXO accounting is corrupt",
			height, cs.coins.stat_count, cs.coins.stat_amount)
		return .Supply_Invariant_Violation
	}
	max_supply := consensus.get_cumulative_subsidy(height, cs.params)
	if cs.coins.stat_amount > max_supply {
		log.errorf("SUPPLY INVARIANT VIOLATED at height %d: UTXO set totals %d sat but max possible supply is %d sat (excess %d sat / %.4f BTC) — inflation or UTXO-accounting bug",
			height, cs.coins.stat_amount, max_supply, cs.coins.stat_amount - max_supply,
			f64(cs.coins.stat_amount - max_supply) / f64(consensus.COIN))
		return .Supply_Invariant_Violation
	}
	return .None
}

// Offline UTXO-set integrity check (--checkutxo). Runs right after chain load,
// while the cache is empty, so the rolling stats and the on-disk set both reflect
// exactly @tip. Verifies two independent things and returns whether all passed:
//   1. Supply cap: the DB's total value must not exceed the cumulative subsidy.
//   2. Reconciliation: the persisted rolling stats must equal a full DB scan.
// Together these catch inflation (leaked coins) AND drift between the rolling
// counters and the real set — the two silent-corruption modes behind the
// 2026-07-09 incident. A full scan (~seconds-to-minutes), so it's opt-in.
check_utxo_consistency :: proc(cs: ^Chain_State) -> bool {
	_, height := chain_tip(cs)
	log.infof("UTXO consistency check at height %d (scanning chainstate)...", height)

	db_count, db_amount := storage.utxo_db_scan_stats(&cs.utxo_db)
	log.infof("  DB scan: %d coins, %d sat (%.8f BTC)", db_count, db_amount, f64(db_amount) / f64(consensus.COIN))

	ok := true

	// 1. Supply cap.
	max_supply := consensus.get_cumulative_subsidy(height, cs.params)
	if db_amount > max_supply {
		log.errorf("  FAIL supply cap: UTXO total exceeds max possible supply by %.8f BTC (total %d sat > max %d sat) — INFLATION",
			f64(db_amount - max_supply) / f64(consensus.COIN), db_amount, max_supply)
		ok = false
	} else {
		log.infof("  OK supply cap: total <= max possible supply (%.8f BTC) at this height", f64(max_supply) / f64(consensus.COIN))
	}

	// 2. Rolling-stats reconciliation.
	if cs.coins.stats_valid {
		if i64(db_count) != cs.coins.stat_count || db_amount != cs.coins.stat_amount {
			log.errorf("  FAIL reconciliation: rolling stats DIVERGE from DB scan — rolling(%d coins, %d sat) vs DB(%d coins, %d sat)",
				cs.coins.stat_count, cs.coins.stat_amount, db_count, db_amount)
			ok = false
		} else {
			log.infof("  OK reconciliation: rolling stats match the DB scan exactly")
		}
	} else {
		log.info("  SKIP reconciliation: rolling stats not tracked for this datadir (legacy/repaired) — resync to enable")
	}

	if ok {
		log.infof("UTXO consistency check PASSED at height %d", height)
	} else {
		log.errorf("UTXO consistency check FAILED at height %d — the UTXO set is corrupt (see failures above)", height)
	}
	return ok
}

// Disconnect the tip block from the active chain.
disconnect_block :: proc(cs: ^Chain_State, block: ^wire.Block, entry: ^Block_Index_Entry) -> Chain_Error {
	// 1. Read undo data
	undo, uerr := read_block_undo(&cs.undo_files, entry, context.temp_allocator)
	if uerr != .None {
		return uerr
	}

	// 2. Restore the coins this block spent, THEN 3. remove the outputs it
	// created. The order matters for a coin created and spent inside the
	// block: the undo data restores it, and it must then be removed again as
	// one of the block's own outputs. Done the other way round (as this was),
	// the removal found nothing and the restore left the coin behind — a
	// ghost UTXO from a transaction that is no longer in the chain, after any
	// reorg over a block with an in-block spend. (Core interleaves the two
	// per transaction, newest first; the end state is the same.)
	for i in 0 ..< len(undo.spent_coins) {
		uc := undo.spent_coins[i]
		coins_cache_restore(&cs.coins, uc.outpoint, uc.coin)
	}

	// 3. Remove outputs added by this block (in reverse order)
	for tx_idx := len(block.txs) - 1; tx_idx >= 0; tx_idx -= 1 {
		tx := block.txs[tx_idx]
		txid := wire.tx_id(&tx)
		for out_idx := len(tx.outputs) - 1; out_idx >= 0; out_idx -= 1 {
			op := wire.Outpoint{hash = txid, index = u32(out_idx)}
			coins_cache_spend(&cs.coins, op)
		}
	}

	// 4. Delete BIP158 filter on disconnect.
	_disconnect_block_filter(cs, entry.hash)

	// 4b. Restore drivechain state to the pre-block snapshot (if this block
	// changed it).
	if cs.dc_mode != .Off {
		_dc_disconnect(cs, entry)
	}

	// 4c. Unwind the transaction index (if enabled).
	if cs.tx_index != nil {
		_tx_index_disconnect(cs, block, entry)
	}

	// 4c'. Unwind the coin statistics index (if enabled).
	if cs.coin_stats != nil {
		_coin_stats_disconnect(cs, block, entry, undo.spent_coins)
	}

	// 4d. Unwind the address index (if enabled).
	if cs.addr_index != nil {
		_addr_index_disconnect(cs, block, entry)
	}

	// 5. Update entry status and pop active chain
	entry.status -= {.Valid_Chain}
	// Persist it: an in-memory-only strip left BOTH branches marked active in
	// the index after a reorg, and the next start chose between them by height.
	{
		rec := block_index_to_record(entry)
		storage.index_db_put(&cs.index_db, rec)
	}

	pop(&cs.active_chain)
	if cs.block_event != nil {
		cs.block_event(cs.block_event_user, entry.hash, block, false)
	}

	return .None
}

// BIP 68 sequence lock constants (duplicated from script/interpreter.odin to avoid cross-package dep).
SEQUENCE_LOCKTIME_DISABLE_FLAG :: u32(1 << 31)
SEQUENCE_LOCKTIME_TYPE_FLAG    :: u32(1 << 22)
SEQUENCE_LOCKTIME_MASK         :: u32(0x0000ffff)
SEQUENCE_LOCKTIME_GRANULARITY  :: 512 // seconds per sequence unit for time-based locks

// Compute median-time-past (MTP) of the previous 11 blocks.
// Used by BIP 113 for nLockTime evaluation and BIP 68 for sequence locks.
get_median_time_past :: proc(entry: ^Block_Index_Entry) -> u32 {
	timestamps: [11]u32
	count := 0
	current := entry
	for count < 11 && current != nil {
		timestamps[count] = current.timestamp
		count += 1
		current = current.prev
	}

	// Insertion sort for <= 11 elements
	for i in 1 ..< count {
		key := timestamps[i]
		j := i - 1
		for j >= 0 && timestamps[j] > key {
			timestamps[j + 1] = timestamps[j]
			j -= 1
		}
		timestamps[j + 1] = key
	}

	return timestamps[count / 2]
}

// BIP 68: Check relative lock-time (sequence locks) for a non-coinbase transaction.
// input_heights contains the height at which each input's coin was mined.
// mtp_current is the median-time-past of the parent (the block before the
// one being connected), used for time-based sequence locks.
check_sequence_locks :: proc(cs: ^Chain_State, tx: ^wire.Tx, height: int,
	input_heights: []int, mtp_current: u32) -> bool {
	// BIP 68 only applies to version 2+ transactions
	if u32(tx.version) < 2 { // Core compares nVersion as uint32
		return true
	}

	for i in 0 ..< len(tx.inputs) {
		seq := tx.inputs[i].sequence

		// If disable flag set, this input has no relative lock constraint
		if seq & SEQUENCE_LOCKTIME_DISABLE_FLAG != 0 {
			continue
		}

		if seq & SEQUENCE_LOCKTIME_TYPE_FLAG != 0 {
			// Time-based relative lock
			// Need MTP at the block *before* the one containing the coin
			coin_height := input_heights[i]
			if coin_height <= 0 {
				return false
			}
			// Look up the entry at coin_height - 1 to get its MTP
			coin_prev_height := coin_height - 1
			if coin_prev_height < 0 || coin_prev_height >= len(cs.active_chain) {
				return false
			}
			coin_prev_hash := cs.active_chain[coin_prev_height]
			coin_prev_entry, found := cs.block_index.entries[coin_prev_hash]
			if !found {
				return false
			}
			mtp_coin := get_median_time_past(coin_prev_entry)
			required_seconds := i64(seq & SEQUENCE_LOCKTIME_MASK) * SEQUENCE_LOCKTIME_GRANULARITY
			if i64(mtp_current) - i64(mtp_coin) < required_seconds {
				return false
			}
		} else {
			// Height-based relative lock
			required_height := int(seq & SEQUENCE_LOCKTIME_MASK)
			if height - input_heights[i] < required_height {
				return false
			}
		}
	}

	return true
}

// Compute the expected nBits for a new block on top of parent_entry.
// Implements Bitcoin Core's GetNextWorkRequired logic including the testnet
// 20-minute minimum difficulty rule and BIP94 (testnet4) variant.
get_next_work_required :: proc(cs: ^Chain_State, parent_entry: ^Block_Index_Entry, block_timestamp: u32) -> u32 {
	params := cs.params
	new_height := parent_entry.height + 1

	// eCash: per-block ASERT from its activation height. The anchor is the
	// last pre-ASERT block ON THIS BRANCH; time is measured from the anchor's
	// parent. A branch without them yields 0, which no header can match.
	if consensus.asert_active(params, new_height) {
		anchor := block_index_get_ancestor(parent_entry, params.ecash_asert_height - 1)
		if anchor == nil || anchor.prev == nil {
			return 0
		}
		return consensus.calculate_asert_target(
			anchor.bits,
			i64(parent_entry.timestamp) - i64(anchor.prev.timestamp),
			i64(parent_entry.height - anchor.height),
			params,
		)
	}

	if params.pow_no_retargeting {
		return parent_entry.bits
	}

	// Retarget period: 2016, or 288 from the eCash fork height.
	interval := consensus.retarget_interval_at(params, new_height)

	// At a retarget boundary (new_height % interval == 0)?
	at_retarget := new_height % interval == 0

	if !at_retarget {
		// Not at retarget — check testnet 20-minute rule
		if params.allow_min_difficulty {
			// If >20 minutes since parent, allow minimum difficulty
			if block_timestamp > parent_entry.timestamp + params.target_spacing * 2 {
				return params.pow_limit_bits
			}
			// Otherwise, walk back to find last non-min-difficulty block
			current := parent_entry
			for current.prev != nil && current.height % interval != 0 && current.bits == params.pow_limit_bits {
				current = current.prev
			}
			return current.bits
		}
		return parent_entry.bits
	}

	// At a retarget boundary. Compute new difficulty.
	// Find the first block of the current retarget period.
	// eCash fork block: a one-time difficulty reset to a fixed value.
	if params.ecash_height > 0 && new_height == params.ecash_height {
		return params.ecash_fork_bits
	}
	first_height := new_height - interval
	ecash_daa := params.ecash_height > 0 && new_height > params.ecash_height
	if ecash_daa {
		// eCash windows share the previous window's endpoint (289 timestamps,
		// 288 intervals) without reaching back before the fork block.
		first_height = max(first_height - 1, params.ecash_height)
	}
	first_entry := block_index_get_ancestor(parent_entry, first_height)
	if first_entry == nil {
		return parent_entry.bits
	}

	// BIP94 (testnet4): use the first block of the period's nBits
	// (which is always real difficulty, never min-difficulty) instead of
	// the last block's nBits (which could be min-difficulty).
	reference_bits := parent_entry.bits
	if params.enforce_bip94 {
		reference_bits = first_entry.bits
	}

	if ecash_daa {
		return consensus.calculate_next_work_required_ecash(first_entry.timestamp, parent_entry.timestamp, parent_entry.bits, params)
	}

	return consensus.calculate_next_work_required(
		first_entry.timestamp,
		parent_entry.timestamp,
		reference_bits,
		params,
	)
}

// Accept a block header: validate and add to block index.
MAX_FUTURE_BLOCK_TIME :: 2 * 60 * 60 // seconds a header may be ahead of our clock (Core)
MAX_TIMEWARP          :: 600         // BIP94

// Contextual header rules (Core ContextualCheckBlockHeader), everything that
// depends on the parent rather than on the 80 bytes alone. None of these were
// enforced: a header with a timestamp at or before the median time past, days
// in the future, or with an obsolete version was indexed and its block
// connected — a chain the rest of the network rejects.
contextual_check_header :: proc(cs: ^Chain_State, header: ^wire.Block_Header, parent: ^Block_Index_Entry) -> Chain_Error {
	if parent == nil {
		return .None // genesis
	}
	if .Failed in parent.status {
		return .Bad_Prev_Block
	}
	height := parent.height + 1

	if header.timestamp <= get_median_time_past(parent) {
		return .Time_Too_Old
	}
	if cs.params.enforce_bip94 && height % consensus.retarget_interval_at(cs.params, height) == 0 {
		if i64(header.timestamp) < i64(parent.timestamp) - MAX_TIMEWARP {
			return .Time_Warp
		}
	}
	if i64(header.timestamp) > time.to_unix_seconds(time.now()) + MAX_FUTURE_BLOCK_TIME {
		return .Time_Too_New
	}
	if (header.version < 2 && height >= cs.params.bip34_height) ||
	   (header.version < 3 && height >= cs.params.bip66_height) ||
	   (header.version < 4 && height >= cs.params.bip65_height) {
		return .Bad_Version
	}
	return .None
}

accept_block_header :: proc(cs: ^Chain_State, header: ^wire.Block_Header) -> (^Block_Index_Entry, Chain_Error) {
	hash := wire.block_header_hash(header)

	// Check if already known
	existing, found := cs.block_index.entries[hash]
	if found {
		return existing, .None
	}

	// Validate PoW
	hdr := header^
	cerr := consensus.check_block_header(&hdr, cs.params)
	if cerr != .None {
		return nil, .Consensus_Error
	}

	// Link to parent
	parent_height := -1
	parent_entry: ^Block_Index_Entry
	if header.prev_hash != HASH_ZERO {
		parent, parent_found := cs.block_index.entries[header.prev_hash]
		if !parent_found {
			return nil, .Invalid_Prev_Block
		}
		parent_entry = parent
		parent_height = parent.height
	}

	// Validate difficulty (skip genesis block which has no parent)
	if parent_entry != nil {
		expected_bits := get_next_work_required(cs, parent_entry, header.timestamp)
		if header.bits != expected_bits {
			log.warnf("Bad difficulty at height %d: expected %08x, got %08x", parent_height + 1, expected_bits, header.bits)
			return nil, .Bad_Difficulty
		}
		if herr := contextual_check_header(cs, header, parent_entry); herr != .None {
			log.warnf("Header at height %d rejected: %v", parent_height + 1, herr)
			return nil, herr
		}
	}

	new_height := parent_height + 1
	status := storage.Block_Status{.Valid_Header}

	entry := block_index_add(&cs.block_index, header, new_height, status)

	// Persist to index DB
	rec := block_index_to_record(entry)
	storage.index_db_put(&cs.index_db, rec)

	return entry, .None
}

// Accept a batch of block headers in a single atomic WriteBatch.
// Returns the number accepted and the best new header height.
// `invalid` reports that the batch contained a header NO honest node would
// send: one whose proof of work, difficulty bits, median-time-past, timewarp
// or version breaks consensus. It is deliberately not set for things an honest
// peer can do — an unknown parent, a duplicate, a timestamp too far in OUR
// future (our clock may be the wrong one), or a child of a block we marked
// failed — so the caller can treat it as proof of misbehaviour.
accept_block_headers_batch :: proc(cs: ^Chain_State, headers: []wire.Block_Header) -> (accepted: int, best_height: int, invalid: bool) {
	best_height = cs.block_index.best_header != nil ? cs.block_index.best_header.height : -1

	if len(headers) == 0 {
		return 0, best_height, false
	}

	batch := storage.ldb_batch_create()
	defer storage.ldb_batch_destroy(batch)

	for i in 0 ..< len(headers) {
		hdr := headers[i]
		hash := wire.block_header_hash(&hdr)

		// Skip already-known headers.
		if hash in cs.block_index.entries {
			continue
		}

		// Validate PoW.
		cerr := consensus.check_block_header(&hdr, cs.params)
		if cerr != .None {
			log.warnf("Header PoW reject at batch idx %d: %v", i, cerr)
			invalid = true
			continue
		}

		// Link to parent.
		parent_height := -1
		batch_parent: ^Block_Index_Entry
		if hdr.prev_hash != HASH_ZERO {
			parent, parent_found := cs.block_index.entries[hdr.prev_hash]
			if !parent_found {
				log.warnf("Header orphan reject at batch idx %d (parent unknown)", i)
				continue
			}
			batch_parent = parent
			parent_height = parent.height
		}

		// Validate difficulty (skip genesis).
		if batch_parent != nil {
			expected_bits := get_next_work_required(cs, batch_parent, hdr.timestamp)
			if hdr.bits != expected_bits {
				log.warnf("Bad difficulty at height %d: expected %08x, got %08x", parent_height + 1, expected_bits, hdr.bits)
				invalid = true
				continue
			}
			if herr := contextual_check_header(cs, &hdr, batch_parent); herr != .None {
				log.warnf("Header at height %d rejected: %v", parent_height + 1, herr)
				#partial switch herr {
				case .Time_Too_Old, .Time_Warp, .Bad_Version:
					invalid = true
				}
				continue
			}
		}

		new_height := parent_height + 1
		status := storage.Block_Status{.Valid_Header}

		entry := block_index_add(&cs.block_index, &hdr, new_height, status)
		rec := block_index_to_record(entry)

		storage.index_db_batch_put(&cs.index_db, batch, rec)

		accepted += 1
		if new_height > best_height {
			best_height = new_height
		}
	}

	// Commit the entire batch atomically.
	if accepted > 0 {
		cerr := storage.ldb_batch_write(cs.store.index_db, cs.store.sync_opts, batch)
		if cerr != .None {
			log.errorf("Failed to commit header batch: %v", cerr)
			return 0, best_height, invalid
		}
	}

	return accepted, best_height, invalid
}

// Accept a full block: accept header, store block data, connect to chain.

// Bitcoin Core parity: provably-unspendable outputs (OP_RETURN, oversized
// scripts) are never added to the UTXO set — they can't be spent, and
// storing them bloated mainnet chainstate by tens of millions of entries.
_is_unspendable :: proc(spk: []byte) -> bool {
	return len(spk) > 10_000 || (len(spk) >= 1 && spk[0] == 0x6a)
}

accept_block :: proc(cs: ^Chain_State, block: ^wire.Block) -> Chain_Error {
	// Accept header
	header := block.header
	entry, herr := accept_block_header(cs, &header)
	if herr != .None {
		return herr
	}

	if .Valid_Chain in entry.status || .Has_Data in entry.status {
		return .Block_Already_Known
	}

	// If this block was staged in RAM for a later connect, the atomic store+connect
	// path supersedes it — drop the stale staged copy so it isn't leaked.
	if entry.buffered {
		if raw, ok := cs.block_buffer[entry.hash]; ok {
			delete_key(&cs.block_buffer, entry.hash)
			cs.block_buffer_bytes -= len(raw)
			delete(raw)
		}
		entry.buffered = false
	}

	// Store block data
	blk := block^
	loc, serr := storage.block_db_store(&cs.block_db, &blk)
	if serr != .None {
		return .Storage_Error
	}

	entry.file_num = loc.file_num
	entry.data_offset = loc.data_offset
	entry.data_size = loc.data_size
	entry.status += {.Has_Data}

	// Extends the tip: connect it.
	tip_hash, tip_height := chain_tip(cs)
	if entry.height == tip_height + 1 && (entry.height == 0 || entry.prev_hash == tip_hash) {
		return connect_block(cs, block, entry)
	}

	// Anything else (submitblock with a competing or an old block) is only
	// stored. It used to be connected regardless, on top of whatever the tip
	// was. Record where the data is, then switch to its branch if that is now
	// the most-work chain with all its blocks available.
	rec := block_index_to_record(entry)
	storage.index_db_put(&cs.index_db, rec)
	return activate_best_chain(cs)
}

// Stage a downloaded block in RAM without connecting it or touching disk.
// connect_pending_blocks writes it to the flat files at CONNECT time, so blk*.dat
// ends up in strict chain order (readable by Core-compatible tools). The block is
// NOT marked Has_Data until it is actually on disk, so a crash before it connects
// just re-downloads it — the recovery invariant (every persisted/connected block
// has on-disk data) is preserved. Used during sync for out-of-order arrivals.
// `raw`, when given, is the block's exact canonical serialization (the P2P
// message it was parsed from) and is copied instead of serializing again.
buffer_block :: proc(cs: ^Chain_State, block: ^wire.Block, raw: []byte = nil) -> Chain_Error {
	header := block.header
	entry, herr := accept_block_header(cs, &header)
	if herr != .None {
		return herr
	}

	// Already on disk (connected/written) or already staged — dedup.
	if .Has_Data in entry.status || entry.buffered {
		return .None
	}

	// One buffer we own until the block connects.
	buf: []byte
	if len(raw) > 0 {
		buf = make([]byte, len(raw))
		copy(buf, raw)
	} else {
		w := wire.writer_init()
		defer wire.writer_destroy(&w)
		wire.serialize_block(&w, block)
		src := wire.writer_bytes(&w)
		buf = make([]byte, len(src))
		copy(buf, src)
	}

	cs.block_buffer[entry.hash] = buf
	cs.block_buffer_bytes += len(buf)
	entry.buffered = true

	return .None
}

// Write a staged (buffered) block to the flat files and mark it Has_Data, in call
// order — so blocks land on disk in the order they're connected (linear tip advance
// via connect_pending_blocks, or a reorg branch oldest-first). No-op if already on
// disk. Callers write a block just before connect_block, preserving the recovery
// invariant that every connected/persisted block already has on-disk data.
materialize_block :: proc(cs: ^Chain_State, entry: ^Block_Index_Entry) -> Chain_Error {
	if .Has_Data in entry.status {
		return .None
	}
	raw, staged := cs.block_buffer[entry.hash]
	if !staged {
		return .Storage_Error // not available (not on disk, not staged)
	}
	loc, serr := storage.block_db_store_raw(&cs.block_db, raw)
	if serr != .None {
		return .Storage_Error
	}
	entry.file_num = loc.file_num
	entry.data_offset = loc.data_offset
	entry.data_size = loc.data_size
	entry.status += {.Has_Data}
	entry.buffered = false
	delete_key(&cs.block_buffer, entry.hash)
	cs.block_buffer_bytes -= len(raw)
	delete(raw)
	return .None
}

// Make the genesis block the tip of an empty chain. The node does this at
// startup, as Bitcoin Core does: until it did, a fresh node had NO tip until
// block 1 arrived — getblockcount answered -1, getbestblockhash all zeros and
// getblockhash 0 an error. Nothing enters the UTXO set (the genesis coinbase
// is unspendable). Returns true if it changed anything.
connect_genesis :: proc(cs: ^Chain_State) -> bool {
	g := cs.block_index.genesis
	if len(cs.active_chain) != 0 || g == nil || .Failed in g.status {
		return false
	}
	g.status += {.Valid_Chain}
	if g.num_tx == 0 { g.num_tx = 1 } // its one transaction, the coinbase
	if g.chain_tx == 0 { g.chain_tx = 1 }
	append(&cs.active_chain, g.hash)
	rec := block_index_to_record(g)
	storage.index_db_put(&cs.index_db, rec)
	return true
}

// Try to connect the next block(s) at tip+1. Reads stored blocks from disk.
// Returns the number of blocks connected and hashes of any blocks that need re-download.
connect_pending_blocks :: proc(cs: ^Chain_State, redownload: ^[dynamic]Hash256 = nil) -> (connected: int, err: Chain_Error) {
	// Per-block scratch arena: each block deserialization allocates txs, scripts,
	// and witness data. Without per-iteration cleanup, connecting thousands of
	// blocks leaks gigabytes into the caller's temp_allocator.
	// The arena lives in the chain state and GROWS: this used to be a fresh,
	// zero-filled 64 MB heap block on every call (one call per received
	// block), and a fixed one — a block whose working set passed 64 MB got
	// nil allocations.
	if !cs.pending_arena_ready {
		if aerr := virtual.arena_init_growing(&cs.pending_arena, 16 * 1024 * 1024); aerr != nil {
			return 0, .Storage_Error
		}
		cs.pending_arena_ready = true
	}
	defer virtual.arena_free_all(&cs.pending_arena)
	block_alloc := virtual.arena_allocator(&cs.pending_arena)

	// Limit blocks per call so the caller (P2P thread) isn't blocked too long.
	// Remaining blocks are picked up on the next incoming block message.
	MAX_CONNECT_BATCH :: 256

	// Bootstrap genesis: peers don't serve genesis via getdata (it's hardcoded),
	// so it never gets Has_Data from download. If the chain is empty and block 1
	// has data waiting, promote genesis directly so the chain can advance.
	if len(cs.active_chain) == 0 && cs.block_index.genesis != nil && .Valid_Chain not_in cs.block_index.genesis.status {
		genesis_hash := cs.block_index.genesis.hash
		// Check if block 1 (child of genesis) exists and has data available —
		// either already on disk (Has_Data) or staged in RAM (buffered).
		child := block_index_next(&cs.block_index, genesis_hash, 0)
		if child != nil && (.Has_Data in child.status || child.buffered) {
			if connect_genesis(cs) {
				log.infof("Genesis block bootstrapped into active chain")
				connected += 1
			}
		}
	}

	for connected < MAX_CONNECT_BATCH {
		tip_hash, _ := chain_tip(cs)

		// The child on the way to the best header (or the remembered one);
		// never a block marked invalid.
		next_entry := block_index_next(&cs.block_index, tip_hash, len(cs.active_chain) - 1)
		if next_entry == nil || .Valid_Chain in next_entry.status {
			return connected, .None
		}

		// Make the block available on disk in CONNECT order. Downloaded blocks are
		// staged in RAM (block_buffer); materialize_block writes each to the flat
		// files HERE, just before connecting, so blk*.dat lands in strict chain
		// order (readable by Core-compatible tools). Blocks already on disk — the
		// recovery/replay path and accept_block's atomic tip writes — are a no-op.
		if next_entry.buffered {
			if merr := materialize_block(cs, next_entry); merr != .None {
				// Flat-file write failed (e.g. disk full) — leave it staged and
				// retry on the next connect tick rather than losing it.
				log.warnf("Pending block at height %d: flat-file write failed (%v) — will retry", next_entry.height, merr)
				return connected, .None
			}
		} else if .Has_Data not_in next_entry.status {
			return connected, .None
		}

		// Reset arena for this block — frees block data AND connect_block's
		// temp allocations (seen map, undo_coins, spent_outputs) from prev iteration.
		virtual.arena_free_all(&cs.pending_arena)
		context.temp_allocator = block_alloc

		// Read block from disk (with pre-computed txids from raw bytes).
		t_read_start := time.tick_now()
		loc := storage.Block_Location{
			file_num    = next_entry.file_num,
			data_offset = next_entry.data_offset,
			data_size   = next_entry.data_size,
		}
		block, txids, rerr := storage.block_db_read_with_txids(&cs.block_db, loc, block_alloc)
		if rerr != .None {
			// Corrupt/truncated flat file data — strip Has_Data so it gets re-downloaded.
			log.warnf("Pending block at height %d unreadable — marking for re-download", next_entry.height)
			next_entry.status -= {.Has_Data}
			rec := block_index_to_record(next_entry)
			storage.index_db_put(&cs.index_db, rec)
			if redownload != nil {
				append(redownload, next_entry.hash)
			}
			return connected, .None
		}
		cs.prof.t_read += time.tick_diff(t_read_start, time.tick_now())

		// Prefetch UTXOs: parallel LevelDB reads to warm the coins cache.
		// Runs on the shared worker pool, independent of script verification —
		// so it speeds up cold-cache IBD even at --par=1 or under assumevalid.
		if cs.prevout_fetch_threads >= 2 {
			t_pf_start := time.tick_now()
			_prefetch_block_utxos(cs, &block, block_alloc)
			cs.prof.t_prefetch += time.tick_diff(t_pf_start, time.tick_now())
		}

		cerr := connect_block(cs, &block, next_entry, txids)
		if cerr != .None {
			if cerr == .Storage_Error {
				// Storage/read error — strip Has_Data so it gets re-downloaded.
				log.warnf("Pending block at height %d storage error — marking for re-download", next_entry.height)
				next_entry.status -= {.Has_Data}
				rec := block_index_to_record(next_entry)
				storage.index_db_put(&cs.index_db, rec)
				if redownload != nil {
					append(redownload, next_entry.hash)
				}
			} else {
				// Validation error (Bad_Script, Consensus_Error, etc.) — re-downloading
				// won't help. Log and stop connecting; block stays stored but unconnected.
				if cs.last_halt_log_height != next_entry.height {
					cs.last_halt_log_height = next_entry.height
					log.errorf("Block validation FAILED at height %d: %v — halting chain progress", next_entry.height, cerr)
				}
				cs.halt_height = next_entry.height
				cs.halt_error = cerr
			}
			return connected, cerr
		}

		connected += 1
		cs.halt_height = 0 // progress clears any prior halt state

		// Log profiling data every 1000 blocks.
		if cs.prof.blocks >= 1000 {
			p := &cs.prof
			// Wall time = read + prefetch + connect_block phases.
			wall_ms := time.duration_milliseconds(p.t_read + p.t_prefetch + p.t_total)
			if wall_ms > 0 {
				read_ms     := time.duration_milliseconds(p.t_read)
				prefetch_ms := time.duration_milliseconds(p.t_prefetch)
				valid_ms    := time.duration_milliseconds(p.t_txid) // check_block + txid (near-zero with precomputed)
				utxo_ms     := time.duration_milliseconds(p.t_utxo)
				scripts_ms  := time.duration_milliseconds(p.t_scripts)
				undo_ms     := time.duration_milliseconds(p.t_undo)
				index_ms    := time.duration_milliseconds(p.t_index)
				log.infof(
					"PROFILE %d blks @ height %d: wall=%.0fms (%.1fms/blk) | read=%.0fms (%.0f%%) prefetch=%.0fms (%.0f%%) valid=%.0fms (%.0f%%) utxo=%.0fms (%.0f%%) scripts=%.0fms (%.0f%%) undo=%.0fms (%.0f%%) index=%.0fms (%.0f%%)",
					p.blocks, next_entry.height,
					wall_ms, wall_ms / f64(p.blocks),
					read_ms, read_ms / wall_ms * 100,
					prefetch_ms, prefetch_ms / wall_ms * 100,
					valid_ms, valid_ms / wall_ms * 100,
					utxo_ms, utxo_ms / wall_ms * 100,
					scripts_ms, scripts_ms / wall_ms * 100,
					undo_ms, undo_ms / wall_ms * 100,
					index_ms, index_ms / wall_ms * 100,
				)
			}
			p.blocks = 0
			p.t_read = {}
			p.t_prefetch = {}
			p.t_txid = {}
			p.t_utxo = {}
			p.t_scripts = {}
			p.t_undo = {}
			p.t_index = {}
			p.t_total = {}
		}
	}

	return connected, .None
}

// Prefetch a block's input UTXOs from LevelDB in parallel to warm the coins cache.
// Collects all input outpoints not already cached, dispatches parallel LevelDB reads
// across the script verification thread pool, then merges results into the cache.
_prefetch_block_utxos :: proc(cs: ^Chain_State, block: ^wire.Block, block_alloc: mem.Allocator) {
	// Count total non-coinbase inputs.
	total_inputs := 0
	for tx_idx in 0 ..< len(block.txs) {
		if consensus.is_coinbase_tx(&block.txs[tx_idx]) { continue }
		total_inputs += len(block.txs[tx_idx].inputs)
	}

	if total_inputs < PARALLEL_THRESHOLD {
		return
	}

	// Collect outpoints not already in the cache.
	outpoints := make([dynamic]wire.Outpoint, 0, total_inputs, block_alloc)
	for tx_idx in 0 ..< len(block.txs) {
		tx := block.txs[tx_idx]
		if consensus.is_coinbase_tx(&tx) { continue }
		for in_idx in 0 ..< len(tx.inputs) {
			op := tx.inputs[in_idx].previous_output
			if op not_in cs.coins.cache {
				append(&outpoints, op)
			}
		}
	}

	if len(outpoints) == 0 {
		return
	}

	items := prefetch_utxos_parallel(cs, &cs.verify_pool, outpoints[:], block_alloc)
	if items != nil {
		merged := coins_cache_prefetch_merge(&cs.coins, items)
		if merged > 0 {
			log.debugf("Prefetched %d/%d UTXOs (%d cache misses)", merged, total_inputs, len(outpoints))
		}
	}
}

// Roll back UTXO cache changes from a partially-applied block.
// Processes applied transactions in reverse order: first removes outputs,
// then restores spent inputs. This handles intra-block spending correctly
// because reversing in order ensures outputs are restored before being removed.
_rollback_applied_txs :: proc(cs: ^Chain_State, block: ^wire.Block, txids: []Hash256, applied: []int, undo_coins: []Undo_Coin) {
	// undo_coins is appended per INPUT as each coin is spent, but a tx only
	// enters `applied` once ALL its inputs are spent and its outputs added. So
	// when a tx fails partway (input k missing / immature, or sequence locks
	// after every input was spent), undo_coins ends with that tx's already-spent
	// coins, which belong to no applied tx. They were spent LAST, so they are
	// restored FIRST. (Previously the restore windows were computed backwards
	// from len(undo_coins) assuming it held only applied txs' coins: every
	// window was shifted by the partial count, the first coins of the block
	// were never restored, and with nothing applied yet NOTHING was restored —
	// the leaked spends were then flushed to disk as deletions.)
	applied_inputs := 0
	for tx_idx in applied {
		applied_inputs += len(block.txs[tx_idx].inputs)
	}
	for j := len(undo_coins) - 1; j >= applied_inputs; j -= 1 {
		uc := undo_coins[j]
		coins_cache_restore(&cs.coins, uc.outpoint, uc.coin)
	}

	// Walk applied txs in reverse, undoing outputs then restoring inputs.
	undo_offset := applied_inputs

	for i := len(applied) - 1; i >= 0; i -= 1 {
		tx_idx := applied[i]
		tx := block.txs[tx_idx]

		// Remove this tx's outputs (they were added as Fresh, so spending removes them).
		txid := txids[tx_idx]
		for out_idx := len(tx.outputs) - 1; out_idx >= 0; out_idx -= 1 {
			op := wire.Outpoint{hash = txid, index = u32(out_idx)}
			coins_cache_spend(&cs.coins, op)
		}

		// Restore this tx's spent inputs.
		num_inputs := len(tx.inputs)
		undo_offset -= num_inputs
		for j in 0 ..< num_inputs {
			uc := undo_coins[undo_offset + j]
			coins_cache_restore(&cs.coins, uc.outpoint, uc.coin)
		}
	}
}

// Read the meta tip (hash + height) from LevelDB. On crash recovery, if the
// block index has entries marked Valid_Chain beyond the meta tip, strip
// those flags so connect_pending_blocks can replay them.
_recover_from_meta :: proc(cs: ^Chain_State) {
	meta_hash, meta_height, ok := _read_meta_tip(&cs.store)

	// The tip the index believes in: the most-work entry marked Valid_Chain.
	best_valid: ^Block_Index_Entry = nil
	for _, entry in cs.block_index.entries {
		if .Valid_Chain in entry.status {
			if best_valid == nil {
				best_valid = entry
				continue
			}
			cmp := consensus.u256_compare(entry.chain_work, best_valid.chain_work)
			if cmp > 0 || (cmp == 0 && entry.height > best_valid.height) {
				best_valid = entry
			}
		}
	}

	if !ok {
		// No tip marker: nothing was ever flushed. On a fresh datadir there is
		// nothing connected either. But if the node was killed before its
		// FIRST flush, the index already says blocks are connected while the
		// UTXO database holds nothing (or the first chunks of a flush that
		// never committed). Start over from the block files: empty the UTXO
		// set and un-connect everything; the startup drain replays it.
		if best_valid == nil || best_valid.height == 0 {
			return
		}
		log.warnf("Crash recovery: %d block(s) connected but no UTXO flush ever completed — replaying them from the block files", best_valid.height)
		swept := storage.utxo_db_sweep_above_height(&cs.utxo_db, -1)
		if swept > 0 {
			log.warnf("Crash recovery: removed %d UTXO(s) left by the interrupted first flush", swept)
		}
		for _, entry in cs.block_index.entries {
			if .Valid_Chain in entry.status {
				entry.status -= {.Valid_Chain}
				rec := block_index_to_record(entry)
				storage.index_db_put(&cs.index_db, rec)
			}
		}
		return
	}

	if best_valid == nil {
		return
	}

	// The block the UTXO database was last committed at.
	meta_entry, meta_known := cs.block_index.entries[meta_hash]
	if !meta_known {
		log.errorf("Crash recovery: the UTXO set is at block %x (height %d) but the block index does not know that block — refusing to start (reindex or resync needed)", meta_hash[:8], meta_height)
		cs.recovery_failed = true
		return
	}

	// `base` = the block the UTXO set is rolled back to. Normally the index
	// tip descends from the flushed tip and base IS the flushed tip. After a
	// crash during (or right after) a reorg the two are on different
	// branches: the database may hold any mix of the old branch's state and
	// writes of the new one, so both are undone down to their fork point.
	base := meta_entry
	descends := best_valid.height >= meta_entry.height && block_index_get_ancestor(best_valid, meta_entry.height) == meta_entry
	if !descends {
		x, y := best_valid, meta_entry
		if x.height > y.height { x = block_index_get_ancestor(x, y.height) }
		if y != nil && x != nil && y.height > x.height { y = block_index_get_ancestor(y, x.height) }
		for x != nil && y != nil && x != y {
			x = x.prev
			y = y.prev
		}
		if x == nil || y == nil {
			log.errorf("Crash recovery: index tip %d and flushed tip %d share no ancestor — refusing to start", best_valid.height, meta_height)
			cs.recovery_failed = true
			return
		}
		base = x
		log.warnf("Crash recovery: index tip (height %d) is not on the flushed tip's chain (height %d) — rolling both back to their fork at height %d",
			best_valid.height, meta_height, base.height)
		// The rolling stats describe the set at the flushed tip, not at the fork.
		storage.ldb_del(cs.store.chainstate_db, cs.store.sync_opts, transmute([]byte)string(UTXO_STATS_KEY))
	}

	cs.coins.stats_keep_key = descends
	defer cs.coins.stats_keep_key = false

	// Everything to undo, newest first per branch: the index branch, then
	// (after a reorg only) the flushed branch.
	to_undo := make([dynamic]^Block_Index_Entry, 0, 64, context.allocator)
	defer delete(to_undo)
	for e := best_valid; e != nil && e != base; e = e.prev {
		append(&to_undo, e)
	}
	if !descends {
		for e := meta_entry; e != nil && e != base; e = e.prev {
			append(&to_undo, e)
		}
	}

	// If the block index extends beyond the meta tip, the UTXO set on disk
	// may reflect ANY partially-flushed state in (meta_tip, index_tip]: a
	// flush writes data chunks before the tip marker, so a failed or
	// interrupted flush leaves data ahead of the tip. Naively reconnecting
	// blocks over such a state dies on already-spent inputs (mainnet wedge
	// at 729,325, 2026-07-06). Undo-based rollback is state-independent:
	// force every key in the range to its pre-block value from the rev
	// files, which converges to the exact set @meta_tip no matter which
	// subset of writes landed (Bitcoin Core's ReplayBlocks approach).
	// Blocks in this range are above the last flush point, so pruning has
	// never touched their block/undo data.
	if len(to_undo) > 0 {
		Boot_Stage = "Recovering from unclean shutdown (rolling back blocks)"
		log.infof("Crash recovery: index tip %d, flushed tip %d — rolling back %d block(s) to height %d via undo data",
			best_valid.height, meta_height, len(to_undo), base.height)

		// The rolled-back range (meta_height, best_valid.height] is where a
		// pre-crash partial flush may have stranded coins in the DB. Those blocks
		// get re-connected over that dirty state, so coins re-created at or below
		// the crash tip must NOT be marked Fresh (else a later spend leaks the
		// stale DB copy — the 775k-805k UTXO inflation, 2026-07-09). Coins above
		// this mark are genuinely new (clean DB) and keep the Fresh fast path.
		cs.coins.fresh_unsafe_at_or_below = max(best_valid.height, meta_height)

		// Records written before format v3 lack undo locations — rebuild
		// them from the rev files before rolling back.
		needs_rebuild := false
		for entry in to_undo {
			if .Has_Undo in entry.status && entry.undo_size == 0 {
				needs_rebuild = true
				break
			}
		}
		// (The rebuild aligns the rev stream with ONE chain; it cannot serve
		// a two-branch rollback.)
		if needs_rebuild && (!descends || !_rebuild_undo_locations(cs, meta_height, best_valid)) {
			// REFUSE to run: proceeding once advanced the meta tip over an
			// unreconciled UTXO set (bookmark said 734,886, data didn't),
			// converting a repairable state into a lying one.
			log.errorf("Crash recovery: could not rebuild undo locations — refusing to start with inconsistent UTXO state")
			cs.recovery_failed = true
			return
		}

		// Bound recovery memory. A large rollback otherwise accumulates EVERY
		// undo coin in the in-memory cache and blows past RAM into swap — a
		// 20,090-block rollback on a 16 GB-cache node hit ~55 GB and thrashed
		// (2026-07-08). Flush+evict periodically with the tip PINNED at
		// meta_height: the rollback is idempotent (undo writes absolute
		// pre-block values, not deltas) and Valid_Chain is not stripped until
		// the whole rollback completes, so an interrupted recovery just re-runs
		// the full range and reconverges. Cap the cache low so eviction fires.
		saved_budget := cs.coins.budget
		cs.coins.budget = min(cs.coins.budget, RECOVERY_COINS_BUDGET_CAP) // bound rollback memory
		defer cs.coins.budget = saved_budget

		Boot_Rollback_Total = len(to_undo)
		Boot_Rollback_Done = 0
		Boot_Target = base.height // rolling back DOWN toward the base
		for entry in to_undo {
			Boot_Rollback_Done += 1
			Boot_Height = entry.height
			if Boot_Rollback_Done % 5000 == 0 {
				log.infof("Crash recovery: rolled back %d / %d blocks (at height %d)",
					Boot_Rollback_Done, Boot_Rollback_Total, entry.height)
			}
			if rerr := _rollback_block_for_recovery(cs, entry); rerr != .None {
				// A half-applied rollback + continuing to run is how a
				// recoverable state becomes a lying one — refuse instead.
				log.errorf("Crash recovery: rollback failed at height %d (%v) — refusing to start",
					entry.height, rerr)
				cs.recovery_failed = true
				return
			}
			// Write out + evict the corrections so far, keeping memory bounded.
			// Tip stays at meta_height; if we crash here the next boot re-rolls
			// the full range (idempotent) since Valid_Chain is still set.
			if coins_cache_should_flush(&cs.coins) {
				if ferr := coins_cache_flush(&cs.coins, meta_hash, meta_height); ferr != .None {
					log.errorf("Crash recovery: mid-rollback flush failed (%v) — refusing to start", ferr)
					cs.recovery_failed = true
					return
				}
			}
		}

		// Final flush: commit any remaining corrections so the UTXO set on disk
		// is exactly @base BEFORE the index tip is stripped down to it. (The
		// mid-rollback flushes above keep the OLD tip marker, so an interrupted
		// recovery starts again from the same place.)
		if ferr := coins_cache_flush(&cs.coins, base.hash, base.height); ferr != .None {
			log.errorf("Crash recovery: final rollback flush failed (%v) — refusing to start", ferr)
			cs.recovery_failed = true
			return
		}

		// Belt-and-suspenders convergence guarantee. The undo rollback SHOULD have
		// removed every coin created above meta_height, but a partial BACKGROUND
		// flush can strand entries the rollback misses — surfacing as a Bip30
		// halt below bip34_height, or SILENT UTXO-set inflation above it (the
		// 775k-805k mainnet corruption, 2026-07-09). A coin whose stored height is
		// above meta_height provably cannot exist @meta_height, so sweep-delete
		// any that remain. The cache holds only <=meta_height live entries here, so
		// this touches nothing it knows about. O(DB) but recovery is rare.
		swept := storage.utxo_db_sweep_above_height(&cs.utxo_db, base.height)
		if swept > 0 {
			log.warnf("Crash recovery: swept %d stray UTXO(s) created above height %d (partial-flush stragglers)",
				swept, base.height)
		}

		// Drop the cache so the forward replay reads the swept DB as the sole
		// source of truth. The rollback can leave a LIVE cache entry for a coin
		// the DB sweep just deleted; coins_cache_has checks the cache first, so
		// that ghost would trip BIP30 on re-connect (below bip34) or re-leak
		// (above). All dirty state was just flushed, so eviction loses nothing.
		coins_cache_evict_all(&cs.coins)

		for _, entry in cs.block_index.entries {
			if .Valid_Chain in entry.status && entry.height > base.height {
				entry.status -= {.Valid_Chain}
				// PERSIST the strip: in-memory-only stripping left the DB
				// records claiming Valid_Chain up to the crash tip, so every
				// restart re-triggered the same full rollback (79k blocks,
				// ~25 min, each boot) until sync passed the old tip.
				rec := block_index_to_record(entry)
				storage.index_db_put(&cs.index_db, rec)
			}
		}
		Boot_Rollback_Total = 0
		Boot_Rollback_Done = 0
	}
}

// Rebuild in-memory undo locations for (meta_height, tip] by scanning the
// rev files. Undo records carry no block hash, but they are appended in
// connect order — which equals height order on a node that has never
// reorged mid-range — so the stream tail aligns with the index tip. Every
// assignment is content-verified against its block (spent-coin count and
// first spent outpoint must match the block's non-coinbase inputs) before
// anything is rolled back; any mismatch aborts untouched. Rebuilt locations
// are persisted so the next startup doesn't rescan.
_rebuild_undo_locations :: proc(cs: ^Chain_State, meta_height: int, tip: ^Block_Index_Entry) -> bool {
	Undo_Pos :: struct {
		file_num: u32,
		offset:   u32,
		size:     u32,
	}
	// Heap, NOT temp: _verify_undo_matches_block free_all()s the temp
	// allocator per block (blocks+undo would otherwise pile up ~2.5MB ×
	// thousands of blocks).
	positions := make([dynamic]Undo_Pos, 0, 16384)
	defer delete(positions)

	// Forward-parse every remaining rev file in ascending order:
	// records are [size:4 LE][payload].
	for fn in 0 ..= cs.undo_files.current_file {
		fsize := storage.flat_file_size(&cs.undo_files, fn)
		if fsize <= 0 {
			continue // pruned or absent
		}
		off: u32 = 0
		for i64(off) + 4 <= fsize {
			hdr, herr := storage.flat_file_read(&cs.undo_files, storage.File_Pos{file_num = fn, offset = off}, 4, context.temp_allocator)
			if herr != .None {
				break
			}
			rec_size := u32(hdr[0]) | u32(hdr[1]) << 8 | u32(hdr[2]) << 16 | u32(hdr[3]) << 24
			if rec_size == 0 || i64(off) + 4 + i64(rec_size) > fsize {
				break // truncated tail (interrupted final write)
			}
			append(&positions, Undo_Pos{file_num = fn, offset = off + 4, size = rec_size})
			off += 4 + rec_size
			if len(positions) % 4096 == 0 {
				free_all(context.temp_allocator) // header reads
			}
		}
	}

	// Find the alignment: the stream tail SHOULD be the tip, but an
	// interrupted final undo write truncates the tail — search which height
	// the last parseable record belongs to (content-verified, plus 8
	// consecutive confirmations walking down).
	if len(positions) == 0 {
		log.errorf("Undo rebuild: no parseable undo records")
		return false
	}
	anchor: ^Block_Index_Entry
	last := positions[len(positions) - 1]
	for j in 0 ..< 64 {
		cand := tip
		for _ in 0 ..< j {
			if cand == nil {
				break
			}
			cand = cand.prev
		}
		if cand == nil || cand.height <= meta_height {
			break
		}
		cand.undo_file_num = last.file_num
		cand.undo_offset = last.offset
		cand.undo_size = last.size
		if !_verify_undo_matches_block(cs, cand) {
			continue
		}
		// Confirm with the next 8 records down.
		confirmed := true
		e := cand.prev
		k := len(positions) - 2
		for _ in 0 ..< 8 {
			if e == nil || e.height <= meta_height || k < 0 {
				break
			}
			e.undo_file_num = positions[k].file_num
			e.undo_offset = positions[k].offset
			e.undo_size = positions[k].size
			if !_verify_undo_matches_block(cs, e) {
				confirmed = false
				break
			}
			e = e.prev
			k -= 1
		}
		if confirmed {
			anchor = cand
			if j > 0 {
				log.warnf("Undo rebuild: rev stream tail truncated — last %d block(s) below tip %d have no undo data", j, tip.height)
			}
			break
		}
	}
	if anchor == nil {
		log.errorf("Undo rebuild: no alignment found near tip — aborting")
		return false
	}

	// Blocks above the anchor lost their undo records: strip Has_Undo so
	// the rollback uses the block-data-only path for them.
	for e := tip; e != nil && e != anchor; e = e.prev {
		e.status -= {.Has_Undo}
		e.undo_file_num = 0
		e.undo_offset = 0
		e.undo_size = 0
	}

	// Assign + verify the full range downward from the anchor.
	idx := len(positions) - 1
	for entry := anchor; entry != nil && entry.height > meta_height; entry = entry.prev {
		if idx < 0 {
			log.errorf("Undo rebuild: rev stream exhausted at height %d", entry.height)
			return false
		}
		pos := positions[idx]
		idx -= 1
		entry.undo_file_num = pos.file_num
		entry.undo_offset = pos.offset
		entry.undo_size = pos.size

		if !_verify_undo_matches_block(cs, entry) {
			log.errorf("Undo rebuild: content mismatch at height %d (rev file %d off %d) — aborting",
				entry.height, pos.file_num, pos.offset)
			return false
		}
	}

	// Persist the verified locations (format v3) so restarts skip the scan.
	for entry := tip; entry != nil && entry.height > meta_height; entry = entry.prev {
		rec := block_index_to_record(entry)
		storage.index_db_put(&cs.index_db, rec)
	}

	log.infof("Undo rebuild: verified and persisted undo locations down to height %d", meta_height + 1)
	return true
}

// Content check: the undo record's spent coins must correspond 1:1 (count
// and first outpoint) with the block's non-coinbase inputs.
_verify_undo_matches_block :: proc(cs: ^Chain_State, entry: ^Block_Index_Entry) -> bool {
	if .Has_Data not_in entry.status {
		return false
	}
	loc := storage.Block_Location{
		file_num    = entry.file_num,
		data_offset = entry.data_offset,
		data_size   = entry.data_size,
	}
	raw, rerr := storage.block_db_read_raw(&cs.block_db, loc, context.temp_allocator)
	if rerr != .None {
		return false
	}
	r := wire.reader_init(raw)
	block, derr := wire.deserialize_block(&r, context.temp_allocator)
	if derr != nil {
		return false
	}

	undo, uerr := read_block_undo(&cs.undo_files, entry, context.temp_allocator)
	if uerr != .None {
		return false
	}

	input_count := 0
	first_prevout: wire.Outpoint
	have_first := false
	for tx_idx in 1 ..< len(block.txs) { // skip coinbase
		for in_idx in 0 ..< len(block.txs[tx_idx].inputs) {
			if !have_first {
				first_prevout = block.txs[tx_idx].inputs[in_idx].previous_output
				have_first = true
			}
			input_count += 1
		}
	}

	if len(undo.spent_coins) != input_count {
		return false
	}
	if input_count > 0 && undo.spent_coins[0].outpoint != first_prevout {
		return false
	}
	free_all(context.temp_allocator)
	return true
}

// Force-undo one block into the coins cache, tolerant of partially-applied
// on-disk state: created outputs are deleted whether or not they exist;
// spent inputs are restored unconditionally from the undo record. Purely
// mechanical — no validation, no active_chain interaction (recovery runs
// before the active chain is rebuilt).
_rollback_block_for_recovery :: proc(cs: ^Chain_State, entry: ^Block_Index_Entry) -> Chain_Error {
	if .Has_Data not_in entry.status {
		log.errorf("recovery rollback %d: no block data (status=%v)", entry.height, entry.status)
		return .Storage_Error
	}
	// Undo-less (truncated rev tail): delete this block's created outputs
	// from block data alone. Its spent pre-range coins can't be restored
	// here — if any of their deletes landed in the partial flush, the
	// validating replay fails LOUDLY on that exact input (never silent).
	undo_less := .Has_Undo not_in entry.status
	if undo_less {
		log.warnf("recovery rollback %d: no undo data — deleting created outputs only", entry.height)
	}

	loc := storage.Block_Location{
		file_num    = entry.file_num,
		data_offset = entry.data_offset,
		data_size   = entry.data_size,
	}
	// A block the index knows but whose bytes are not (all) on disk. Every
	// flush fsyncs the block files BEFORE it writes anything to the UTXO
	// database, so a block that did not survive (power cut) cannot have left
	// any effect there: there is nothing to undo. Skip it and have it
	// downloaded again. (If the file is instead damaged, the replay that
	// follows fails loudly on the first input it cannot find — never silently.)
	skip_unreadable :: proc(cs: ^Chain_State, entry: ^Block_Index_Entry, why: string) -> Chain_Error {
		log.warnf("recovery rollback %d: block data unreadable (%s) — nothing of it can be in the UTXO set; it will be downloaded again", entry.height, why)
		entry.status -= {.Has_Data, .Has_Undo}
		rec := block_index_to_record(entry)
		storage.index_db_put(&cs.index_db, rec)
		free_all(context.temp_allocator)
		return .None
	}
	raw, rerr := storage.block_db_read_raw(&cs.block_db, loc, context.temp_allocator)
	if rerr != .None {
		return skip_unreadable(cs, entry, "read failed")
	}
	r := wire.reader_init(raw)
	block, derr := wire.deserialize_block(&r, context.temp_allocator)
	if derr != nil {
		return skip_unreadable(cs, entry, "does not parse")
	}

	undo: Block_Undo
	if !undo_less {
		u, uerr := read_block_undo(&cs.undo_files, entry, context.temp_allocator)
		if uerr != .None {
			log.errorf("recovery rollback %d: undo read failed (%v) undo_file=%d undo_off=%d undo_size=%d",
				entry.height, uerr, entry.undo_file_num, entry.undo_offset, entry.undo_size)
			return uerr
		}
		undo = u
	}

	for tx_idx := len(block.txs) - 1; tx_idx >= 0; tx_idx -= 1 {
		tx := block.txs[tx_idx]
		txid := wire.tx_id(&tx)
		for out_idx := len(tx.outputs) - 1; out_idx >= 0; out_idx -= 1 {
			op := wire.Outpoint{hash = txid, index = u32(out_idx)}
			coins_cache_spend(&cs.coins, op) // missing already = fine
		}
	}
	for i in 0 ..< len(undo.spent_coins) {
		uc := undo.spent_coins[i]
		coins_cache_restore(&cs.coins, uc.outpoint, uc.coin)
	}

	free_all(context.temp_allocator)
	return .None
}

// Read chain tip metadata from LevelDB chainstate database.
// Returns (hash, height, ok).
_read_meta_tip :: proc(store: ^storage.LDB_Store) -> (Hash256, int, bool) {
	key_str := "tip"
	key := transmute([]byte)key_str
	data, found := storage.ldb_get(store.chainstate_db, store.read_opts, key, context.temp_allocator)
	if !found || len(data) < 36 {
		return HASH_ZERO, -1, false
	}

	hash: Hash256
	for i in 0 ..< 32 {
		hash[i] = data[i]
	}
	height := int(u32(data[32]) | u32(data[33]) << 8 | u32(data[34]) << 16 | u32(data[35]) << 24)
	return hash, height, true
}

// Add chain tip metadata to a WriteBatch (committed atomically with UTXOs).
write_meta_tip :: proc(store: ^storage.LDB_Store, batch: storage.LDB_WriteBatch, tip_hash: Hash256, tip_height: int) {
	key_str := "tip"
	key := transmute([]byte)key_str

	// Value: hash[32] + height[4 LE] = 36 bytes
	val: [36]byte
	h := tip_hash
	for i in 0 ..< 32 {
		val[i] = h[i]
	}
	ht := u32(tip_height)
	val[32] = byte(ht)
	val[33] = byte(ht >> 8)
	val[34] = byte(ht >> 16)
	val[35] = byte(ht >> 24)

	storage.ldb_batch_put(batch, key, val[:])
}

// Rebuild active chain by walking from genesis through prev pointers.
_rebuild_active_chain :: proc(cs: ^Chain_State) {
	if cs.block_index.genesis == nil {
		return
	}

	// The tip is the block the UTXO set was committed at (recovery has just
	// brought the two into agreement). The index alone cannot say: after a
	// reorg, blocks of both branches may still be marked Valid_Chain, and
	// "highest marked block" picked between them by height.
	tip: ^Block_Index_Entry = nil
	from_meta := false
	if meta_hash, _, ok := _read_meta_tip(&cs.store); ok {
		if e, found := cs.block_index.entries[meta_hash]; found {
			tip = e
			from_meta = true
		}
	}
	if tip == nil {
		// No tip marker (fresh datadir): fall back to the index.
		for _, entry in cs.block_index.entries {
			if .Valid_Chain in entry.status {
				if tip == nil || entry.height > tip.height {
					tip = entry
				}
			}
		}
	}

	if tip == nil {
		return
	}
	defer if from_meta {
		// Make the index agree: every block of this chain is connected, no
		// other block is. (Fixes marks left by reorgs of older versions.)
		for _, entry in cs.block_index.entries {
			on_chain := entry.height < len(cs.active_chain) && cs.active_chain[entry.height] == entry.hash
			if on_chain == (.Valid_Chain in entry.status) {
				continue
			}
			if on_chain {
				entry.status += {.Valid_Chain}
			} else {
				entry.status -= {.Valid_Chain}
			}
			rec := block_index_to_record(entry)
			storage.index_db_put(&cs.index_db, rec)
		}
	}

	// Walk from tip to genesis to collect the chain
	chain_len := tip.height + 1
	resize(&cs.active_chain, chain_len)

	current := tip
	for current != nil {
		if current.height >= 0 && current.height < chain_len {
			cs.active_chain[current.height] = current.hash
		}
		current = current.prev
	}
}

// Walk the active chain forward (genesis → tip) and compute cumulative chain_tx.
_compute_chain_tx :: proc(cs: ^Chain_State) {
	running_total: i64 = 0
	for i in 0 ..< len(cs.active_chain) {
		entry, found := cs.block_index.entries[cs.active_chain[i]]
		if !found { continue }
		// Genesis is never connected (num_tx stays 0) but is one transaction.
		running_total += i == 0 ? i64(max(entry.num_tx, 1)) : i64(entry.num_tx)
		entry.chain_tx = running_total
	}
}

// Estimated total transactions in the chain right now, extrapolated from the
// params anchor (Bitcoin Core's chainTxData approach). Returns 0 when the
// network has no anchor (regtest).
estimated_total_chain_tx :: proc(params: ^consensus.Chain_Params, now: i64) -> f64 {
	if params.assumed_chain_tx <= 0 { return 0 }
	extra := f64(max(now - params.assumed_chain_tx_time, 0)) * params.assumed_tx_rate
	return f64(params.assumed_chain_tx) + extra
}

// Verification progress in [0,1]. Uses the transaction-based estimate (block
// counts misestimate work by ~40x across eras) but caps it at the fraction of
// blocks actually connected: you can never be "more done" than the blocks
// you've downloaded. That cap keeps the bar honest for mainnet (where tx_p is
// the smaller, work-weighted value) AND smooth for spam-heavy testnet4/signet
// (where the tip holds more txs than the hardcoded anchor claims for the whole
// chain, so tx_p would otherwise race to 100% and snap back). Both terms are
// monotonic, so their min never moves backward. No anchor (regtest) → blocks.
verification_progress :: proc(cs: ^Chain_State, now: i64) -> f64 {
	tip_hash, tip_height := chain_tip(cs)
	if tip_height < 0 { return 0 }
	header_h := cs.block_index.best_header != nil ? cs.block_index.best_header.height : tip_height
	block_ratio := header_h > 0 ? clamp(f64(tip_height) / f64(header_h), 0, 1) : 1

	total := estimated_total_chain_tx(cs.params, now)
	if total <= 0 { return block_ratio }
	entry, found := cs.block_index.entries[tip_hash]
	if !found { return block_ratio }
	tx_p := clamp(f64(entry.chain_tx) / total, 0, 1)
	return min(tx_p, block_ratio)
}

// Core's ChainstateManager::GuessVerificationProgress, a line port: what
// getblockchaininfo reports as verificationprogress. (verification_progress
// above is the dashboard's monotonic variant.)
guess_verification_progress :: proc(cs: ^Chain_State, entry: ^Block_Index_Entry, now: i64) -> f64 {
	if entry == nil || entry.chain_tx == 0 { return 0 }
	p := cs.params
	block_time := i64(entry.timestamp)
	best := cs.block_index.best_header
	if best != nil && abs(now - block_time) <= 2 * 60 * 60 && best.height >= entry.height {
		// The header chain is known to be recent: count the blocks left
		// instead of trusting the miner-set timestamp, so the value is
		// quantized close to 1.0.
		block_time = now - i64(best.height - entry.height) * i64(p.target_spacing)
	}
	total: f64
	if entry.chain_tx <= p.assumed_chain_tx {
		total = f64(p.assumed_chain_tx) + f64(now - p.assumed_chain_tx_time) * p.assumed_tx_rate
	} else {
		total = f64(entry.chain_tx) + f64(now - block_time) * p.assumed_tx_rate
	}
	return min(f64(entry.chain_tx) / total, 1.0)
}

// Cumulative txs at the current tip (0 if unavailable).
chain_tx_at_tip :: proc(cs: ^Chain_State) -> i64 {
	tip_hash, tip_height := chain_tip(cs)
	if tip_height < 0 { return 0 }
	if entry, found := cs.block_index.entries[tip_hash]; found { return entry.chain_tx }
	return 0
}

// Total bytes of block/undo flat files plus the chainstate DB on disk.
// Walks file sizes (a few thousand stat calls) — call sparingly.
disk_usage :: proc(cs: ^Chain_State) -> i64 {
	total: i64 = 0
	for fn in u32(0) ..= cs.block_db.files.current_file {
		total += storage.flat_file_size(&cs.block_db.files, fn)
	}
	for fn in u32(0) ..= cs.undo_files.current_file {
		total += storage.flat_file_size(&cs.undo_files, fn)
	}
	total += storage.ldb_dir_size(&cs.store)
	return total
}
