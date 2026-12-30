package chain

import "core:sync"

// The node lock — Forseti's equivalent of Bitcoin Core's cs_main.
//
// The P2P thread is the chain-state writer: it connects blocks, flushes and
// evicts the coins cache, mutates the mempool and creates/frees peers. RPC and
// Esplora handlers run on their own threads (one per connection) and read —
// and in places write — the very same structures: coins_cache_get inserts
// into the cache map on a miss, sendrawtransaction mutates the mempool,
// generate* connects blocks, getpeerinfo walks the peer map. With no lock
// between them, any RPC call racing a block connect could rehash a map under
// a reader, read a coin script out of an arena that eviction had just
// destroyed, or follow a peer pointer that had been freed.
//
// Rule: every P2P event-loop callback and every RPC/Esplora request that
// touches chain state, the mempool or the peer list holds this lock for its
// duration. The few RPCs that WAIT for the P2P thread (submitblock,
// pruneblockchain, waitfor*) must not hold it while waiting — they take it
// only around their own chain-state reads.
//
// Lock order: node lock FIRST, then any of the small leaf mutexes
// (control/relay/ban/status/addr-manager/event-loop). Never the reverse.
// Script-verification workers and the background flush thread never take it.
//
// Recursive, so a handler that calls another locked helper is safe.
@(private = "file")
_node_lock: sync.Recursive_Mutex

node_lock :: proc() {
	sync.recursive_mutex_lock(&_node_lock)
}

node_unlock :: proc() {
	sync.recursive_mutex_unlock(&_node_lock)
}

// Non-blocking attempt (tests, diagnostics).
node_try_lock :: proc() -> bool {
	return sync.recursive_mutex_try_lock(&_node_lock)
}
