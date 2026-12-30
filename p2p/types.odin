package p2p

import crypto "../crypto"

Hash256 :: crypto.Hash256
HASH_ZERO :: crypto.HASH_ZERO

Net_Error :: enum {
	None,
	Connection_Failed,
	Handshake_Failed,
	Timeout,
	Bad_Message,
	Peer_Disconnected,
	Too_Many_Peers,
	Protocol_Violation,
	Send_Failed,
}

Peer_State :: enum {
	Connecting,
	V2_Handshake,     // BIP324: v2 key exchange in progress
	Version_Sent,
	Handshake_Complete,
	Active,
	Disconnected,
}

Peer_Id :: distinct u64

// BIP133/339: relay queue item with wtxid + fee rate for filtering.
Relay_Item :: struct {
	txid:         Hash256,
	wtxid:        Hash256,
	fee_rate_kvb: i64,
}

// DNS seed hostnames per network.
MAINNET_SEEDS :: [4]string {
	"seed.bitcoin.sipa.be",
	"dnsseed.bluematt.me",
	"dnsseed.bitcoin.dashjr-list-of-hierarchical-deterministic-wallets.org",
	"seed.bitcoinstats.com",
}
TESTNET3_SEEDS :: [3]string {
	"testnet-seed.bitcoin.jonasschnelli.ch",
	"seed.tbtc.petertodd.net",
	"seed.testnet.bitcoin.sprovoost.nl",
}
TESTNET4_SEEDS :: [2]string{
	"seed.testnet4.bitcoin.sprovoost.nl",
	"seed.testnet4.wiz.biz",
}
REGTEST_SEEDS :: [0]string{}
SIGNET_SEEDS :: [2]string{
	"seed.signet.bitcoin.sprovoost.nl",
	"seed.dlsouza.lol",
}

// eCash (ECX) mainnet seeds — ecash-com/bitcoin kernel/chainparams.cpp.
ECASH_SEEDS :: [5]string{
	"seed.ecash.ninja",
	"seed.bip300.xyz",
	"seed.ecash.drivecha.in",
	"seed.ecash.zuexeuz.net",
	"seed.ecash.eu.com",
}

// The public eCash Signet has one published node (drivechain.dev/config).
ECASH_SIGNET_SEEDS :: [1]string{"node.signet.drivechain.info"}

DEFAULT_PORT_ECASH    :: 8533
CONNECT_ONLY_RETRY_SECS :: 10 // redial interval for a dropped --connect peer
DEFAULT_PORT_MAINNET  :: 8333
DEFAULT_PORT_TESTNET3 :: 18333
DEFAULT_PORT_TESTNET4 :: 48333
DEFAULT_PORT_REGTEST  :: 18444
DEFAULT_PORT_SIGNET   :: 38333

MAX_OUTBOUND_FULL_RELAY     :: 8
DEFAULT_MAX_CONNECTIONS     :: 125
INBOUND_HANDSHAKE_TIMEOUT   :: 60  // seconds before disconnecting inbound peers stuck in handshake
// App-level socket deadlines, enforced in the 1 Hz conn_manager tick instead of
// via nbio's per-op timeouts. nbio implements those as io_uring LINKED timeouts,
// whose completion errno is kernel-dependent — a bleeding-edge kernel (7.0.0,
// Ubuntu 26.06) returns an errno nbio's link_timeout_callback panics on, crashing
// the node under load (2026-07-17). Enforcing the deadlines ourselves avoids the
// fragile linked-timeout path entirely (works on any kernel). Values match the
// former nbio timeouts / Bitcoin Core.
DIAL_TIMEOUT_SECS           :: 5     // give up on a connect that never completes
PEER_INACTIVITY_TIMEOUT_SECS:: 1200  // drop a peer silent this long (Core TIMEOUT_INTERVAL, 20 min)
SEND_TIMEOUT_SECS           :: 30    // drop a peer with a send stuck in-flight this long
MAX_HEADERS_PER_MSG         :: 2000
MAX_BLOCKS_PER_PEER         :: 16   // Bitcoin Core: 16 per peer max
MAX_USER_AGENT_LENGTH       :: 256  // Bitcoin Core MAX_SUBVERSION_LENGTH
VERSION_HANDSHAKE_TIMEOUT_SECS :: 60 // Bitcoin Core: version/verack must complete within 60s of connecting
MAX_BLOCKTXN_DEPTH          :: 10   // Bitcoin Core: getblocktxn only served this close to the tip
SEND_QUEUE_SOFT_LIMIT       :: 4 * 1024 * 1024   // stop feeding block responses above this many queued bytes
MAX_SEND_QUEUE_BYTES        :: 128 * 1024 * 1024 // hard cap per peer; exceeding it disconnects
MAX_PENDING_GETDATA_BLOCKS  :: 50_000            // one max-size getdata worth of unserved block requests
// Never request a block whose height is more than this far ahead of the
// connected tip (Bitcoin Core's BLOCK_DOWNLOAD_WINDOW). Bounds how far out of
// order blocks land in the flat files when connect stalls on a straggler, so
// blk*.dat stays reorderable by Core-compatible readers (electrs, etc.).
BLOCK_DOWNLOAD_WINDOW       :: 1024
MIN_BLOCKS_PER_PEER         :: 4
PEER_TRIAL_BLOCKS           :: 8
PEER_TRIAL_SECS             :: 30
PING_INTERVAL_SECS          :: 120
HANDSHAKE_TIMEOUT_SECS      :: 10
STALE_TIP_SECS              :: 600
BLOCK_STALL_TIMEOUT_DEFAULT :: 10  // Seconds before disconnecting a stalling peer
TIP_BLOCK_RACE_SECS         :: 3   // Seconds before racing tip blocks to a faster peer
STALL_CHECK_INTERVAL_SECS   :: 1
TIP_BLOCK_REFETCH_SECS      :: 30  // In_Sync: an announced block not delivered in this long is asked of another peer
// Cap on block bytes staged in RAM ahead of the tip. The 1024-block window
// alone allows ~4 GB of maximum-size blocks.
MAX_STAGED_BLOCK_BYTES      :: 1024 * 1024 * 1024
HEADER_REQUEST_TIMEOUT_SECS :: 60
HEADER_REFRESH_SECS         :: 120  // Periodic getheaders while In_Sync
IDLE_HEADER_RETRY_SECS      :: 30   // Idle with peers connected: restart header sync
COMPACT_BLOCK_VERSION       :: u64(2) // v2 = wtxid-based short IDs (BIP152)
COMPACT_BLOCK_TIMEOUT       :: 10     // seconds before fallback to full block
V2_HANDSHAKE_TIMEOUT_SECS   :: 5      // seconds before v2 → v1 fallback

// Protocol version gates for feature messages (Bitcoin Core net_processing
// parity). Sending these to older peers is a protocol violation — strict
// clients (electrs parses an 8-command allowlist) disconnect outright.
SENDHEADERS_VERSION :: 70012 // BIP130
FEEFILTER_VERSION   :: 70013 // BIP133
COMPACT_BLOCKS_VERSION_GATE :: 70014 // BIP152
WTXID_RELAY_VERSION :: 70016 // BIP339 (also gates BIP155 sendaddrv2)

// Services flags.
NODE_NETWORK         :: u64(1)
NODE_BLOOM           :: u64(1 << 2)   // BIP111: bloom filter support
NODE_WITNESS         :: u64(1 << 3)
NODE_COMPACT_FILTERS :: u64(1 << 6)
NODE_NETWORK_LIMITED :: u64(1 << 10)
NODE_P2P_V2          :: u64(1 << 11)

// Our advertised services (base — compact filters and P2P_V2 added at runtime if enabled).
LOCAL_SERVICES :: NODE_NETWORK | NODE_NETWORK_LIMITED | NODE_WITNESS

// --- Node status snapshot (for --gui and future getnodestatus RPC) ---
//
// The P2P thread fills this under status_mutex once per second in
// _on_periodic_timer; the GUI thread reads a copy at render time. Fixed-size
// buffers throughout — populating the snapshot never allocates.

STATUS_MAX_PEERS :: 128 // covers the full --maxconnections=125 budget; GUI list scrolls

Peer_Status :: struct {
	id:               Peer_Id,
	address:          [64]byte,
	addr_len:         int,
	user_agent:       [96]byte,
	agent_len:        int,
	state:            Peer_State,
	inbound:          bool,
	start_height:     i32,
	bytes_sent:       i64,
	bytes_recv:       i64,
	blocks_delivered: int,
	blocks_in_flight: int,
	throughput:       f64, // blocks/sec since tracking began
	last_recv_secs:   i64, // seconds since last message from this peer
}

Node_Status :: struct {
	// Chain
	chain_height:      int,
	best_header:       int,
	tip_hash:          Hash256,

	// Sync
	sync_state:        Sync_State,
	blocks_remaining:  int,
	blocks_in_flight:  int,
	verification_pct:  f64, // txs verified / estimated chain total (0..1)
	eta_secs:          i64, // estimated seconds to full sync (0 = unknown/at tip)
	blocks_per_sec:    f64, // wall-clock sync throughput over ~2-min window (0 = unknown)

	// Peers
	peer_count:        int,
	peers:             [STATUS_MAX_PEERS]Peer_Status,

	// Mempool
	mempool_count:     int,
	mempool_vbytes:    int,

	// UTXO cache
	utxo_cache_count:  int,
	utxo_cache_bytes:  int,
	utxo_cache_budget: int,

	// Last profile window (cumulative since last 1000-block log)
	prof_blocks:       int,
	prof_ms_per_block: f64,
	prof_read_pct:     f64,
	prof_prefetch_pct: f64,
	prof_valid_pct:    f64,
	prof_utxo_pct:     f64,
	prof_scripts_pct:  f64,
	prof_undo_pct:     f64,
	prof_index_pct:    f64, // index-write share (addr/tx/filter indexes)

	// Wallet backend (address index + Esplora). All zero/off when
	// --index-addresses is disabled; the GUI/TUI hide the panel in that case.
	addr_index_on:     bool,
	addr_index_height: int,      // best-indexed height (== tip when synced; -1 if off)
	addr_index_bytes:  i64,      // addrindex/ LevelDB size on disk (refreshed ~1/min)
	esplora_on:        bool,
	esplora_addr:      [24]byte, // "ip:port" (fixed buf; the snapshot is copied)
	esplora_addr_len:  int,
	esplora_requests:  i64,      // Esplora REST requests served since start

	// System
	uptime_secs:       i64,
	disk_usage:        i64, // blk+rev+chainstate bytes on disk (refreshed ~1/min)
	disk_write_bytes:  i64, // process-cumulative bytes written (from /proc/self/io); GUI derives MB/s
	total_bytes_sent:  i64, // lifetime P2P traffic (GUI derives rates)
	total_bytes_recv:  i64,
	// UTXO flush in progress (snapshot freezes while it runs — see get_status)
	halt_height:       int,    // >0: block validation is stuck at this height
	halt_reason:       [24]byte, // error name, fixed buf (snapshot is copied)
	halt_reason_len:   int,
	flushing:          bool,
	flush_total:       int,
	flush_progress:    int,

	// Boot / warmup progress. Only populated by the getnodestatus warmup path
	// (the node is still recovering / connecting pending blocks / building an
	// index) so a REMOTE dashboard can show what it is doing instead of a blank
	// spinner. `starting_up` gates the boot screen in the gui/tui renderers.
	// The in-process --gui/--tui use gui.run_boot + chain.Boot_* directly and
	// never set these. All zero once the node is ready.
	starting_up:       bool,
	boot_stage:        [64]byte, // human phase label, fixed buf (copied)
	boot_stage_len:    int,
	boot_height:       int,      // block height the boot phase is at
	boot_target:       int,      // frontier it is climbing toward (0 = unknown)
	rollback_done:     int,      // crash-recovery rollback progress
	rollback_total:    int,
}
