package rpc

import "base:intrinsics"
import "core:encoding/base64"
import "core:encoding/json"
import "core:fmt"
import "core:log"
import "core:strconv"
import "core:strings"
import "core:sys/posix"
import "core:sync"
import "core:thread"
import "core:time"
import tcp "core:net"

import "../chain"
import "../consensus"
import "../mempool"
import "../p2p"

RPC_Server :: struct {
	listener:     tcp.TCP_Socket,
	chain:        ^chain.Chain_State,
	mp:           ^mempool.Mempool,
	params:       ^consensus.Chain_Params,
	cm:           ^p2p.Conn_Manager,
	running:      bool,
	stop_requested: bool, // per-connection copy: `stop` was dispatched; the serve loop acts after replying
	stopped:      bool, // set once by the first rpc_server_stop (atomic CAS); makes stop idempotent
	port:         int,
	start_time:   i64,
	data_dir:     string,
	rpc_user:     string,
	rpc_password: string,
	_current_id:  json.Value, // tracks request id for current dispatch (per-connection copy)
	logger:       log.Logger, // captured at init; connection threads adopt it
	conn_mutex:   sync.Mutex,
	conns:        map[tcp.TCP_Socket]bool, // open client sockets, force-closed on stop
	shared:       ^RPC_Server, // per-connection copies point back at the real server
	bind_addr:    tcp.IP4_Address,   // --rpcbind (default loopback)
	bind_set:     bool,              // 0.0.0.0 is a valid bind — can't use the zero value as "unset"
	allow_nets:   [dynamic]Allow_Net, // --rpcallowip CIDRs (loopback always allowed)
	// Warmup gate. While set, the server is up and bound but the node is still
	// booting (crash recovery, connecting pending blocks, index catch-up): every
	// method returns In_Warmup (-28) EXCEPT the boot-status whitelist, and
	// getnodestatus answers from the chain.Boot_* globals without touching the
	// still-mutating chainstate. Written by the node thread (set at init, cleared
	// by rpc_server_set_ready once fully initialized); read atomically by the
	// per-connection dispatchers via the canonical `shared` server.
	warmup:       bool,
	rest_enabled: bool,     // --rest: serve GET /rest/… without authentication (Core's -rest)
	deprecated_gbt: bool,   // --deprecatedrpc=getblocktemplate (eCash: serve templates without the bip300301 rule)
	zmq_types:    []string, // configured ZMQ publishers, for getzmqnotifications ("pubhashblock", …)
	zmq_addrs:    []string,
	dbcache_mb:   int, // shown in the warmup status (chainstate budget not read yet)
	prune_mb:     int, // shown in the warmup status (chain.prune_target not read yet)
}

Allow_Net :: struct {
	net:  u32, // network byte order as big-endian u32
	mask: u32,
}

// Parse "a.b.c.d" or "a.b.c.d/nn" into an allow entry.
rpc_parse_allowip :: proc(s: string) -> (Allow_Net, bool) {
	addr_part := s
	bits := 32
	if slash := strings.index_byte(s, '/'); slash >= 0 {
		addr_part = s[:slash]
		n, n_ok := strconv.parse_int(s[slash + 1:])
		if !n_ok || n < 0 || n > 32 {
			return {}, false
		}
		bits = n
	}
	addr, addr_ok := tcp.parse_ip4_address(addr_part)
	if !addr_ok {
		return {}, false
	}
	ip := u32(addr[0]) << 24 | u32(addr[1]) << 16 | u32(addr[2]) << 8 | u32(addr[3])
	mask := bits == 0 ? u32(0) : u32(0xffffffff) << uint(32 - bits)
	return Allow_Net{net = ip & mask, mask = mask}, true
}

_addr_allowed :: proc(srv: ^RPC_Server, addr: tcp.Address) -> bool {
	ip4, is_ip4 := addr.(tcp.IP4_Address)
	if !is_ip4 {
		return false // IPv6 sources not supported by the allowlist yet
	}
	if ip4[0] == 127 {
		return true // loopback always allowed
	}
	ip := u32(ip4[0]) << 24 | u32(ip4[1]) << 16 | u32(ip4[2]) << 8 | u32(ip4[3])
	for a in srv.allow_nets {
		if ip & a.mask == a.net {
			return true
		}
	}
	return false
}

// Loopback-only server, but bound so a misbehaving client can't exhaust fds.
MAX_RPC_CONNECTIONS :: 32

// Initialize the RPC server with references to chain state and mempool.
rpc_server_init :: proc(srv: ^RPC_Server, cs: ^chain.Chain_State, mp: ^mempool.Mempool, params: ^consensus.Chain_Params, port: int, cm: ^p2p.Conn_Manager = nil, data_dir: string = "", rpc_user: string = "", rpc_password: string = "", warmup: bool = false, dbcache_mb: int = 0, prune_mb: int = 0) {
	srv.chain = cs
	srv.mp = mp
	srv.params = params
	Ecash_Script_Types = params != nil && params.ecash_rules
	srv.port = port
	srv.cm = cm
	srv.data_dir = data_dir
	srv.rpc_user = rpc_user
	srv.rpc_password = rpc_password
	srv.running = false
	srv.start_time = time.to_unix_seconds(time.now())
	srv.logger = context.logger
	srv.conns = make(map[tcp.TCP_Socket]bool)
	srv.shared = nil
	srv.warmup = warmup
	srv.dbcache_mb = dbcache_mb
	srv.prune_mb = prune_mb
}

// Wire the mempool pointer in after it is initialized (the server can be started
// in warmup mode before the mempool exists; mempool methods stay gated by the
// warmup whitelist until then). Publish it before clearing warmup.
rpc_server_set_mempool :: proc(srv: ^RPC_Server, mp: ^mempool.Mempool) {
	intrinsics.atomic_store(&srv.mp, mp)
}

// Wire the connection manager in after P2P init (the server can start before it
// exists). Atomic so warmup-phase getnodestatus polls that refresh cm from the
// canonical server don't race the plain store.
rpc_server_set_cm :: proc(srv: ^RPC_Server, cm: ^p2p.Conn_Manager) {
	intrinsics.atomic_store(&srv.cm, cm)
}

// Clear the warmup gate: the node is fully initialized (recovery done, pending
// blocks connected, indexes caught up, P2P wired). After this the normal
// dispatch path serves every method. Call LAST, once cs/mp/cm are all live.
rpc_server_set_ready :: proc(srv: ^RPC_Server) {
	intrinsics.atomic_store(&srv.warmup, false)
}

// True while the node is still booting. Read the canonical server (per-connection
// copies snapshot the struct at accept time, so a flip mid-connection would be
// missed) with an atomic load.
_in_warmup :: proc(srv: ^RPC_Server) -> bool {
	target := srv.shared != nil ? srv.shared : srv
	return intrinsics.atomic_load(&target.warmup)
}

// Apply --rpcbind/--rpcallowip. Refuses a non-loopback bind without an
// allowlist (Core parity — an open RPC port guarded only by auth is a
// footgun). Call before rpc_server_start.
rpc_server_configure_network :: proc(srv: ^RPC_Server, bind: string, allow_ips: []string) -> bool {
	for a in allow_ips {
		entry, ok := rpc_parse_allowip(a)
		if !ok {
			log.errorf("Invalid --rpcallowip value: %s", a)
			return false
		}
		append(&srv.allow_nets, entry)
	}
	if bind != "" {
		addr, ok := tcp.parse_ip4_address(bind)
		if !ok {
			log.errorf("Invalid --rpcbind address: %s (IPv4 only)", bind)
			return false
		}
		if addr != tcp.IP4_Loopback && len(srv.allow_nets) == 0 {
			log.error("--rpcbind set to a non-loopback address without --rpcallowip — refusing to start")
			return false
		}
		srv.bind_addr = addr
		srv.bind_set = true
	}
	return true
}

// Bind the TCP socket and start listening.
rpc_server_start :: proc(srv: ^RPC_Server) -> bool {
	bind := srv.bind_addr
	if !srv.bind_set {
		bind = tcp.IP4_Loopback
	}
	endpoint := tcp.Endpoint {
		address = bind,
		port    = srv.port,
	}

	socket, err := tcp.listen_tcp(endpoint)
	if err != nil {
		log.errorf("Failed to listen on %v port %d: %v", bind, srv.port, err)
		return false
	}
	if bind != tcp.IP4_Loopback {
		log.warnf("RPC listening on %v:%d — restricted to loopback + %d rpcallowip subnet(s)", bind, srv.port, len(srv.allow_nets))
	}

	srv.listener = socket
	srv.running = true
	return true
}

// Stop the RPC server and close the listener socket. Callable from a
// per-connection server copy (the `stop` handler) — acts on the real server.
rpc_server_stop :: proc(srv: ^RPC_Server) {
	target := srv.shared != nil ? srv.shared : srv
	target.running = false
	// IDEMPOTENT: stop is reached from several places on every shutdown (the
	// `stop` handler or the signal handler, then main after joining P2P, then a
	// defer). Each extra call used to close(listener) AGAIN — by then the kernel
	// has handed that fd number to someone else (P2P is still connecting blocks,
	// LevelDB opens a new table file), so the second close silently closed
	// LevelDB's file and the final UTXO flush failed with "Bad file descriptor"
	// (reproduced on signet, 2026-12-29). Only the first caller may touch it.
	if _, first := sync.atomic_compare_exchange_strong(&target.stopped, false, true); !first {
		return
	}
	// Wake the accept loop. close() alone does NOT interrupt a blocked
	// accept() in another thread on Linux (POSIX leaves it undefined; macOS
	// happens to wake it), so shutdown would hang joining the RPC thread. A
	// throwaway self-connection unblocks the accept — it returns our dummy
	// client, the loop sees running=false, and exits.
	addr := tcp.IP4_Loopback
	if target.bind_set && target.bind_addr != (tcp.IP4_Address{0, 0, 0, 0}) {
		addr = target.bind_addr
	}
	if dummy, derr := tcp.dial_tcp(tcp.Endpoint{address = addr, port = target.port}); derr == nil {
		tcp.close(dummy)
	}
	tcp.close(target.listener)
}

// Accept loop: each connection gets its own thread serving keep-alive
// requests until the client disconnects (Bitcoin Core behavior — electrs
// and bitcoin-cli hold persistent connections; a single-threaded loop would
// let one client starve all others, including the GUI's getnodestatus poll).
rpc_server_run :: proc(srv: ^RPC_Server) {
	for srv.running {
		client, source, accept_err := tcp.accept_tcp(srv.listener)
		if accept_err != nil {
			if !srv.running {
				break
			}
			continue
		}
		// Woken by the shutdown self-connection (rpc_server_stop) — don't serve
		// it, just exit the loop so the thread can be joined.
		if !srv.running {
			tcp.close(client)
			break
		}

		// --rpcallowip filter (loopback always passes).
		if !_addr_allowed(srv, source.address) {
			tcp.close(client)
			continue
		}

		sync.mutex_lock(&srv.conn_mutex)
		too_many := len(srv.conns) >= MAX_RPC_CONNECTIONS
		if !too_many {
			srv.conns[client] = true
		}
		sync.mutex_unlock(&srv.conn_mutex)
		if too_many {
			tcp.close(client)
			continue
		}

		arg := new(_Conn_Arg)
		arg.srv = srv
		arg.client = client
		thread.create_and_start_with_data(rawptr(arg), _serve_connection, self_cleanup = true)
	}

	// Unblock remaining client threads, then DRAIN: node teardown follows
	// right after this returns, and a handler still reading LevelDB when the DB
	// closes is a use-after-free inside leveldb (chainstate corruption risk).
	// Threads deregister themselves; bound the wait so a wedged handler can't
	// hold shutdown hostage.
	//
	// shutdown(), NOT close(): (1) close() from another thread does not wake a
	// blocked recv() on Linux, shutdown() does (recv returns 0); (2) each
	// connection thread closes its own socket on exit — closing here too is a
	// double close, and the second one lands on whatever reused the fd number.
	// The fd stays owned by its thread; holding conn_mutex guarantees it is
	// still open here (the thread deregisters under the same mutex BEFORE it
	// closes).
	sync.mutex_lock(&srv.conn_mutex)
	for s in srv.conns {
		tcp.shutdown(s, .Both)
	}
	sync.mutex_unlock(&srv.conn_mutex)
	for _ in 0 ..< 500 {
		sync.mutex_lock(&srv.conn_mutex)
		remaining := len(srv.conns)
		sync.mutex_unlock(&srv.conn_mutex)
		if remaining == 0 {
			break
		}
		time.sleep(10 * time.Millisecond)
	}
}

_Conn_Arg :: struct {
	srv:    ^RPC_Server,
	client: tcp.TCP_Socket,
}

// Serve one client connection: keep-alive request loop, one request at a
// time. Runs on its own thread with a shallow per-connection copy of the
// server so _current_id is private (everything else is shared pointers).
_serve_connection :: proc(data: rawptr) {
	arg := cast(^_Conn_Arg)data
	shared := arg.srv
	client := arg.client
	free(arg)

	context.logger = shared.logger
	local := shared^
	local.shared = shared

	defer {
		sync.mutex_lock(&shared.conn_mutex)
		delete_key(&shared.conns, client)
		sync.mutex_unlock(&shared.conn_mutex)
		tcp.close(client)
	}

	authenticated := false
	for shared.running {
		// Each connection thread has its own default temp allocator; requests
		// (JSON parse + response build) live entirely in it.
		free_all(context.temp_allocator)

		// A connection that has not yet sent one authenticated request gets
		// HTTP_REQUEST_TIMEOUT_MS to do so; after that it may idle (keep-alive
		// clients such as electrs hold a connection open between calls).
		head, ok := _http_read_head(client, authenticated ? -1 : HTTP_REQUEST_TIMEOUT_MS)
		if !ok {
			return // client closed (normal keep-alive end), timeout, or oversized header
		}
		// The read can block for hours on an idle keep-alive connection; the
		// server may have stopped meanwhile and teardown may be under way.
		// Never start a handler after stop.
		if !shared.running {
			return
		}
		// REST (GET /rest/…) is a separate, unauthenticated interface; when it
		// is disabled the answer is 404, never an auth challenge.
		if method, target, rl_ok := _http_request_line(head.headers); rl_ok && method == "GET" && strings.has_prefix(target, "/rest/") {
			_serve_rest(&local, client, target)
			return
		}
		// Authenticate from the headers alone, BEFORE reading the body: an
		// unauthenticated client must not be able to make us buffer 32 MiB.
		if len(shared.rpc_user) > 0 && !_check_auth(&local, _parse_authorization(head.headers)) {
			_send_http_401(client)
			return
		}
		authenticated = true
		want_close := _parse_connection_close(head.headers)
		body, body_ok := _http_read_body(client, &head, head.content_length)
		if !body_ok {
			return
		}
		resp_bytes := _handle_body(&local, body)
		sent := _send_http_response(client, resp_bytes, want_close || local.stop_requested)
		if local.stop_requested {
			// `stop` was called on this connection: reply first (above), then stop.
			// The flag is what stops the node as a whole (main's wait loop,
			// the P2P tick, a boot still in progress).
			chain.request_shutdown()
			rpc_server_stop(&local)
			if local.cm != nil {
				p2p.conn_manager_shutdown(local.cm)
			}
			return
		}
		if !sent {
			return
		}
		if want_close {
			return // client asked for Connection: close — honor it
		}
	}
}

// Parse and dispatch one HTTP body: either a single JSON-RPC request or a
// batch (JSON array of requests → JSON array of responses, same order), as
// sent by bitcoincore-rpc batch clients like electrs.
_handle_body :: proc(srv: ^RPC_Server, body: []byte) -> []byte {
	parsed: json.Value
	parse_err: json.Error = .Illegal_Character
	if _json_depth_ok(body) {
		parsed, parse_err = json.parse(body, parse_integers = true, allocator = context.temp_allocator)
	}
	if parse_err != nil {
		resp := _make_error(.Parse_Error, "Parse error", json.Value(nil))
		return _format_response(resp, context.temp_allocator)
	}

	if arr, is_batch := parsed.(json.Array); is_batch {
		b := strings.builder_make(context.temp_allocator)
		strings.write_byte(&b, '[')
		for elem, i in arr {
			if i > 0 {
				strings.write_byte(&b, ',')
			}
			req, req_err := _request_from_value(elem)
			if req_err != nil {
				resp := _make_error(req_err, "Invalid request", json.Value(nil))
				strings.write_bytes(&b, _format_response(resp, context.temp_allocator))
			} else {
				srv._current_id = req.id
				strings.write_bytes(&b, _dispatch_formatted(srv, req))
			}
		}
		strings.write_byte(&b, ']')
		return transmute([]byte)strings.to_string(b)
	}

	req, req_err := _request_from_value(parsed)
	if req_err != nil {
		resp := _make_error(req_err, "Invalid request", json.Value(nil))
		return _format_response(resp, context.temp_allocator)
	}
	srv._current_id = req.id
	return _dispatch_formatted(srv, req)
}

// Dispatch AND serialize under the node lock. The result tree may still point
// into node-owned memory (a peer's user agent, a mempool entry's bytes), so it
// has to be turned into response text before the lock is released — otherwise
// the P2P thread can free that memory between dispatch and serialization.
_dispatch_formatted :: proc(srv: ^RPC_Server, req: RPC_Request) -> []byte {
	// NOTE: the unlock must be deferred at PROCEDURE scope. A `defer` written
	// inside the `if` block runs when that block ends — which released the
	// lock before the handler ran, so no RPC was ever actually serialized
	// against the P2P thread (found 2026-12-30: an invalidateblock raced the
	// sync's block connects and corrupted the UTXO set).
	locked := !_runs_without_node_lock(req.method)
	if locked {
		chain.node_lock()
	}
	defer if locked {
		chain.node_unlock()
	}
	resp := _dispatch_method(srv, req)
	return _format_response(resp, context.temp_allocator, req.v2)
}

// --- HTTP request limits (shared by the JSON-RPC and Esplora servers) ---
//
// Everything here runs BEFORE authentication, on one of a small fixed number
// of connection threads, so each bound is a denial-of-service bound: without
// them a single unauthenticated client could grow a header buffer without
// limit, announce a multi-gigabyte body, or just open every connection slot
// and say nothing, locking the operator out of their own node.
MAX_HTTP_HEADER_BYTES    :: 8192              // Core: MAX_HEADERS_SIZE
MAX_HTTP_BODY_BYTES      :: 32 * 1024 * 1024  // Core: MAX_SIZE (0x02000000)
HTTP_REQUEST_TIMEOUT_MS  :: 30_000            // Core: -rpcservertimeout
MAX_JSON_DEPTH           :: 512               // the parser recurses per nesting level

_Http_Head :: struct {
	buf:            [dynamic]byte, // everything received so far (temp allocator)
	headers:        string,        // header block (without the terminator)
	body_start:     int,
	content_length: int,           // -1: none given
}

// recv with a deadline. wait_ms < 0: wait for as long as it takes (an idle
// keep-alive connection that has already authenticated). Uses poll() rather
// than SO_RCVTIMEO so the limit can differ per phase of the same socket.
_recv_timed :: proc(socket: tcp.TCP_Socket, dst: []byte, wait_ms: int) -> (n: int, ok: bool) {
	if wait_ms >= 0 {
		pfd := posix.pollfd{fd = posix.FD(socket), events = {.IN}}
		for {
			r := posix.poll(&pfd, 1, i32(wait_ms))
			if r > 0 { break }
			if r == 0 { return 0, false } // timed out
			if posix.errno() != .EINTR { return 0, false }
		}
	}
	got, err := tcp.recv_tcp(socket, dst)
	if err != nil || got == 0 {
		return 0, false
	}
	return got, true
}

// Read one request's header block. `idle_ms` bounds the wait for the FIRST
// byte (-1 = unbounded); once a request has started, the whole header must
// arrive within HTTP_REQUEST_TIMEOUT_MS and within MAX_HTTP_HEADER_BYTES.
// Accepts BOTH the CRLF terminator (\r\n\r\n) and a bare-LF one (\n\n):
// Bitcoin Core's HTTP server is lenient, and clients like electrs send
// LF-only requests — requiring CRLF hung them forever.
_http_read_head :: proc(socket: tcp.TCP_Socket, idle_ms: int) -> (head: _Http_Head, ok: bool) {
	head.buf = make([dynamic]byte, 0, 4096, context.temp_allocator)
	recv_buf: [4096]byte
	started: time.Tick
	scanned := 0

	for {
		wait := idle_ms
		if len(head.buf) > 0 {
			left := HTTP_REQUEST_TIMEOUT_MS - int(time.duration_milliseconds(time.tick_since(started)))
			if left <= 0 { return head, false }
			wait = left
		}
		n := _recv_timed(socket, recv_buf[:], wait) or_return
		if len(head.buf) == 0 { started = time.tick_now() }
		append(&head.buf, ..recv_buf[:n])

		// Resume the terminator search where the last one stopped (it used to
		// rescan from byte 0 after every read).
		buf := head.buf[:]
		for i := max(scanned - 3, 0); i + 1 < len(buf); i += 1 {
			term := 0
			if buf[i] == '\n' && buf[i + 1] == '\n' {
				term = 2
			} else if i + 3 < len(buf) && buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n' {
				term = 4
			}
			if term > 0 {
				if i > MAX_HTTP_HEADER_BYTES { return head, false }
				head.headers = string(buf[:i])
				head.body_start = i + term
				head.content_length = _parse_content_length(head.headers)
				return head, true
			}
		}
		scanned = len(buf)
		if scanned > MAX_HTTP_HEADER_BYTES {
			return head, false // no terminator within the header limit
		}
	}
}

// Read the request body announced by the header. Each read must make
// progress within HTTP_REQUEST_TIMEOUT_MS.
_http_read_body :: proc(socket: tcp.TCP_Socket, head: ^_Http_Head, content_length: int) -> (body: []byte, ok: bool) {
	if content_length < 0 || content_length > MAX_HTTP_BODY_BYTES {
		return nil, false
	}
	recv_buf: [16384]byte
	reserve(&head.buf, head.body_start + content_length)
	for len(head.buf) - head.body_start < content_length {
		n := _recv_timed(socket, recv_buf[:], HTTP_REQUEST_TIMEOUT_MS) or_return
		append(&head.buf, ..recv_buf[:n])
	}
	return head.buf[head.body_start:head.body_start + content_length], true
}

// Is the JSON nested no deeper than MAX_JSON_DEPTH? The parser recurses once
// per level, so "[[[[…" a few hundred thousand deep overflows the connection
// thread's stack and takes the whole node down.
_json_depth_ok :: proc(body: []byte) -> bool {
	depth := 0
	in_string := false
	for i := 0; i < len(body); i += 1 {
		c := body[i]
		if in_string {
			if c == '\\' { i += 1 } else if c == '"' { in_string = false }
			continue
		}
		switch c {
		case '"': in_string = true
		case '[', '{':
			depth += 1
			if depth > MAX_JSON_DEPTH { return false }
		case ']', '}':
			depth -= 1
		}
	}
	return true
}

// Did the client request Connection: close? (until-EOF readers and one-shot
// clients depend on it being honored — a keep-alive-only server hangs them.)
_parse_connection_close :: proc(headers: string) -> bool {
	// Split on bare LF so BOTH CRLF and LF-only requests parse (trim_space below
	// strips any trailing \r). Bitcoin Core is lenient here; electrs sends LF-only.
	lines := strings.split(headers, "\n", context.temp_allocator)
	for line in lines {
		lower := strings.to_lower(line, context.temp_allocator)
		if strings.has_prefix(lower, "connection:") {
			return strings.contains(lower, "close")
		}
	}
	return false
}

// Extract Content-Length value from HTTP headers.
_parse_content_length :: proc(headers: string) -> int {
	// Split on bare LF so BOTH CRLF and LF-only requests parse (trim_space below
	// strips any trailing \r). Bitcoin Core is lenient here; electrs sends LF-only.
	lines := strings.split(headers, "\n", context.temp_allocator)
	for line in lines {
		lower := strings.to_lower(line, context.temp_allocator)
		if strings.has_prefix(lower, "content-length:") {
			val_str := strings.trim_space(line[len("content-length:"):])
			val, ok := strconv.parse_int(val_str)
			if ok {
				return val
			}
		}
	}
	return -1
}

// Extract Authorization header value from HTTP headers.
_parse_authorization :: proc(headers: string) -> string {
	// Split on bare LF so BOTH CRLF and LF-only requests parse (trim_space below
	// strips any trailing \r). Bitcoin Core is lenient here; electrs sends LF-only.
	lines := strings.split(headers, "\n", context.temp_allocator)
	for line in lines {
		lower := strings.to_lower(line, context.temp_allocator)
		if strings.has_prefix(lower, "authorization:") {
			return strings.trim_space(line[len("authorization:"):])
		}
	}
	return ""
}

// Validate HTTP Basic Auth against server credentials.
_check_auth :: proc(srv: ^RPC_Server, auth_header: string) -> bool {
	if !strings.has_prefix(auth_header, "Basic ") {
		return false
	}
	encoded := auth_header[len("Basic "):]

	decoded_bytes, decode_err := base64.decode(encoded, allocator = context.temp_allocator)
	if decode_err != nil {
		return false
	}
	decoded := string(decoded_bytes)

	// Split on first ':' — password may contain colons.
	colon_idx := strings.index_byte(decoded, ':')
	if colon_idx < 0 {
		return false
	}

	user := decoded[:colon_idx]
	pass := decoded[colon_idx + 1:]

	// Constant-time: `==` stops at the first differing byte, which leaks how
	// much of the credential a guess got right.
	return _ct_equal(user, srv.rpc_user) & _ct_equal(pass, srv.rpc_password) == 1
}

// 1 if equal, 0 otherwise; time depends only on the lengths.
_ct_equal :: proc(a, b: string) -> u8 {
	diff := u8(len(a) ~ len(b)) | u8((len(a) ~ len(b)) >> 8)
	for i in 0 ..< len(a) {
		bb: u8 = len(b) > 0 ? b[i % len(b)] : 0
		diff |= a[i] ~ bb
	}
	return diff == 0 ? 1 : 0
}

// Send an HTTP 401 Unauthorized response.
_send_http_401 :: proc(socket: tcp.TCP_Socket) {
	body := "{\"result\":null,\"error\":{\"code\":-32600,\"message\":\"Unauthorized\"},\"id\":null}\n"
	header := fmt.tprintf(
		"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"jsonrpc\"\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		len(body))
	tcp.send_tcp(socket, transmute([]byte)header)
	tcp.send_tcp(socket, transmute([]byte)body)
}

// Send an HTTP 200 response with JSON body. Connection stays open
// (keep-alive) — the per-connection loop serves the next request.
//
// The body gets a trailing '\n', and Content-Length counts it, matching Bitcoin
// Core exactly. Some clients (Blockstream/electrs) read the JSON-RPC response as
// a newline-terminated line and assume Content-Length includes that '\n'
// (expected_length = content_length - 1). Without the newline their line-reader
// blocks forever waiting for it — the node appears to hang mid-response.
_send_http_response :: proc(socket: tcp.TCP_Socket, body: []byte, want_close := false) -> bool {
	conn := want_close ? "close" : "keep-alive"
	header := fmt.tprintf("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: %s\r\n\r\n", len(body) + 1, conn)
	if _, err := tcp.send_tcp(socket, transmute([]byte)header); err != nil {
		return false
	}
	if _, err := tcp.send_tcp(socket, body); err != nil {
		return false
	}
	if _, err := tcp.send_tcp(socket, []byte{'\n'}); err != nil {
		return false
	}
	return true
}

// Route a request to the appropriate handler.
// Methods that must NOT run under the node lock: they either never touch
// chain state (status snapshot / boot globals — and must stay responsive while
// a block connects or during warmup), or they wait for the P2P thread, which
// needs the lock to make progress. The waiting ones lock around their own
// chain-state reads instead.
_runs_without_node_lock :: proc(method: string) -> bool {
	switch method {
	case "getnodestatus", "help", "uptime", "stop",
	     "waitfornewblock", "waitforblock", "waitforblockheight",
	     "submitblock", "submitheader", "pruneblockchain":
		return true
	}
	return false
}

_dispatch :: proc(srv: ^RPC_Server, req: RPC_Request) -> RPC_Response {
	// NOTE: the unlock must be deferred at PROCEDURE scope. A `defer` written
	// inside the `if` block runs when that block ends — which released the
	// lock before the handler ran, so no RPC was ever actually serialized
	// against the P2P thread (found 2026-12-30: an invalidateblock raced the
	// sync's block connects and corrupted the UTXO set).
	locked := !_runs_without_node_lock(req.method)
	if locked {
		chain.node_lock()
	}
	defer if locked {
		chain.node_unlock()
	}
	return _dispatch_method(srv, req)
}

// Test hook: when set, a dispatched handler announces itself and waits for a
// lock probe on another thread (see test_rpc_handler_holds_node_lock).
_test_lock_probe: ^_Lock_Probe

_Lock_Probe :: struct {
	inside:   bool,
	acquired: bool,
	done:     bool,
}

_dispatch_method :: proc(srv: ^RPC_Server, req: RPC_Request) -> RPC_Response {
	if p := _test_lock_probe; p != nil {
		sync.atomic_store(&p.inside, true)
		for !sync.atomic_load(&p.done) {
			time.sleep(time.Millisecond)
		}
	}
	// Read the warmup flag FIRST, then refresh the late-wired pointers. Ordering
	// is load-bearing: the node thread stores mp then cm (set_mempool/set_cm) and
	// LAST clears warmup (set_ready). With seq_cst atomics, observing warmup==false
	// here guarantees those pointer stores are already visible to the loads below,
	// so a non-whitelisted handler can NEVER be handed a stale nil mp/cm. Loading
	// mp/cm first would let a thread preempted mid-refresh read nil mp, resume to
	// see warmup cleared, pass the gate, and nil-deref in a mempool handler.
	in_warmup := _in_warmup(srv)

	// Refresh pointers wired into the canonical server after this connection was
	// accepted (local := shared^ snapshots them, nil during warmup). Without this,
	// a connection opened during warmup would keep using nil mp/cm once ready.
	if srv.shared != nil {
		srv.mp = intrinsics.atomic_load(&srv.shared.mp)
		srv.cm = intrinsics.atomic_load(&srv.shared.cm)
	}

	// Warmup gate (Bitcoin Core's RPC_IN_WARMUP): while the node is still booting
	// — crash recovery, connecting pending blocks, index catch-up — only the
	// boot-status whitelist runs. Everything else returns In_Warmup (-28). This
	// keeps chainstate-reading handlers off the chain state the node thread is
	// still mutating; getnodestatus answers from the chain.Boot_* globals only.
	if in_warmup {
		switch req.method {
		case "getnodestatus", "help", "stop", "uptime":
		// fall through to normal dispatch
		case:
			return _make_error(.In_Warmup, "Forseti is starting up — the node is not ready yet", srv._current_id)
		}
	}

	// Named parameters → the positional array the handlers read.
	req := req
	if positional, perr := _positional_params(req.method, req.params); perr != "" {
		return _make_error(.Invalid_Parameter, perr, srv._current_id)
	} else {
		req.params = positional
	}

	// Core checks the number and JSON types of the arguments before the
	// method runs.
	if code, message, args_ok := _check_args(req.method, req.params); !args_ok {
		return _make_error(code, message, srv._current_id)
	}

	switch req.method {
	case "getblockchaininfo":
		return _handle_getblockchaininfo(srv, req.params)
	case "getblockcount":
		return _handle_getblockcount(srv, req.params)
	case "getblockhash":
		return _handle_getblockhash(srv, req.params)
	case "getbestblockhash":
		return _handle_getbestblockhash(srv, req.params)
	case "getblock":
		return _handle_getblock(srv, req.params)
	case "getrawtransaction":
		return _handle_getrawtransaction(srv, req.params)
	case "sendrawtransaction":
		return _handle_sendrawtransaction(srv, req.params)
	case "getmempoolinfo":
		return _handle_getmempoolinfo(srv, req.params)
	case "estimatesmartfee":
		return _handle_estimatesmartfee(srv, req.params)
	case "createmultisig":
		return _handle_createmultisig(srv, req.params)
	case "getindexinfo":
		return _handle_getindexinfo(srv, req.params)
	case "getchainstates":
		return _handle_getchainstates(srv, req.params)
	case "getzmqnotifications":
		return _handle_getzmqnotifications(srv, req.params)
	case "pruneblockchain":
		return _handle_pruneblockchain(srv, req.params)
	case "invalidateblock":
		return _handle_invalidateblock(srv, req.params, true)
	case "reconsiderblock":
		return _handle_invalidateblock(srv, req.params, false)
	case "preciousblock":
		return _handle_preciousblock(srv, req.params)
	case "addnode":
		return _handle_addnode(srv, req.params)
	case "getaddednodeinfo":
		return _handle_getaddednodeinfo(srv, req.params)
	case "disconnectnode":
		return _handle_disconnectnode(srv, req.params)
	case "setban":
		return _handle_setban(srv, req.params)
	case "listbanned":
		return _handle_listbanned(srv, req.params)
	case "clearbanned":
		return _handle_clearbanned(srv, req.params)
	case "setnetworkactive":
		return _handle_setnetworkactive(srv, req.params)
	case "getnodeaddresses":
		return _handle_getnodeaddresses(srv, req.params)
	case "generatetoaddress":
		return _handle_generatetoaddress(srv, req.params)
	case "getrawmempool":
		return _handle_getrawmempool(srv, req.params)
	case "gettxout":
		return _handle_gettxout(srv, req.params)
	case "getblockheader":
		return _handle_getblockheader(srv, req.params)
	case "getdifficulty":
		return _handle_getdifficulty(srv, req.params)
	case "getconnectioncount":
		return _handle_getconnectioncount(srv, req.params)
	case "getpeerinfo":
		return _handle_getpeerinfo(srv, req.params)
	case "getnetworkinfo":
		return _handle_getnetworkinfo(srv, req.params)
	case "stop":
		return _handle_stop(srv, req.params)
	case "uptime":
		return _handle_uptime(srv, req.params)
	case "decoderawtransaction":
		return _handle_decoderawtransaction(srv, req.params)
	case "decodescript":
		return _handle_decodescript(srv, req.params)
	case "getmempoolancestors":
		return _handle_getmempoolancestors(srv, req.params)
	case "getmempooldescendants":
		return _handle_getmempooldescendants(srv, req.params)
	case "getmempoolentry":
		return _handle_getmempoolentry(srv, req.params)
	case "testmempoolaccept":
		return _handle_testmempoolaccept(srv, req.params)
	case "getchaintips":
		return _handle_getchaintips(srv, req.params)
	case "getchaintxstats":
		return _handle_getchaintxstats(srv, req.params)
	case "getblockstats":
		return _handle_getblockstats(srv, req.params)
	case "help":
		return _handle_help(srv, req.params)
	case "getmininginfo":
		return _handle_getmininginfo(srv, req.params)
	case "getnodestatus":
		return _handle_getnodestatus(srv, req.params)
	case "getblocktemplate":
		return _handle_getblocktemplate(srv, req.params)
	case "submitblock":
		return _handle_submitblock(srv, req.params)
	case "submitheader":
		return _handle_submitheader(srv, req.params)
	case "prioritisetransaction":
		return _handle_prioritisetransaction(srv, req.params)
	case "generateblock":
		return _handle_generateblock(srv, req.params)
	case "generatetodescriptor":
		return _handle_generatetodescriptor(srv, req.params)
	case "verifychain":
		return _handle_verifychain(srv, req.params)
	case "getdescriptorinfo":
		return _handle_getdescriptorinfo(srv, req.params)
	case "deriveaddresses":
		return _handle_deriveaddresses(srv, req.params)
	case "scantxoutset":
		return _handle_scantxoutset(srv, req.params)
	case "listsidechains":
		return _handle_listsidechains(srv, req.params)
	case "getsidechaininfo":
		return _handle_getsidechaininfo(srv, req.params)
	case "listwithdrawalstatus":
		return _handle_listwithdrawalstatus(srv, req.params)
	case "getnetworkhashps":
		return _handle_getnetworkhashps(srv, req.params)
	case "getnettotals":
		return _handle_getnettotals(srv, req.params)
	case "validateaddress":
		return _handle_validateaddress(srv, req.params)
	case "savemempool":
		return _handle_savemempool(srv, req.params)
	case "importmempool":
		return _handle_importmempool(srv, req.params)
	case "dumptxoutset":
		return _handle_dumptxoutset(srv, req.params)
	case "ping":
		return _handle_ping(srv, req.params)
	case "getmemoryinfo":
		return _handle_getmemoryinfo(srv, req.params)
	case "getrpcinfo":
		return _handle_getrpcinfo(srv, req.params)
	case "logging":
		return _handle_logging(srv, req.params)
	case "createrawtransaction":
		return _handle_createrawtransaction(srv, req.params)
	case "combinerawtransaction":
		return _handle_combinerawtransaction(srv, req.params)
	case "signrawtransactionwithkey":
		return _handle_signrawtransactionwithkey(srv, req.params)
	case "decodepsbt":
		return _handle_decodepsbt(srv, req.params)
	case "createpsbt":
		return _handle_createpsbt(srv, req.params)
	case "converttopsbt":
		return _handle_converttopsbt(srv, req.params)
	case "combinepsbt":
		return _handle_combinepsbt(srv, req.params)
	case "joinpsbts":
		return _handle_joinpsbts(srv, req.params)
	case "finalizepsbt":
		return _handle_finalizepsbt(srv, req.params)
	case "analyzepsbt":
		return _handle_analyzepsbt(srv, req.params)
	case "utxoupdatepsbt":
		return _handle_utxoupdatepsbt(srv, req.params)
	case "getprioritisedtransactions":
		return _handle_getprioritisedtransactions(srv, req.params)
	case "getaddrmaninfo":
		return _handle_getaddrmaninfo(srv, req.params)
	case "gettxspendingprevout":
		return _handle_gettxspendingprevout(srv, req.params)
	case "getdeploymentinfo":
		return _handle_getdeploymentinfo(srv, req.params)
	case "getblockfrompeer":
		return _handle_getblockfrompeer(srv, req.params)
	case "scanblocks":
		return _handle_scanblocks(srv, req.params)
	case "getdescriptoractivity":
		return _handle_getdescriptoractivity(srv, req.params)
	case "waitfornewblock":
		return _handle_waitfornewblock(srv, req.params)
	case "waitforblock":
		return _handle_waitforblock(srv, req.params)
	case "waitforblockheight":
		return _handle_waitforblockheight(srv, req.params)
	case "gettxoutsetinfo":
		return _handle_gettxoutsetinfo(srv, req.params)
	case "gettxoutproof":
		return _handle_gettxoutproof(srv, req.params)
	case "verifytxoutproof":
		return _handle_verifytxoutproof(srv, req.params)
	case "getblockfilter":
		return _handle_getblockfilter(srv, req.params)
	case "signmessagewithprivkey":
		return _handle_signmessagewithprivkey(srv, req.params)
	case "verifymessage":
		return _handle_verifymessage(srv, req.params)
	}

	return _make_error(.Method_Not_Found, "Method not found", srv._current_id)
}
