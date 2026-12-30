// Unauthenticated REST interface (Bitcoin Core's -rest), served on the RPC
// port for GET /rest/…. Off by default: with --rest=0 every REST path answers
// 404, which is what Core does and what clients probe for.
//
// Endpoints: chaininfo.json, mempool/info.json, headers/<hash>.<ext>?count=N
// (and the legacy headers/<count>/<hash>.<ext>), blockhashbyheight/<h>.<ext>,
// block/<hash>.<ext>, block/notxdetails/<hash>.<ext>.  <ext> = bin | hex | json.
package rpc

import "core:encoding/json"
import "core:fmt"
import "core:strconv"
import "core:strings"
import tcp "core:net"

import "../chain"
import "../storage"
import "../wire"

MAX_REST_HEADERS_RESULTS :: 2000 // Core: MAX_REST_HEADERS_RESULTS

// "GET /rest/x HTTP/1.1" → ("GET", "/rest/x").
_http_request_line :: proc(headers: string) -> (method: string, target: string, ok: bool) {
	line := headers
	if i := strings.index_byte(line, '\n'); i >= 0 {
		line = line[:i]
	}
	line = strings.trim_space(line)
	sp := strings.index_byte(line, ' ')
	if sp <= 0 { return "", "", false }
	method = line[:sp]
	rest := line[sp + 1:]
	sp2 := strings.index_byte(rest, ' ')
	if sp2 <= 0 { return "", "", false }
	return method, rest[:sp2], true
}

_rest_send :: proc(socket: tcp.TCP_Socket, status: string, content_type: string, body: []byte) {
	header := fmt.tprintf("HTTP/1.1 %s\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: close\r\n\r\n",
		status, content_type, len(body))
	if _, err := tcp.send_tcp(socket, transmute([]byte)header); err != nil { return }
	tcp.send_tcp(socket, body)
}

_rest_error :: proc(socket: tcp.TCP_Socket, status: string, msg: string) {
	_rest_send(socket, status, "text/plain", transmute([]byte)fmt.tprintf("%s\r\n", msg))
}

_rest_json :: proc(socket: tcp.TCP_Socket, val: json.Value) {
	b := strings.builder_make(0, 1024, context.temp_allocator)
	_write_json_value(&b, val)
	strings.write_byte(&b, '\n')
	_rest_send(socket, "200 OK", "application/json", transmute([]byte)strings.to_string(b))
}

// bin as-is, hex as text; json is produced by the callers.
_rest_bytes :: proc(socket: tcp.TCP_Socket, ext: string, data: []byte) {
	if ext == "hex" {
		_rest_send(socket, "200 OK", "text/plain", transmute([]byte)fmt.tprintf("%s\n", _bytes_to_hex(data)))
	} else {
		_rest_send(socket, "200 OK", "application/octet-stream", data)
	}
}

// "<name>.<ext>" → name, ext (bin | hex | json).
_rest_split_ext :: proc(s: string) -> (name: string, ext: string, ok: bool) {
	dot := strings.last_index_byte(s, '.')
	if dot < 0 { return "", "", false }
	name, ext = s[:dot], s[dot + 1:]
	return name, ext, ext == "bin" || ext == "hex" || ext == "json"
}

// The 80 serialized header bytes of an indexed block: the first 80 bytes of
// its block-file record (the index does not keep the merkle root), or the
// hardcoded header for a genesis block that was never downloaded.
_rest_header_bytes :: proc(srv: ^RPC_Server, entry: ^chain.Block_Index_Entry) -> ([]byte, bool) {
	if .Has_Data in entry.status {
		loc := storage.Block_Location{file_num = entry.file_num, data_offset = entry.data_offset, data_size = 80}
		raw, err := storage.block_db_read_raw(&srv.chain.block_db, loc, context.temp_allocator)
		return raw, err == .None && len(raw) == 80
	}
	if entry.height == 0 {
		w := wire.writer_init(context.temp_allocator)
		hdr := srv.chain.params.genesis_header
		wire.serialize_block_header(&w, &hdr)
		return wire.writer_bytes(&w), true
	}
	return nil, false
}

_rest_params :: proc(vals: ..json.Value) -> json.Value {
	arr := make(json.Array, 0, len(vals), context.temp_allocator)
	append(&arr, ..vals)
	return json.Value(arr)
}

// Serve one REST request and return; the caller closes the connection.
// Runs before authentication, like Core's REST interface: everything here is
// public chain data, and --rpcallowip still decides who can connect at all.
_serve_rest :: proc(srv: ^RPC_Server, socket: tcp.TCP_Socket, target: string) {
	if !srv.rest_enabled {
		_rest_error(socket, "404 Not Found", "REST interface is disabled (start with --rest=1)")
		return
	}
	if _in_warmup(srv) {
		_rest_error(socket, "503 Service Unavailable", "Service temporarily unavailable: loading block index")
		return
	}

	path := target[len("/rest/"):]
	query := ""
	if q := strings.index_byte(path, '?'); q >= 0 {
		path, query = path[:q], path[q + 1:]
	}

	chain.node_lock()
	defer chain.node_unlock()

	switch {
	case path == "chaininfo.json":
		resp := _handle_getblockchaininfo(srv, nil)
		_rest_json(socket, resp.result)

	case path == "mempool/info.json":
		resp := _handle_getmempoolinfo(srv, nil)
		_rest_json(socket, resp.result)

	case strings.has_prefix(path, "headers/"):
		arg := path[len("headers/"):]
		count := 5
		// Legacy form: headers/<count>/<hash>.<ext>
		if slash := strings.index_byte(arg, '/'); slash >= 0 {
			n, nok := strconv.parse_int(arg[:slash], 10)
			if !nok {
				_rest_error(socket, "400 Bad Request", "Header count is invalid or out of acceptable range (1-2000)")
				return
			}
			count = n
			arg = arg[slash + 1:]
		} else {
			for kv in strings.split(query, "&", context.temp_allocator) {
				if strings.has_prefix(kv, "count=") {
					n, nok := strconv.parse_int(kv[len("count="):], 10)
					count = nok ? n : -1
				}
			}
		}
		if count < 1 || count > MAX_REST_HEADERS_RESULTS {
			_rest_error(socket, "400 Bad Request", "Header count is invalid or out of acceptable range (1-2000)")
			return
		}
		hash_hex, ext, eok := _rest_split_ext(arg)
		if !eok {
			_rest_error(socket, "404 Not Found", "output format not found (available: .bin, .hex, .json)")
			return
		}
		hash, hok := _hex_to_hash(hash_hex)
		if !hok {
			_rest_error(socket, "400 Bad Request", fmt.tprintf("Invalid hash: %s", hash_hex))
			return
		}
		entry, found := srv.chain.block_index.entries[hash]
		if !found {
			_rest_error(socket, "404 Not Found", fmt.tprintf("%s not found", hash_hex))
			return
		}
		// The header asked for and its successors, while on the active chain.
		cs := srv.chain
		_, tip_height := chain.chain_tip(cs)
		out := make([dynamic]byte, 0, count * 80, context.temp_allocator)
		objs := make(json.Array, 0, context.temp_allocator)
		h := entry.height
		for n := 0; n < count && h <= tip_height && h < len(cs.active_chain); n += 1 {
			if h == entry.height && cs.active_chain[h] != hash { break }
			e, efound := cs.block_index.entries[cs.active_chain[h]]
			if !efound { break }
			if ext == "json" {
				resp := _handle_getblockheader(srv, _rest_params(json.Value(json.String(_hash_to_hex(cs.active_chain[h])))))
				if _, bad := resp.error.?; bad { break }
				append(&objs, resp.result)
			} else {
				raw, rok := _rest_header_bytes(srv, e)
				if !rok { break }
				append(&out, ..raw)
			}
			h += 1
		}
		if ext == "json" {
			_rest_json(socket, json.Value(objs))
		} else {
			_rest_bytes(socket, ext, out[:])
		}

	case strings.has_prefix(path, "blockhashbyheight/"):
		h_str, ext, eok := _rest_split_ext(path[len("blockhashbyheight/"):])
		if !eok {
			_rest_error(socket, "404 Not Found", "output format not found (available: .bin, .hex, .json)")
			return
		}
		h, hok := strconv.parse_int(h_str, 10)
		if !hok || h < 0 {
			_rest_error(socket, "400 Bad Request", fmt.tprintf("Invalid height: %s", h_str))
			return
		}
		_, tip_height := chain.chain_tip(srv.chain)
		if h > tip_height || h >= len(srv.chain.active_chain) {
			_rest_error(socket, "404 Not Found", "Block height out of range")
			return
		}
		hash := srv.chain.active_chain[h]
		switch ext {
		case "json":
			obj := make(json.Object, 1, context.temp_allocator)
			obj["blockhash"] = json.Value(json.String(_hash_to_hex(hash)))
			_rest_json(socket, json.Value(obj))
		case "hex":
			_rest_send(socket, "200 OK", "text/plain", transmute([]byte)fmt.tprintf("%s\n", _hash_to_hex(hash)))
		case:
			_rest_send(socket, "200 OK", "application/octet-stream", hash[:])
		}

	case strings.has_prefix(path, "block/"):
		arg := path[len("block/"):]
		tx_details := true
		if strings.has_prefix(arg, "notxdetails/") {
			tx_details = false
			arg = arg[len("notxdetails/"):]
		}
		hash_hex, ext, eok := _rest_split_ext(arg)
		if !eok {
			_rest_error(socket, "404 Not Found", "output format not found (available: .bin, .hex, .json)")
			return
		}
		if _, hok := _hex_to_hash(hash_hex); !hok {
			_rest_error(socket, "400 Bad Request", fmt.tprintf("Invalid hash: %s", hash_hex))
			return
		}
		verbosity := ext == "json" ? (tx_details ? 2 : 1) : 0
		resp := _handle_getblock(srv, _rest_params(json.Value(json.String(hash_hex)), json.Value(json.Integer(i64(verbosity)))))
		if _, bad := resp.error.?; bad {
			_rest_error(socket, "404 Not Found", fmt.tprintf("%s not found", hash_hex))
			return
		}
		if ext == "json" {
			_rest_json(socket, resp.result)
			return
		}
		hex_str, _ := resp.result.(json.String)
		if ext == "hex" {
			_rest_send(socket, "200 OK", "text/plain", transmute([]byte)fmt.tprintf("%s\n", hex_str))
		} else {
			raw, _ := _hex_decode(string(hex_str))
			_rest_send(socket, "200 OK", "application/octet-stream", raw)
		}

	case:
		_rest_error(socket, "404 Not Found", "Not found")
	}
}
