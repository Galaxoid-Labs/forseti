package rpc

import "core:encoding/json"
import "core:fmt"
import "core:log"
import "core:os"
import "core:path/filepath"
import "../chain"
import "../mempool"
import "../storage"

// Heights Core's chainparams list as assumeutxo snapshots: `dumptxoutset
// <path> rollback` without a height uses the highest one (v30 m_assumeutxo_data).
_snapshot_heights :: proc(network: string) -> []int {
	@(static) mainnet := [?]int{840_000, 880_000, 910_000}
	@(static) testnet3 := [?]int{2_500_000}
	@(static) testnet4 := [?]int{90_000}
	@(static) signet := [?]int{160_000}
	@(static) regtest := [?]int{110, 200, 299}
	switch network {
	case "mainnet":  return mainnet[:]
	case "testnet3": return testnet3[:]
	case "testnet4": return testnet4[:]
	case "signet":   return signet[:]
	case "regtest":  return regtest[:]
	}
	return nil
}

// dumptxoutset "path" ( "type" options ) — a port of Core's: writes the UTXO
// set as a Core snapshot file (storage.utxo_db_write_snapshot), either at the
// tip ("latest") or at an earlier block ("rollback"), which is reached like
// Core reaches it: invalidate the block after it, dump, reconsider. The
// handler holds the node lock throughout, so nothing else moves the chain
// (Core suspends network activity for the same reason).
_handle_dumptxoutset :: proc(srv: ^RPC_Server, params: json.Value) -> RPC_Response {
	cs := srv.chain
	rel, ok := _get_string_param(params, 0)
	if !ok {
		return _make_error(.Invalid_Params, "Missing path parameter", srv._current_id)
	}
	snapshot_type, _ := _get_string_param(params, 1)

	tip_hash, tip_height := chain.chain_tip(cs)
	if tip_height < 0 {
		return _make_error(.Misc_Error, "No chain tip", srv._current_id)
	}
	tip := cs.block_index.entries[tip_hash]
	target: ^chain.Block_Index_Entry

	by_height :: proc(srv: ^RPC_Server, h: i64, tip_h: int) -> (e: ^chain.Block_Index_Entry, resp: RPC_Response, ok: bool) {
		if h < 0 {
			return nil, _make_error(.Invalid_Parameter, fmt.tprintf("Target block height %d is negative", h), srv._current_id), false
		}
		if int(h) > tip_h {
			return nil, _make_error(.Invalid_Parameter, fmt.tprintf("Target block height %d after current tip %d", h, tip_h), srv._current_id), false
		}
		return srv.chain.block_index.entries[srv.chain.active_chain[h]], {}, true
	}

	rollback_opt: json.Value
	has_rollback := false
	if v, given := _get_param(params, 2); given {
		if o, is_obj := v.(json.Object); is_obj {
			rollback_opt, has_rollback = o["rollback"]
		}
	}
	switch {
	case has_rollback:
		if snapshot_type != "" && snapshot_type != "rollback" {
			return _make_error(.Invalid_Parameter, fmt.tprintf("Invalid snapshot type \"%s\" specified with rollback option", snapshot_type), srv._current_id)
		}
		#partial switch hv in rollback_opt {
		case json.Integer:
			e, resp, e_ok := by_height(srv, i64(hv), tip_height)
			if !e_ok { return resp }
			target = e
		case json.Float:
			e, resp, e_ok := by_height(srv, i64(hv), tip_height)
			if !e_ok { return resp }
			target = e
		case json.String:
			bh, bh_resp, bh_ok := _parse_hash_arg(srv, string(hv), "hash_or_height")
			if !bh_ok { return bh_resp }
			e, found := cs.block_index.entries[bh]
			if !found {
				return _make_error(.Block_Not_Found, "Block not found", srv._current_id)
			}
			target = e
		case:
			tname, _ := _json_type_name(rollback_opt)
			return _make_error(.Type_Error, fmt.tprintf("JSON value of type %s is not of expected type string", tname), srv._current_id)
		}
	case snapshot_type == "rollback":
		heights := _snapshot_heights(srv.params.name)
		if len(heights) == 0 {
			return _make_error(.Invalid_Parameter, "This network has no snapshot heights: give one with the rollback option", srv._current_id)
		}
		highest := 0
		for h in heights { highest = max(highest, h) }
		e, resp, e_ok := by_height(srv, i64(highest), tip_height)
		if !e_ok { return resp }
		target = e
	case snapshot_type == "latest":
		target = tip
	case:
		return _make_error(.Invalid_Parameter, fmt.tprintf("Invalid snapshot type \"%s\" specified. Please specify \"rollback\" or \"latest\"", snapshot_type), srv._current_id)
	}

	path := rel
	if !filepath.is_abs(rel) {
		path, _ = filepath.join({srv.data_dir, rel}, context.temp_allocator)
	}
	temp_path := fmt.tprintf("%s.incomplete", path)
	if os.exists(path) {
		return _make_error(.Invalid_Parameter, fmt.tprintf("%s already exists. If you are sure this is what you want, move it out of the way first", path), srv._current_id)
	}

	// Roll back: the target must be on the active chain with every block
	// above it still on disk (block + undo).
	invalidated: ^chain.Block_Index_Entry
	if target != tip {
		if target.height > tip_height || cs.active_chain[target.height] != target.hash {
			return _make_error(.Misc_Error, "Could not roll back to requested height.", srv._current_id)
		}
		next := cs.block_index.entries[cs.active_chain[target.height + 1]]
		if .Has_Data not_in next.status || .Has_Undo not_in next.status {
			return _make_error(.Misc_Error, "Could not roll back to requested height since necessary block data is already pruned.", srv._current_id)
		}
		log.infof("dumptxoutset: rolling back %d block(s) to height %d", tip_height - target.height, target.height)
		if cerr := chain.invalidate_block(cs, next); cerr != .None {
			chain.reconsider_block(cs, next)
			return _make_error(.Internal_Error, fmt.tprintf("Chain update failed: %v", cerr), srv._current_id)
		}
		invalidated = next
	}
	// Whatever happens below, return to the tip afterwards.
	defer if invalidated != nil {
		if cerr := chain.reconsider_block(cs, invalidated); cerr != .None {
			log.errorf("dumptxoutset: returning to the tip failed: %v", cerr)
		}
		mp := srv.shared != nil ? srv.shared.mp : srv.mp
		if mp != nil {
			mempool.mempool_update_tip(mp)
		}
	}

	now_hash, now_height := chain.chain_tip(cs)
	if now_hash != target.hash {
		log.warn("dumptxoutset failed to roll back to requested height, reverting to tip.")
		return _make_error(.Misc_Error, "Could not roll back to requested height.", srv._current_id)
	}
	if !chain.flush_chainstate(cs) {
		return _make_error(.Internal_Error, "Unable to flush the chainstate to disk", srv._current_id)
	}

	m := srv.params.network_magic
	magic := [4]byte{byte(m), byte(m >> 8), byte(m >> 16), byte(m >> 24)}
	coins, wrote := storage.utxo_db_write_snapshot(cs.coins.db, temp_path, magic, target.hash)
	if !wrote {
		os.remove(temp_path)
		return _make_error(.Invalid_Parameter, fmt.tprintf("Couldn't open file %s for writing.", temp_path), srv._current_id)
	}
	stats := storage.utxo_db_scan_set(cs.coins.db, true)
	if stats.txouts != coins {
		os.remove(temp_path)
		return _make_error(.Internal_Error, "The UTXO set changed while it was being written", srv._current_id)
	}
	if rerr := os.rename(temp_path, path); rerr != nil {
		os.remove(temp_path)
		return _make_error(.Misc_Error, fmt.tprintf("Unable to rename %s", temp_path), srv._current_id)
	}

	obj := make(json.Object, 6, context.temp_allocator)
	obj["coins_written"] = json.Value(json.Integer(i64(coins)))
	obj["base_hash"] = json.Value(json.String(_hash_to_hex(target.hash)))
	obj["base_height"] = json.Value(json.Integer(i64(now_height)))
	obj["path"] = json.Value(json.String(path))
	obj["txoutset_hash"] = json.Value(json.String(_hash_to_hex(Hash256(stats.hash))))
	obj["nchaintx"] = json.Value(json.Integer(target.chain_tx))
	return _make_result(json.Value(obj), srv._current_id)
}
