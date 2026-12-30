package rpc

import "core:encoding/json"
import "core:fmt"

// Named parameters (JSON-RPC "params" as an object), as Bitcoin Core accepts
// for every method. Handlers read parameters by position, so an object is
// rewritten into the positional array using Core's argument names.
//
// Each entry lists a method's arguments in order; "a|b" gives an argument's
// name and its accepted alias. Methods without arguments need no entry.
@(private = "file", rodata)
_NAMED_PARAMS := [?]struct {
	method: string,
	args:   []string,
} {
	{"getblockhash", {"height"}},
	{"getblock", {"blockhash", "verbosity|verbose"}},
	{"getblockheader", {"blockhash", "verbose"}},
	{"getblockstats", {"hash_or_height", "stats"}},
	{"getblockfilter", {"blockhash", "filtertype"}},
	{"getblockfrompeer", {"blockhash", "peer_id"}},
	{"getblocktemplate", {"template_request"}},
	{"getchaintxstats", {"nblocks", "blockhash"}},
	{"getdeploymentinfo", {"blockhash"}},
	{"getindexinfo", {"index_name"}},
	{"getrawtransaction", {"txid", "verbosity|verbose", "blockhash"}},
	{"sendrawtransaction", {"hexstring", "maxfeerate", "maxburnamount"}},
	{"testmempoolaccept", {"rawtxs", "maxfeerate"}},
	{"getrawmempool", {"verbose", "mempool_sequence"}},
	{"getmempoolentry", {"txid"}},
	{"getmempoolancestors", {"txid", "verbose"}},
	{"getmempooldescendants", {"txid", "verbose"}},
	{"gettxout", {"txid", "n", "include_mempool"}},
	{"gettxoutproof", {"txids", "blockhash"}},
	{"verifytxoutproof", {"proof"}},
	{"gettxoutsetinfo", {"hash_type", "hash_or_height", "use_index"}},
	{"gettxspendingprevout", {"outputs"}},
	{"importmempool", {"filepath", "options"}},
	{"dumptxoutset", {"path", "type", "options:rollback"}},
	{"prioritisetransaction", {"txid", "dummy", "fee_delta"}},
	{"estimatesmartfee", {"conf_target", "estimate_mode"}},
	{"invalidateblock", {"blockhash"}},
	{"reconsiderblock", {"blockhash"}},
	{"preciousblock", {"blockhash"}},
	{"pruneblockchain", {"height"}},
	{"verifychain", {"checklevel", "nblocks"}},
	{"submitblock", {"hexdata", "dummy"}},
	{"submitheader", {"hexdata"}},
	{"generatetoaddress", {"nblocks", "address", "maxtries"}},
	{"generatetodescriptor", {"num_blocks", "descriptor", "maxtries"}},
	{"generateblock", {"output", "transactions", "submit"}},
	{"getnetworkhashps", {"nblocks", "height"}},
	{"addnode", {"node", "command", "v2transport"}},
	{"getaddednodeinfo", {"node"}},
	{"disconnectnode", {"address", "nodeid"}},
	{"setban", {"subnet", "command", "bantime", "absolute"}},
	{"setnetworkactive", {"state"}},
	{"getnodeaddresses", {"count", "network"}},
	{"decoderawtransaction", {"hexstring", "iswitness"}},
	{"decodescript", {"hexstring"}},
	{"createrawtransaction", {"inputs", "outputs", "locktime", "replaceable", "version"}},
	{"combinerawtransaction", {"txs"}},
	{"signrawtransactionwithkey", {"hexstring", "privkeys", "prevtxs", "sighashtype"}},
	{"createmultisig", {"nrequired", "keys", "address_type"}},
	{"decodepsbt", {"psbt"}},
	{"createpsbt", {"inputs", "outputs", "locktime", "replaceable", "version"}},
	{"converttopsbt", {"hexstring", "permitsigdata", "iswitness"}},
	{"combinepsbt", {"txs"}},
	{"joinpsbts", {"txs"}},
	{"finalizepsbt", {"psbt", "extract"}},
	{"analyzepsbt", {"psbt"}},
	{"utxoupdatepsbt", {"psbt", "descriptors"}},
	{"getdescriptorinfo", {"descriptor"}},
	{"deriveaddresses", {"descriptor", "range"}},
	{"scantxoutset", {"action", "scanobjects"}},
	{"scanblocks", {"action", "scanobjects", "start_height", "stop_height", "filtertype", "options"}},
	{"getdescriptoractivity", {"blockhashes", "scanobjects", "include_mempool"}},
	{"waitfornewblock", {"timeout", "current_tip"}},
	{"waitforblock", {"blockhash", "timeout"}},
	{"waitforblockheight", {"height", "timeout"}},
	{"validateaddress", {"address"}},
	{"signmessagewithprivkey", {"privkey", "message"}},
	{"verifymessage", {"address", "signature", "message"}},
	{"getmemoryinfo", {"mode"}},
	{"logging", {"include", "exclude"}},
	{"help", {"command"}},
}

// Does argument spec "name|alias" accept `key`?
@(private = "file")
_arg_matches :: proc(spec: string, key: string) -> bool {
	rest := spec
	for len(rest) > 0 {
		name := rest
		bar := -1
		for i in 0 ..< len(rest) {
			if rest[i] == '|' {
				bar = i
				break
			}
		}
		if bar >= 0 {
			name = rest[:bar]
			rest = rest[bar + 1:]
		} else {
			rest = ""
		}
		if name == key {
			return true
		}
	}
	return false
}

// Rewrite object params into the positional array the handlers read.
// Arguments left out before the last one given become JSON null, which every
// typed accessor treats as "not given". Positional (array) and absent params
// pass through unchanged. An unknown name is an error, like Core's
// "Unknown named parameter".
_positional_params :: proc(method: string, params: json.Value) -> (out: json.Value, err_msg: string) {
	obj, is_obj := params.(json.Object)
	if !is_obj {
		return params, ""
	}
	args: []string
	for entry in _NAMED_PARAMS {
		if entry.method == method {
			args = entry.args
			break
		}
	}
	arr := make(json.Array, len(args), context.temp_allocator)
	for i in 0 ..< len(arr) {
		arr[i] = json.Value(json.Null{})
	}
	last := -1
	for key, val in obj {
		idx := -1
		in_options := false
		for full, i in args {
			// "options:a,b" = an options object whose keys a and b may also
			// be given as named arguments (Core's OBJ_NAMED_PARAMS).
			spec, inner := full, ""
			for j in 0 ..< len(full) {
				if full[j] == ':' {
					spec, inner = full[:j], full[j + 1:]
					break
				}
			}
			if _arg_matches(spec, key) {
				idx = i
				break
			}
			for len(inner) > 0 {
				name := inner
				rest := ""
				for j in 0 ..< len(inner) {
					if inner[j] == ',' {
						name, rest = inner[:j], inner[j + 1:]
						break
					}
				}
				if name == key {
					idx = i
					in_options = true
				}
				inner = rest
			}
			if idx >= 0 { break }
		}
		if idx < 0 {
			return params, fmt.tprintf("Unknown named parameter %s", key)
		}
		if in_options {
			opts, have := arr[idx].(json.Object)
			if !have {
				opts = make(json.Object, 2, context.temp_allocator)
			}
			opts[key] = val
			arr[idx] = json.Value(opts)
		} else if existing, is_opts := arr[idx].(json.Object); is_opts {
			// The options object itself, after one of its keys was given
			// by name: merge.
			if given, ok := val.(json.Object); ok {
				for k, v in given { existing[k] = v }
				arr[idx] = json.Value(existing)
			} else {
				arr[idx] = val
			}
		} else {
			arr[idx] = val
		}
		last = max(last, idx)
	}
	resize(&arr, last + 1)
	return json.Value(arr), ""
}
