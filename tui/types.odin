package tui

import "../p2p"

// Mirrors gui.Static_Info (tui must not import gui — that links raylib).
Static_Info :: struct {
	network:    string,
	rpc_port:   int,
	dbcache_mb: int,
	prune_mb:   int,
	data_dir:   string,
}

Status_Fetch :: proc(ud: rawptr) -> (st: p2p.Node_Status, ok: bool)

// Color pair ids.
P_TEXT :: 1
P_DIM :: 2
P_GREEN :: 3
P_YELLOW :: 4
P_BLUE :: 5
P_RED :: 6
