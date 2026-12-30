package chain

// BIP9 version-bits deployment state, a port of Bitcoin Core's
// versionbits.cpp (GetStateFor / GetStateSinceHeightFor /
// GetStateStatisticsFor / VersionBitsCache::Info / ComputeBlockVersion).
//
// Forseti enforces soft forks at fixed heights; this is here so that
// getdeploymentinfo reports what Core reports (taproot is still a BIP9
// deployment in Core's parameters) and so that blocks mined on regtest carry
// the version Core's miner would give them.

import "../consensus"

BIP9_ALWAYS_ACTIVE :: i64(-1)
BIP9_NEVER_ACTIVE :: i64(-2)
BIP9_NO_TIMEOUT :: max(i64)

VERSIONBITS_TOP_BITS :: i32(0x20000000)
VERSIONBITS_TOP_MASK :: u32(0xE0000000)

Bip9_Deployment :: struct {
	name:                  string,
	bit:                   uint,
	start_time:            i64,
	timeout:               i64,
	min_activation_height: int,
	threshold:             int,
	period:                int,
}

Bip9_State :: enum {
	Defined,
	Started,
	Locked_In,
	Active,
	Failed,
}

bip9_state_name :: proc(s: Bip9_State) -> string {
	switch s {
	case .Defined: return "defined"
	case .Started: return "started"
	case .Locked_In: return "locked_in"
	case .Active: return "active"
	case .Failed: return "failed"
	}
	return "invalid"
}

// The deployments Core reports for a network (those not NEVER_ACTIVE), with
// Core's chainparams values.
bip9_deployments :: proc(params: ^consensus.Chain_Params, allocator := context.temp_allocator) -> []Bip9_Deployment {
	out := make([dynamic]Bip9_Deployment, 0, 2, allocator)
	switch params.name {
	case "mainnet", "ecash":
		append(&out, Bip9_Deployment{"taproot", 2, 1619222400, 1628640000, 709632, 1815, 2016})
	case "testnet3":
		append(&out, Bip9_Deployment{"taproot", 2, 1619222400, 1628640000, 0, 1512, 2016})
	case "regtest":
		append(&out, Bip9_Deployment{"testdummy", 28, 0, BIP9_NO_TIMEOUT, 0, 108, 144})
		append(&out, Bip9_Deployment{"taproot", 2, BIP9_ALWAYS_ACTIVE, BIP9_NO_TIMEOUT, 0, 108, 144})
	case "testnet4":
		append(&out, Bip9_Deployment{"taproot", 2, BIP9_ALWAYS_ACTIVE, BIP9_NO_TIMEOUT, 0, 1512, 2016})
	case:
		// signet and every custom signet
		append(&out, Bip9_Deployment{"taproot", 2, BIP9_ALWAYS_ACTIVE, BIP9_NO_TIMEOUT, 0, 1815, 2016})
	}
	return out[:]
}

Bip9_Cache :: map[^Block_Index_Entry]Bip9_State

_bip9_signals :: proc(entry: ^Block_Index_Entry, dep: ^Bip9_Deployment) -> bool {
	v := u32(entry.version)
	return v & VERSIONBITS_TOP_MASK == u32(VERSIONBITS_TOP_BITS) && (v >> dep.bit) & 1 != 0
}

// State that applies to the block AFTER `prev` (nil = the genesis block).
bip9_state_for :: proc(prev: ^Block_Index_Entry, dep: ^Bip9_Deployment, cache: ^Bip9_Cache) -> Bip9_State {
	if dep.start_time == BIP9_ALWAYS_ACTIVE { return .Active }
	if dep.start_time == BIP9_NEVER_ACTIVE { return .Failed }

	// The state only changes at period boundaries: step back to the last
	// block of the previous period.
	p := prev
	if p != nil {
		p = block_index_get_ancestor(p, p.height - ((p.height + 1) % dep.period))
	}
	to_compute := make([dynamic]^Block_Index_Entry, 0, 16, context.temp_allocator)
	state := Bip9_State.Defined
	for {
		if p == nil { break }
		if known, found := cache[p]; found {
			state = known
			break
		}
		if i64(get_median_time_past(p)) < dep.start_time {
			cache[p] = .Defined
			break
		}
		append(&to_compute, p)
		p = block_index_get_ancestor(p, p.height - dep.period)
	}
	for len(to_compute) > 0 {
		p = pop(&to_compute)
		next := state
		switch state {
		case .Defined:
			if i64(get_median_time_past(p)) >= dep.start_time { next = .Started }
		case .Started:
			count := 0
			walk := p
			for _ in 0 ..< dep.period {
				if walk == nil { break }
				if _bip9_signals(walk, dep) { count += 1 }
				walk = walk.prev
			}
			if count >= dep.threshold {
				next = .Locked_In
			} else if i64(get_median_time_past(p)) >= dep.timeout {
				next = .Failed
			}
		case .Locked_In:
			if p.height + 1 >= dep.min_activation_height { next = .Active }
		case .Failed, .Active:
		}
		state = next
		cache[p] = state
	}
	return state
}

// Height of the first block to which the state after `prev` applies.
bip9_state_since :: proc(prev: ^Block_Index_Entry, dep: ^Bip9_Deployment, cache: ^Bip9_Cache) -> int {
	if dep.start_time == BIP9_ALWAYS_ACTIVE || dep.start_time == BIP9_NEVER_ACTIVE { return 0 }
	initial := bip9_state_for(prev, dep, cache)
	if initial == .Defined || prev == nil { return 0 }
	p := block_index_get_ancestor(prev, prev.height - ((prev.height + 1) % dep.period))
	if p == nil { return 0 }
	parent := block_index_get_ancestor(p, p.height - dep.period)
	for parent != nil && bip9_state_for(parent, dep, cache) == initial {
		p = parent
		parent = block_index_get_ancestor(p, p.height - dep.period)
	}
	return p.height + 1
}

Bip9_Info :: struct {
	current:      Bip9_State, // applies to the block itself
	next:         Bip9_State, // applies to the block after it
	since:        int,
	has_stats:    bool, // signalling is being counted (started / locked_in)
	period:       int,
	threshold:    int,
	elapsed:      int,
	count:        int,
	possible:     bool,
	signalling:   []bool, // one per block of the current period so far
	active_since: int, // -1 when not active
}

// Core's VersionBitsCache::Info for one block.
bip9_info :: proc(block: ^Block_Index_Entry, dep: ^Bip9_Deployment, cache: ^Bip9_Cache) -> (info: Bip9_Info) {
	info.current = bip9_state_for(block.prev, dep, cache)
	info.next = bip9_state_for(block, dep, cache)
	info.since = bip9_state_since(block.prev, dep, cache)
	info.active_since = -1
	if info.current == .Started || info.current == .Locked_In {
		info.has_stats = true
		info.period = dep.period
		info.threshold = dep.threshold
		in_period := 1 + (block.height % dep.period)
		info.signalling = make([]bool, in_period, context.temp_allocator)
		walk := block
		for in_period > 0 && walk != nil {
			info.elapsed += 1
			in_period -= 1
			if _bip9_signals(walk, dep) {
				info.count += 1
				info.signalling[in_period] = true
			}
			walk = walk.prev
		}
		info.possible = (info.period - info.threshold) >= (info.elapsed - info.count)
		if info.current == .Locked_In {
			info.threshold = 0
			info.possible = false
		}
	}
	if info.current == .Active {
		info.active_since = info.since
	} else if info.next == .Active {
		info.active_since = block.height + 1
	}
	return
}

// Core's ComputeBlockVersion: the version a block built on `prev` should
// carry — the top bits plus the bit of every deployment being signalled.
compute_block_version :: proc(prev: ^Block_Index_Entry, params: ^consensus.Chain_Params) -> i32 {
	version := VERSIONBITS_TOP_BITS
	for &dep in bip9_deployments(params) {
		cache := make(Bip9_Cache, 16, context.temp_allocator)
		state := bip9_state_for(prev, &dep, &cache)
		if state == .Started || state == .Locked_In {
			version |= i32(1) << dep.bit
		}
	}
	return version
}
