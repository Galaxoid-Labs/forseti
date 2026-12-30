// BIP300 sidechain and withdrawal-bundle state, with the coinbase-message
// half of block connection. A port of the CUSF enforcer's
// `lib/validator/task/mod.rs` (handle_m1 … handle_failed_m6ids) and the
// `apply` halves of `lib/validator/dbs/diff.rs`. Pure data — no chain or
// storage dependencies; the chain layer feeds blocks in and persists
// snapshots (which is also how blocks are undone).
package drivechain

Mode :: enum {
	Off,
	Track,   // follow the chain's drivechain state; reject nothing
	Enforce, // reject blocks the enforcer would reject
}

// Per-network parameters (the enforcer's NetworkParams + Thresholds).
Params :: struct {
	// The opcode that marks a treasury output: 0xb4 (OP_NOP5, BIP300) or
	// 0xb7 (OP_NOP8, eCash).
	op_drivechain:     u8,
	// Blocks strictly below this height are plain history.
	activation_height: int,
	// Blocks a withdrawal bundle has to collect its ACKs; also the window for
	// a proposal to replace the sidechain in a used slot.
	bundle_max_age:    u16,
	// ACKs a bundle (or a used-slot proposal) must STRICTLY exceed.
	bundle_threshold:  u16,
	// The same pair for a proposal to an unused slot (window inclusive).
	slot_max_age:      u16,
	slot_threshold:    u16,
}

NEVER_ACTIVATES :: max(int)

OP_NOP5 :: u8(0xb4)
OP_NOP8 :: u8(0xb7)

// BIP300 is not active on Bitcoin mainnet: every block there is plain history.
PARAMS_BITCOIN_MAINNET :: Params {
	op_drivechain     = OP_NOP5,
	activation_height = NEVER_ACTIVATES,
	bundle_max_age    = 26_300,
	bundle_threshold  = 13_150,
	slot_max_age      = 2016,
	slot_threshold    = 1815,
}

// eCash mainnet: active from the fork block, OP_NOP8, a ~12-week withdrawal
// window with the threshold at half of it.
PARAMS_ECASH_MAINNET :: Params {
	op_drivechain     = OP_NOP8,
	activation_height = 973_728,
	bundle_max_age    = 12_096,
	bundle_threshold  = 6_048,
	slot_max_age      = 2016,
	slot_threshold    = 1815,
}

// Every non-mainnet network: active from genesis with short windows, so a
// full activation or withdrawal cycle takes minutes. This is what the public
// eCash Signet runs (its nodes are Bitcoin Core, hence OP_NOP5).
PARAMS_SHORT :: Params {
	op_drivechain     = OP_NOP5,
	activation_height = 0,
	bundle_max_age    = 10,
	bundle_threshold  = 5,
	slot_max_age      = 10,
	slot_threshold    = 5,
}

// Vote margin for the M4 LeadingBy50 encoding.
LEADING_BY_50_MARGIN :: 50

// A sidechain proposal under vote. Several may be pending for one slot;
// identity is (slot, sha256d(description)).
Proposal :: struct {
	sidechain:       u8,
	description:     []byte, // owned
	hash:            [32]byte,
	vote_count:      u16,
	proposal_height: u32,
}

Sidechain :: struct {
	active:            bool,
	description:       []byte, // owned
	hash:              [32]byte,
	vote_count:        u16,
	proposal_height:   u32,
	activation_height: u32,
	// Treasury UTXO (the "CTIP"). Survives a replacement of the slot's sidechain.
	has_ctip:          bool,
	ctip_txid:         [32]byte,
	ctip_vout:         u32,
	ctip_amount:       i64,
	treasury_count:    u64, // treasury UTXOs so far; the current one has sequence count-1
}

// A pending withdrawal bundle. Kept in proposal order; an M4 vote addresses
// a bundle by its index among its own sidechain's bundles.
Bundle :: struct {
	sidechain:       u8,
	m6id:            [32]byte,
	vote_count:      u16,
	proposal_height: u32,
}

// What the last block's M4 did for one sidechain — the input of the
// RepeatPrevious encoding.
Ack_Action :: struct {
	sidechain: u8,
	alarm:     bool,
	m6id:      [32]byte, // the upvoted bundle when !alarm
}

State :: struct {
	slots:     [256]Sidechain,
	active:    [dynamic]u8, // active slot numbers, ascending (derived from slots)
	proposals: [dynamic]Proposal,
	bundles:   [dynamic]Bundle,
	last_acks: [dynamic]Ack_Action,
}

state_init :: proc(st: ^State) {
	st.active = make([dynamic]u8, 0, 8)
	st.proposals = make([dynamic]Proposal, 0, 4)
	st.bundles = make([dynamic]Bundle, 0, 8)
	st.last_acks = make([dynamic]Ack_Action, 0, 8)
}

state_destroy :: proc(st: ^State) {
	for p in st.proposals {
		delete(p.description)
	}
	delete(st.proposals)
	delete(st.bundles)
	delete(st.last_acks)
	delete(st.active)
	for &s in st.slots {
		delete(s.description)
	}
}

active_count :: proc(st: ^State) -> int {
	return len(st.active)
}

// Rebuild the ascending list of active slots (after an activation or a load).
rebuild_active :: proc(st: ^State) {
	clear(&st.active)
	for s, n in st.slots {
		if s.active {
			append(&st.active, u8(n))
		}
	}
}

_clone_bytes :: proc(b: []byte) -> []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}

// The nth pending bundle of one sidechain, in proposal order.
_bundle_at :: proc(st: ^State, sidechain: u8, nth: int) -> ^Bundle {
	k := 0
	for &b in st.bundles {
		if b.sidechain != sidechain { continue }
		if k == nth { return &b }
		k += 1
	}
	return nil
}

_find_bundle :: proc(st: ^State, sidechain: u8, m6id: [32]byte) -> int {
	for b, i in st.bundles {
		if b.sidechain == sidechain && b.m6id == m6id { return i }
	}
	return -1
}

// BMM commitments accepted by this block's coinbase (M7), by slot.
Bmm_Accepts :: struct {
	has:    [256]bool,
	h_star: [256][32]byte,
}

// Connect the coinbase half of a block: M1-M4 and M7 in output order, then
// the proposal and bundle expiries. Returns "" or the reason the block is
// invalid; the state may be partly updated on a violation, so the caller
// restores its pre-block snapshot.
apply_coinbase :: proc(st: ^State, params: ^Params, coinbase_scripts: [][]byte, height: int, accepts: ^Bmm_Accepts) -> string {
	h := u32(height)

	// Parse, and enforce how many of each message one coinbase may carry:
	// one M1, one M2 per slot, one M3, one M4, one M7 per slot.
	msgs := make([dynamic]Coinbase_Msg, 0, 8, context.temp_allocator)
	seen_m1, seen_m3, seen_m4: bool
	m2_slots, m7_slots: [256]bool
	for spk in coinbase_scripts {
		msg, ok := parse_coinbase_msg(spk)
		if !ok { continue }
		switch msg.kind {
		case .M1_Propose_Sidechain:
			if seen_m1 { return "more than one M1 (sidechain proposal) in the coinbase" }
			seen_m1 = true
		case .M2_Ack_Sidechain:
			if m2_slots[msg.sidechain] { return "more than one M2 (proposal ack) for the same slot" }
			m2_slots[msg.sidechain] = true
		case .M3_Propose_Bundle:
			if seen_m3 { return "more than one M3 (bundle proposal) in the coinbase" }
			seen_m3 = true
		case .M4_Ack_Bundles:
			if seen_m4 { return "more than one M4 (bundle acks) in the coinbase" }
			seen_m4 = true
		case .M7_Bmm_Accept:
			if m7_slots[msg.sidechain] { return "more than one M7 (BMM accept) for the same slot" }
			m7_slots[msg.sidechain] = true
		}
		append(&msgs, msg)
	}

	// The effective M4 of this block; empty when there is none (no M4 at all
	// is an all-abstain vote).
	new_acks := make([dynamic]Ack_Action, 0, 8, context.temp_allocator)

	for &msg in msgs {
		switch msg.kind {
		case .M1_Propose_Sidechain:
			// A re-proposal of a pending (slot, description) is ignored, so
			// miners cannot reset its vote count.
			hash := description_hash(msg.description)
			dup := false
			for p in st.proposals {
				if p.sidechain == msg.sidechain && p.hash == hash { dup = true; break }
			}
			if dup { continue }
			append(&st.proposals, Proposal {
				sidechain       = msg.sidechain,
				description     = _clone_bytes(msg.description),
				hash            = hash,
				vote_count      = 0,
				proposal_height = h,
			})

		case .M2_Ack_Sidechain:
			idx := -1
			for p, i in st.proposals {
				if p.sidechain == msg.sidechain && p.hash == msg.hash { idx = i; break }
			}
			if idx < 0 { continue } // acks nothing we know: ignored
			p := &st.proposals[idx]
			// An ack only counts once the proposal is in an ancestor block.
			if p.proposal_height == h { continue }
			if p.vote_count < max(u16) { p.vote_count += 1 }
			age := h > p.proposal_height ? h - p.proposal_height : 0
			slot := &st.slots[msg.sidechain]
			activated: bool
			if slot.active {
				activated = p.vote_count > params.bundle_threshold && age <= u32(params.bundle_max_age)
			} else {
				activated = p.vote_count > params.slot_threshold && age <= u32(params.slot_max_age)
			}
			if !activated { continue }
			// The proposal takes the slot. The slot's treasury and pending
			// bundles carry over to a replacement.
			delete(slot.description)
			slot.active = true
			slot.description = p.description // ownership moves
			slot.hash = p.hash
			slot.vote_count = p.vote_count
			slot.proposal_height = p.proposal_height
			slot.activation_height = h
			ordered_remove(&st.proposals, idx)
			rebuild_active(st)

		case .M3_Propose_Bundle:
			if !st.slots[msg.sidechain].active {
				return "M3 proposes a bundle for an inactive sidechain slot"
			}
			// Re-proposing a pending bundle would reset its ACKs and age.
			if _find_bundle(st, msg.sidechain, msg.hash) >= 0 {
				return "M3 proposes a bundle that is already pending"
			}
			// A new bundle starts with an ACK score of 1.
			append(&st.bundles, Bundle{sidechain = msg.sidechain, m6id = msg.hash, vote_count = 1, proposal_height = h})

		case .M4_Ack_Bundles:
			if v := _m4_actions(st, &msg, &new_acks); v != "" {
				return v
			}
			_apply_ack_actions(st, new_acks[:])

		case .M7_Bmm_Accept:
			accepts.has[msg.sidechain] = true
			accepts.h_star[msg.sidechain] = msg.hash
		}
	}

	clear(&st.last_acks)
	append(&st.last_acks, ..new_acks[:])

	// Proposals that ran out of time, or can no longer reach their threshold
	// in the blocks they have left.
	for i := len(st.proposals) - 1; i >= 0; i -= 1 {
		p := &st.proposals[i]
		age := h > p.proposal_height ? h - p.proposal_height : 0
		max_age, threshold: u32
		if st.slots[p.sidechain].active {
			max_age, threshold = u32(params.bundle_max_age), u32(params.bundle_threshold)
		} else {
			max_age, threshold = u32(params.slot_max_age), u32(params.slot_threshold)
		}
		max_fails := max_age > threshold ? max_age - threshold : 0
		fails := age > u32(p.vote_count) ? age - u32(p.vote_count) : 0
		if age > max_age || (age > max_fails && fails >= max_fails) {
			delete(p.description)
			ordered_remove(&st.proposals, i)
		}
	}

	// Bundles older than the withdrawal window fail.
	for i := len(st.bundles) - 1; i >= 0; i -= 1 {
		b := st.bundles[i]
		age := h > b.proposal_height ? h - b.proposal_height : 0
		if age > u32(params.bundle_max_age) {
			ordered_remove(&st.bundles, i)
		}
	}
	return ""
}

// Resolve an M4 into one action per sidechain, against the current state.
_m4_actions :: proc(st: ^State, msg: ^Coinbase_Msg, out: ^[dynamic]Ack_Action) -> string {
	switch msg.m4_encoding {
	case M4_ONE_BYTE, M4_TWO_BYTES:
		if msg.m4_encoding == M4_TWO_BYTES {
			// TwoBytes is only allowed if some element needs two bytes.
			within := true
			for v in msg.m4_votes {
				if v > M4_MAX_ONE_BYTE_VALUE { within = false; break }
			}
			if within { return "M4 uses the two-byte encoding with every vote in one-byte range" }
		}
		if len(msg.m4_votes) != len(st.active) {
			return "M4 does not carry one vote per active sidechain"
		}
		for vote, idx in msg.m4_votes {
			sidechain := st.active[idx]
			if vote == M4_ABSTAIN { continue }
			if vote == M4_ALARM {
				if _any_positive(st, sidechain) {
					append(out, Ack_Action{sidechain = sidechain, alarm = true})
				}
				continue
			}
			b := _bundle_at(st, sidechain, int(vote))
			if b == nil {
				return "M4 upvotes a bundle index that does not exist"
			}
			if b.vote_count < max(u16) {
				append(out, Ack_Action{sidechain = sidechain, m6id = b.m6id})
			}
		}

	case M4_LEADING_BY_50:
		// Upvote the bundle leading its sidechain's next-best by the margin;
		// a sole bundle leads an implicit rival with no votes.
		for sidechain in st.active {
			lead, second: int = -1, 0
			lead_id: [32]byte
			for b in st.bundles {
				if b.sidechain != sidechain { continue }
				v := int(b.vote_count)
				if v > lead {
					if lead > second { second = lead }
					lead = v
					lead_id = b.m6id
				} else if v > second {
					second = v
				}
			}
			if lead < 0 { continue } // no pending bundle
			if lead - second >= LEADING_BY_50_MARGIN && lead < int(max(u16)) {
				append(out, Ack_Action{sidechain = sidechain, m6id = lead_id})
			}
		}

	case M4_REPEAT_PREVIOUS:
		// The previous block's M4, re-derived against the current state.
		for prev in st.last_acks {
			if prev.alarm {
				if _any_positive(st, prev.sidechain) {
					append(out, Ack_Action{sidechain = prev.sidechain, alarm = true})
				}
				continue
			}
			i := _find_bundle(st, prev.sidechain, prev.m6id)
			if i < 0 { continue }                              // no longer pending: no vote
			if st.bundles[i].vote_count == max(u16) { continue } // saturated: no vote
			append(out, Ack_Action{sidechain = prev.sidechain, m6id = prev.m6id})
		}
	}
	return ""
}

_any_positive :: proc(st: ^State, sidechain: u8) -> bool {
	for b in st.bundles {
		if b.sidechain == sidechain && b.vote_count > 0 { return true }
	}
	return false
}

// An upvote adds one to its bundle and takes one from every other bundle of
// that sidechain; an alarm takes one from all of them. Counts stop at zero.
_apply_ack_actions :: proc(st: ^State, actions: []Ack_Action) {
	for a in actions {
		for &b in st.bundles {
			if b.sidechain != a.sidechain { continue }
			if !a.alarm && b.m6id == a.m6id {
				b.vote_count += 1
			} else if b.vote_count > 0 {
				b.vote_count -= 1
			}
		}
	}
}
