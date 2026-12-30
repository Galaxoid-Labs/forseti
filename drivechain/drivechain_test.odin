package drivechain

import "core:encoding/hex"
import "core:testing"
import "../wire"

// --- helpers ---

_unhex :: proc(s: string) -> []byte {
	b, _ := hex.decode(transmute([]byte)s, context.temp_allocator)
	return b
}

// `OP_RETURN <push payload>`.
_msg_script :: proc(payload: []byte) -> []byte {
	out := make([dynamic]byte, 0, len(payload) + 3, context.temp_allocator)
	append(&out, 0x6a)
	if len(payload) <= 75 {
		append(&out, byte(len(payload)))
	} else {
		append(&out, 0x4c, byte(len(payload)))
	}
	append(&out, ..payload)
	return out[:]
}

_tagged :: proc(tag: [4]byte, body: ..byte) -> []byte {
	tag := tag
	p := make([dynamic]byte, 0, 4 + len(body), context.temp_allocator)
	append(&p, ..tag[:])
	append(&p, ..body)
	return _msg_script(p[:])
}

_m1 :: proc(slot: u8, description: []byte) -> []byte {
	body := make([dynamic]byte, 0, 1 + len(description), context.temp_allocator)
	append(&body, slot)
	append(&body, ..description)
	return _tagged(TAG_M1_PROPOSE_SIDECHAIN, ..body[:])
}

_slot_hash :: proc(tag: [4]byte, slot: u8, hash: [32]byte) -> []byte {
	hash := hash
	body: [33]byte
	body[0] = slot
	copy(body[1:], hash[:])
	return _tagged(tag, ..body[:])
}

_m4 :: proc(encoding: u8, votes: ..byte) -> []byte {
	body := make([dynamic]byte, 0, 1 + len(votes), context.temp_allocator)
	append(&body, encoding)
	append(&body, ..votes)
	return _tagged(TAG_M4_ACK_BUNDLES, ..body[:])
}

_treasury_script :: proc(opcode: u8, slot: u8) -> []byte {
	s := make([]byte, 4, context.temp_allocator)
	s[0] = opcode; s[1] = 0x01; s[2] = slot; s[3] = 0x51
	return s
}

_tx :: proc(inputs: []wire.Outpoint, outputs: []wire.Tx_Out) -> wire.Tx {
	ins := make([]wire.Tx_In, len(inputs), context.temp_allocator)
	for op, i in inputs {
		ins[i] = wire.Tx_In{previous_output = op, sequence = 0xffffffff}
	}
	return wire.Tx{version = 2, inputs = ins, outputs = outputs}
}

// One block: a coinbase carrying `scripts`, then `txs`.
_block :: proc(st: ^State, params: ^Params, height: int, scripts: [][]byte, txs: []wire.Tx = nil, prev: [32]byte = {}) -> string {
	outs := make([]wire.Tx_Out, len(scripts) + 1, context.temp_allocator)
	outs[0] = wire.Tx_Out{value = 50_0000_0000, script_pubkey = []byte{0x51}}
	for s, i in scripts {
		outs[i + 1] = wire.Tx_Out{script_pubkey = s}
	}
	all := make([]wire.Tx, len(txs) + 1, context.temp_allocator)
	all[0] = _tx([]wire.Outpoint{{index = 0xffffffff}}, outs)
	copy(all[1:], txs)
	ids := make([][32]byte, len(all), context.temp_allocator)
	for i in 0 ..< len(all) {
		ids[i] = wire.tx_id(&all[i])
	}
	return apply_full_block(st, params, all, ids, prev, height)
}

// Propose a sidechain at `height` and ack it until it activates (SHORT
// params: more than 5 votes). Returns the next free height.
_activate :: proc(t: ^testing.T, st: ^State, params: ^Params, slot: u8, height: int) -> int {
	desc := []byte{0, 1, 'a' + slot % 26}
	testing.expect_value(t, _block(st, params, height, [][]byte{_m1(slot, desc)}), "")
	ack := _slot_hash(TAG_M2_ACK_SIDECHAIN, slot, description_hash(desc))
	h := height + 1
	for !st.slots[slot].active {
		testing.expect_value(t, _block(st, params, h, [][]byte{ack}), "")
		h += 1
		if h > height + 20 {
			testing.fail_now(t, "sidechain never activated")
		}
	}
	return h
}

_votes :: proc(st: ^State, m6id: [32]byte) -> int {
	for b in st.bundles {
		if b.m6id == m6id { return int(b.vote_count) }
	}
	return -1
}

// --- message codecs: bytes taken from the eCash Signet chain ---

@(test)
test_parse_onchain_messages :: proc(t: ^testing.T) {
	// Block 3: M1 for slot 4 (OP_PUSHDATA1) and the M2 acking block 2's slot 2 proposal.
	m1, ok1 := parse_coinbase_msg(_unhex("6a4c62d5e0c4af040009426974417373657473412073696465636861696e20666f72206469676974616c2061737365747345ae898ac83b47bb4d62b3ea509d2fd0275ebe31ef93da6e32dacd72f8a0912a664d418f3523f96e8222999f9fec6686b7a0642d"))
	testing.expect(t, ok1, "M1 parses")
	testing.expect_value(t, m1.kind, Coinbase_Msg_Kind.M1_Propose_Sidechain)
	testing.expect_value(t, m1.sidechain, u8(4))
	decl, dok := parse_declaration(m1.description)
	testing.expect(t, dok, "declaration parses")
	testing.expect_value(t, decl.title, "BitAssets")
	testing.expect_value(t, decl.description, "A sidechain for digital assets")
	testing.expect_value(t, decl.hash_id_1[0], byte(0x45))
	testing.expect_value(t, decl.hash_id_2[19], byte(0x2d))

	m2, ok2 := parse_coinbase_msg(_unhex("6a25d6e1c5df029edc9b354ee5ae724de8ad6c9b97fd4014ea1a041670b95e96db70b26f716209"))
	testing.expect(t, ok2, "M2 parses")
	testing.expect_value(t, m2.kind, Coinbase_Msg_Kind.M2_Ack_Sidechain)
	testing.expect_value(t, m2.sidechain, u8(2))

	// The M2 commits to sha256d of block 2's slot-2 description.
	bitnames := _unhex("00084269744e616d6573412076617269616e74206f66204e616d65636f696e2f426974444e5320746861742061696d7320746f207265706c616365204943414e4e2b4dfd7a97c94502ed88441e917b13533a30929a028568231eacccc6c25daf2367a981fe0f2ea78126e7ad94d4f233c5bfdc1575")
	testing.expect_value(t, description_hash(bitnames), m2.hash)

	// Block 119: M7 in the coinbase, the matching M8 in tx 1.
	m7, ok7 := parse_coinbase_msg(_unhex("6a25d161736809913677e978653f33c4343799da83e810b839bb780e688215c247d02eee938631"))
	testing.expect(t, ok7, "M7 parses")
	testing.expect_value(t, m7.kind, Coinbase_Msg_Kind.M7_Bmm_Accept)
	testing.expect_value(t, m7.sidechain, u8(9))
	m8, ok8 := parse_m8_script(_unhex("6a4400bf0009913677e978653f33c4343799da83e810b839bb780e688215c247d02eee9386314b9c848b5494129d8e0ac6a4376ae50946152c0091eae935660f9622a1010000"))
	testing.expect(t, ok8, "M8 parses")
	testing.expect_value(t, m8.sidechain, u8(9))
	testing.expect_value(t, m8.h_star, m7.hash)
	testing.expect_value(t, m8.prev_main_block[31], byte(0x00))
	testing.expect_value(t, m8.prev_main_block[0], byte(0x4b))
}

@(test)
test_malformed_messages_are_ordinary_scripts :: proc(t: ^testing.T) {
	h: [32]byte
	ok: bool
	// The pre-enforcer M2 tag.
	_, ok = parse_coinbase_msg(_slot_hash([4]byte{0xd6, 0xe1, 0xc5, 0xbf}, 1, h))
	testing.expect(t, !ok, "old M2 tag is not a message")
	// Wrong lengths.
	_, ok = parse_coinbase_msg(_tagged(TAG_M2_ACK_SIDECHAIN, 1, 2, 3))
	testing.expect(t, !ok, "short M2")
	_, ok = parse_coinbase_msg(_tagged(TAG_M1_PROPOSE_SIDECHAIN))
	testing.expect(t, !ok, "M1 without a slot")
	_, ok = parse_coinbase_msg(_tagged(TAG_M1_PROPOSE_SIDECHAIN, 7))
	testing.expect(t, ok, "M1 with an empty description is valid")
	// Anything after the push.
	trailing := make([dynamic]byte, context.temp_allocator)
	append(&trailing, .._slot_hash(TAG_M7_BMM_ACCEPT, 1, h))
	append(&trailing, 0x51)
	_, ok = parse_coinbase_msg(trailing[:])
	testing.expect(t, !ok, "instruction after the push")
	// A push that runs past the script.
	_, ok = parse_coinbase_msg([]byte{0x6a, 0x25, 0xd1, 0x61, 0x73, 0x68})
	testing.expect(t, !ok, "truncated push")
	// M4: unknown encoding, data where none belongs, odd two-byte vector.
	_, ok = parse_coinbase_msg(_m4(0x04))
	testing.expect(t, !ok, "unknown M4 encoding")
	_, ok = parse_coinbase_msg(_m4(M4_REPEAT_PREVIOUS, 0))
	testing.expect(t, !ok, "RepeatPrevious carries no data")
	_, ok = parse_coinbase_msg(_m4(M4_TWO_BYTES, 1, 0, 2))
	testing.expect(t, !ok, "odd two-byte vector")
	m4, ok4 := parse_coinbase_msg(_m4(M4_ONE_BYTE, 0xff, 0xfe, 3))
	testing.expect(t, ok4, "one-byte M4")
	testing.expect_value(t, m4.m4_votes[0], M4_ABSTAIN)
	testing.expect_value(t, m4.m4_votes[1], M4_ALARM)
	testing.expect_value(t, m4.m4_votes[2], u16(3))
	m4, ok4 = parse_coinbase_msg(_m4(M4_TWO_BYTES, 0x2c, 0x01))
	testing.expect(t, ok4, "two-byte M4")
	testing.expect_value(t, m4.m4_votes[0], u16(300))

	// The other network's opcode is not a treasury output.
	_, ok = parse_op_drivechain(OP_NOP5, _treasury_script(OP_NOP8, 1))
	testing.expect(t, !ok, "0xb7 under OP_NOP5 rules")
	n, ok5 := parse_op_drivechain(OP_NOP8, _treasury_script(OP_NOP8, 9))
	testing.expect(t, ok5 && n == 9, "0xb7 under OP_NOP8 rules")
}

// --- sidechain proposals ---

@(test)
test_sidechain_activation :: proc(t: ^testing.T) {
	st: State
	state_init(&st)
	defer state_destroy(&st)
	params := PARAMS_SHORT

	desc := []byte{0, 1, 'x', 'y'}
	hash := description_hash(desc)
	ack := _slot_hash(TAG_M2_ACK_SIDECHAIN, 3, hash)

	// An ack in the proposal's own block does not count.
	testing.expect_value(t, _block(&st, &params, 2, [][]byte{_m1(3, desc), ack}), "")
	testing.expect_value(t, len(st.proposals), 1)
	testing.expect_value(t, st.proposals[0].vote_count, u16(0))

	// Re-proposing does not reset the count; an ack for an unknown proposal is ignored.
	other: [32]byte = {0 = 9}
	testing.expect_value(t, _block(&st, &params, 3, [][]byte{ack, _m1(3, desc), _slot_hash(TAG_M2_ACK_SIDECHAIN, 4, other)}), "")
	testing.expect_value(t, len(st.proposals), 1)
	testing.expect_value(t, st.proposals[0].vote_count, u16(1))
	testing.expect_value(t, st.proposals[0].proposal_height, u32(2))

	// Votes must EXCEED the threshold (5): five is not enough.
	for h in 4 ..= 7 {
		testing.expect_value(t, _block(&st, &params, h, [][]byte{ack}), "")
	}
	testing.expect_value(t, st.proposals[0].vote_count, u16(5))
	testing.expect(t, !st.slots[3].active, "not active at 5 votes")

	testing.expect_value(t, _block(&st, &params, 8, [][]byte{ack}), "")
	testing.expect(t, st.slots[3].active, "active at 6 votes")
	testing.expect_value(t, len(st.proposals), 0)
	testing.expect_value(t, st.slots[3].vote_count, u16(6))
	testing.expect_value(t, st.slots[3].proposal_height, u32(2))
	testing.expect_value(t, st.slots[3].activation_height, u32(8))
	testing.expect_value(t, st.slots[3].hash, hash)
	testing.expect_value(t, active_count(&st), 1)
}

@(test)
test_proposal_expires :: proc(t: ^testing.T) {
	st: State
	state_init(&st)
	defer state_destroy(&st)
	params := PARAMS_SHORT

	// Never acked: it can still make it while age <= max_age - threshold (5),
	// and is dropped once its misses reach that.
	testing.expect_value(t, _block(&st, &params, 10, [][]byte{_m1(1, []byte{1})}), "")
	for h in 11 ..= 15 {
		testing.expect_value(t, _block(&st, &params, h, nil), "")
	}
	testing.expect_value(t, len(st.proposals), 1)
	testing.expect_value(t, _block(&st, &params, 16, nil), "")
	testing.expect_value(t, len(st.proposals), 0)
	testing.expect_value(t, active_count(&st), 0)
}

@(test)
test_below_activation_height_is_ignored :: proc(t: ^testing.T) {
	st: State
	state_init(&st)
	defer state_destroy(&st)
	params := PARAMS_ECASH_MAINNET

	// Two M1s would be a violation — but not before the fork.
	two := [][]byte{_m1(1, []byte{1}), _m1(2, []byte{2})}
	testing.expect_value(t, _block(&st, &params, 973_727, two), "")
	testing.expect_value(t, len(st.proposals), 0)
	testing.expect(t, _block(&st, &params, 973_728, two) != "", "enforced from the fork block")

	never := PARAMS_BITCOIN_MAINNET
	testing.expect_value(t, _block(&st, &never, 2_000_000, two), "")
}

@(test)
test_coinbase_message_limits :: proc(t: ^testing.T) {
	params := PARAMS_SHORT
	h: [32]byte
	cases := [][][]byte {
		{_m1(1, []byte{1}), _m1(2, []byte{2})},
		{_slot_hash(TAG_M2_ACK_SIDECHAIN, 1, h), _slot_hash(TAG_M2_ACK_SIDECHAIN, 1, {0 = 1})},
		{_slot_hash(TAG_M7_BMM_ACCEPT, 1, h), _slot_hash(TAG_M7_BMM_ACCEPT, 1, {0 = 1})},
		{_m4(M4_ONE_BYTE), _m4(M4_REPEAT_PREVIOUS)},
		{_slot_hash(TAG_M3_PROPOSE_BUNDLE, 1, h)}, // inactive slot
	}
	for c in cases {
		st: State
		state_init(&st)
		testing.expect(t, _block(&st, &params, 5, c) != "", "violation")
		state_destroy(&st)
	}
	// Different slots are fine.
	st: State
	state_init(&st)
	defer state_destroy(&st)
	ok := [][]byte {
		_slot_hash(TAG_M2_ACK_SIDECHAIN, 1, h), _slot_hash(TAG_M2_ACK_SIDECHAIN, 2, h),
		_slot_hash(TAG_M7_BMM_ACCEPT, 1, h), _slot_hash(TAG_M7_BMM_ACCEPT, 2, h),
	}
	testing.expect_value(t, _block(&st, &params, 5, ok), "")
}

// --- withdrawal bundles ---

@(test)
test_bundle_votes :: proc(t: ^testing.T) {
	st: State
	state_init(&st)
	defer state_destroy(&st)
	params := PARAMS_SHORT
	params.bundle_max_age = 1000

	h := _activate(t, &st, &params, 1, 2)
	a: [32]byte = {0 = 0xaa}
	b: [32]byte = {0 = 0xbb}
	blk :: proc(t: ^testing.T, st: ^State, params: ^Params, h: ^int, scripts: ..[]byte) {
		testing.expect_value(t, _block(st, params, h^, scripts), "")
		h^ += 1
	}

	blk(t, &st, &params, &h, _slot_hash(TAG_M3_PROPOSE_BUNDLE, 1, a))
	blk(t, &st, &params, &h, _slot_hash(TAG_M3_PROPOSE_BUNDLE, 1, b))
	testing.expect_value(t, _votes(&st, a), 1) // a bundle starts at 1
	testing.expect_value(t, _votes(&st, b), 1)

	// Re-proposing a pending bundle is invalid (state restored by the caller).
	snap := serialize_state(&st, context.temp_allocator)
	testing.expect(t, _block(&st, &params, h, [][]byte{_slot_hash(TAG_M3_PROPOSE_BUNDLE, 1, a)}) != "", "duplicate M3")

	// Upvote index 0: +1 for it, -1 for the sidechain's other bundles.
	blk(t, &st, &params, &h, _m4(M4_ONE_BYTE, 0))
	testing.expect_value(t, _votes(&st, a), 2)
	testing.expect_value(t, _votes(&st, b), 0)
	// RepeatPrevious.
	blk(t, &st, &params, &h, _m4(M4_REPEAT_PREVIOUS))
	testing.expect_value(t, _votes(&st, a), 3)
	testing.expect_value(t, _votes(&st, b), 0) // stops at zero
	// Alarm: everything down.
	blk(t, &st, &params, &h, _m4(M4_ONE_BYTE, 0xfe))
	testing.expect_value(t, _votes(&st, a), 2)
	// RepeatPrevious repeats the alarm.
	blk(t, &st, &params, &h, _m4(M4_REPEAT_PREVIOUS))
	testing.expect_value(t, _votes(&st, a), 1)
	// No M4 = abstain; repeating that does nothing.
	blk(t, &st, &params, &h)
	blk(t, &st, &params, &h, _m4(M4_REPEAT_PREVIOUS))
	testing.expect_value(t, _votes(&st, a), 1)
	// Explicit abstain.
	blk(t, &st, &params, &h, _m4(M4_ONE_BYTE, 0xff))
	testing.expect_value(t, _votes(&st, a), 1)
	// Upvote index 1.
	blk(t, &st, &params, &h, _m4(M4_ONE_BYTE, 1))
	testing.expect_value(t, _votes(&st, a), 0)
	testing.expect_value(t, _votes(&st, b), 1)
	// Two-byte encoding with a two-byte value (abstain 0xffff).
	blk(t, &st, &params, &h, _m4(M4_TWO_BYTES, 0xff, 0xff))
	testing.expect_value(t, _votes(&st, b), 1)

	// Invalid: wrong vector length, index out of range, needless two-byte encoding.
	testing.expect(t, _block(&st, &params, h, [][]byte{_m4(M4_ONE_BYTE)}) != "", "no votes for an active sidechain")
	testing.expect(t, _block(&st, &params, h, [][]byte{_m4(M4_ONE_BYTE, 0, 0)}) != "", "too many votes")
	testing.expect(t, _block(&st, &params, h, [][]byte{_m4(M4_ONE_BYTE, 2)}) != "", "index out of range")
	testing.expect(t, _block(&st, &params, h, [][]byte{_m4(M4_TWO_BYTES, 1, 0)}) != "", "two-byte encoding of a one-byte vote")
	_ = snap

	// LeadingBy50: the leader is upvoted only when 50 ahead of the runner-up.
	st.bundles[0].vote_count = 60
	st.bundles[1].vote_count = 11
	blk(t, &st, &params, &h, _m4(M4_LEADING_BY_50))
	testing.expect_value(t, _votes(&st, a), 60)
	testing.expect_value(t, _votes(&st, b), 11)
	st.bundles[1].vote_count = 10
	blk(t, &st, &params, &h, _m4(M4_LEADING_BY_50))
	testing.expect_value(t, _votes(&st, a), 61)
	testing.expect_value(t, _votes(&st, b), 9)
}

@(test)
test_bundle_expires :: proc(t: ^testing.T) {
	st: State
	state_init(&st)
	defer state_destroy(&st)
	params := PARAMS_SHORT

	h := _activate(t, &st, &params, 1, 2)
	a: [32]byte = {0 = 0xaa}
	testing.expect_value(t, _block(&st, &params, h, [][]byte{_slot_hash(TAG_M3_PROPOSE_BUNDLE, 1, a)}), "")
	for i in 1 ..= 10 {
		testing.expect_value(t, _block(&st, &params, h + i, nil), "")
	}
	testing.expect_value(t, len(st.bundles), 1) // age 10 = max age: still pending
	testing.expect_value(t, _block(&st, &params, h + 11, nil), "")
	testing.expect_value(t, len(st.bundles), 0)
}

// --- deposits and withdrawals ---

@(test)
test_deposits :: proc(t: ^testing.T) {
	st: State
	state_init(&st)
	defer state_destroy(&st)
	params := PARAMS_SHORT
	h := _activate(t, &st, &params, 1, 2)

	esc := _treasury_script(OP_NOP5, 1)
	addr := _msg_script([]byte{'a', 'd', 'd', 'r'})
	funding :: proc(n: byte) -> wire.Outpoint { return wire.Outpoint{hash = {0 = n}, index = 0} }

	// A treasury script for an INACTIVE slot is an ordinary output.
	stray := _tx([]wire.Outpoint{funding(1)}, []wire.Tx_Out{{value = 5, script_pubkey = _treasury_script(OP_NOP5, 2)}})
	testing.expect_value(t, _block(&st, &params, h, nil, []wire.Tx{stray}), "")
	// So is the other opcode's script for an active slot.
	stray = _tx([]wire.Outpoint{funding(1)}, []wire.Tx_Out{{value = 5, script_pubkey = _treasury_script(OP_NOP8, 1)}})
	testing.expect_value(t, _block(&st, &params, h + 1, nil, []wire.Tx{stray}), "")
	testing.expect(t, !st.slots[1].has_ctip, "no treasury yet")

	// A deposit needs its address output right after the treasury output.
	no_addr := _tx([]wire.Outpoint{funding(2)}, []wire.Tx_Out{{value = 1000, script_pubkey = esc}})
	snap := serialize_state(&st, context.temp_allocator)
	testing.expect(t, _block(&st, &params, h + 2, nil, []wire.Tx{no_addr}) != "", "deposit without an address")
	testing.expect_value(t, string(serialize_state(&st, context.temp_allocator)), string(snap))

	// First deposit creates the treasury (sequence 0).
	d1 := _tx([]wire.Outpoint{funding(2)}, []wire.Tx_Out{{value = 1000, script_pubkey = esc}, {script_pubkey = addr}})
	d1_id := wire.tx_id(&d1)
	testing.expect_value(t, _block(&st, &params, h + 2, nil, []wire.Tx{d1}), "")
	testing.expect(t, st.slots[1].has_ctip, "treasury exists")
	testing.expect_value(t, st.slots[1].ctip_txid, d1_id)
	testing.expect_value(t, st.slots[1].ctip_amount, i64(1000))
	testing.expect_value(t, st.slots[1].treasury_count, u64(1))

	// Second deposit spends the treasury and adds to it.
	d2 := _tx([]wire.Outpoint{{hash = d1_id, index = 0}, funding(3)}, []wire.Tx_Out{{value = 1500, script_pubkey = esc}, {script_pubkey = addr}})
	d2_id := wire.tx_id(&d2)
	testing.expect_value(t, _block(&st, &params, h + 3, nil, []wire.Tx{d2}), "")
	testing.expect_value(t, st.slots[1].ctip_txid, d2_id)
	testing.expect_value(t, st.slots[1].ctip_amount, i64(1500))
	testing.expect_value(t, st.slots[1].treasury_count, u64(2))
	snap = serialize_state(&st, context.temp_allocator)

	// Spending the treasury without creating a new one drains the slot: invalid.
	drain := _tx([]wire.Outpoint{{hash = d2_id, index = 0}}, []wire.Tx_Out{{value = 1500, script_pubkey = []byte{0x51}}})
	testing.expect(t, _block(&st, &params, h + 4, nil, []wire.Tx{drain}) != "", "treasury drained")
	_restore(t, &st, snap)

	// Same value in and out is not a deposit or a withdrawal.
	same := _tx([]wire.Outpoint{{hash = d2_id, index = 0}}, []wire.Tx_Out{{value = 1500, script_pubkey = esc}})
	testing.expect(t, _block(&st, &params, h + 4, nil, []wire.Tx{same}) != "", "zero diff")
	_restore(t, &st, snap)

	// Two treasury outputs for one sidechain.
	twice := _tx([]wire.Outpoint{funding(4)}, []wire.Tx_Out{{value = 10, script_pubkey = esc}, {script_pubkey = addr}, {value = 10, script_pubkey = esc}, {script_pubkey = addr}})
	testing.expect(t, _block(&st, &params, h + 4, nil, []wire.Tx{twice}) != "", "two treasury outputs")
	_restore(t, &st, snap)

	// A deposit that does not spend the existing treasury must be folded into
	// it later in the same block…
	loose := _tx([]wire.Outpoint{funding(5)}, []wire.Tx_Out{{value = 200, script_pubkey = esc}, {script_pubkey = addr}})
	loose_id := wire.tx_id(&loose)
	testing.expect(t, _block(&st, &params, h + 4, nil, []wire.Tx{loose}) != "", "unconsolidated deposit")
	_restore(t, &st, snap)
	// …by a transaction spending both (same total: a pure consolidation).
	fold := _tx([]wire.Outpoint{{hash = d2_id, index = 0}, {hash = loose_id, index = 0}}, []wire.Tx_Out{{value = 1700, script_pubkey = esc}})
	testing.expect_value(t, _block(&st, &params, h + 4, nil, []wire.Tx{loose, fold}), "")
	testing.expect_value(t, st.slots[1].ctip_txid, wire.tx_id(&fold))
	testing.expect_value(t, st.slots[1].ctip_amount, i64(1700))
	testing.expect_value(t, st.slots[1].treasury_count, u64(3))
}

_restore :: proc(t: ^testing.T, st: ^State, snap: []byte) {
	state_destroy(st)
	st^ = {}
	state_init(st)
	testing.expect(t, deserialize_state(snap, st), "snapshot restores")
}

@(test)
test_withdrawal :: proc(t: ^testing.T) {
	st: State
	state_init(&st)
	defer state_destroy(&st)
	params := PARAMS_SHORT
	h := _activate(t, &st, &params, 1, 2)

	esc := _treasury_script(OP_NOP5, 1)
	addr := _msg_script([]byte{'a'})
	d1 := _tx([]wire.Outpoint{{hash = {0 = 2}}}, []wire.Tx_Out{{value = 1000, script_pubkey = esc}, {script_pubkey = addr}})
	d1_id := wire.tx_id(&d1)
	testing.expect_value(t, _block(&st, &params, h, nil, []wire.Tx{d1}), "")

	// The withdrawal: treasury 1000 -> 400, 500 paid out, 100 fee.
	payout := []byte{0x00, 0x14, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20}
	m6 := _tx([]wire.Outpoint{{hash = d1_id, index = 0}}, []wire.Tx_Out{{value = 400, script_pubkey = esc}, {value = 500, script_pubkey = payout}})
	m6id, slot, why := compute_m6id(OP_NOP5, &m6, 1000)
	testing.expect_value(t, why, "")
	testing.expect_value(t, slot, u8(1))

	// The id is blind to the treasury outpoint and size: same payouts and fee
	// from a different treasury give the same id.
	other := _tx([]wire.Outpoint{{hash = {0 = 0x77}, index = 3}}, []wire.Tx_Out{{value = 4400, script_pubkey = esc}, {value = 500, script_pubkey = payout}})
	other_id, _, _ := compute_m6id(OP_NOP5, &other, 5000)
	testing.expect_value(t, other_id, m6id)
	// A different fee is a different bundle.
	diff_id, _, _ := compute_m6id(OP_NOP5, &m6, 1001)
	testing.expect(t, diff_id != m6id, "fee is committed")
	// It is the txid of the documented blinded transaction.
	fee_out := []byte{0x6a, 0x08, 0, 0, 0, 0, 0, 0, 0, 100}
	blinded := wire.Tx{version = 2, outputs = []wire.Tx_Out{{script_pubkey = fee_out}, {value = 500, script_pubkey = payout}}}
	testing.expect_value(t, wire.tx_id(&blinded), m6id)
	// More out than the treasury holds.
	_, _, why = compute_m6id(OP_NOP5, &m6, 899)
	testing.expect(t, why != "", "payouts exceed the treasury")

	// Not proposed: invalid.
	snap := serialize_state(&st, context.temp_allocator)
	testing.expect(t, _block(&st, &params, h + 1, nil, []wire.Tx{m6}) != "", "unknown bundle")
	_restore(t, &st, snap)

	// Proposed (1 vote) and acked up to the threshold (5): still not payable.
	testing.expect_value(t, _block(&st, &params, h + 1, [][]byte{_slot_hash(TAG_M3_PROPOSE_BUNDLE, 1, m6id)}), "")
	for i in 2 ..= 5 {
		testing.expect_value(t, _block(&st, &params, h + i, [][]byte{_m4(M4_ONE_BYTE, 0)}), "")
	}
	testing.expect_value(t, _votes(&st, m6id), 5)
	snap = serialize_state(&st, context.temp_allocator)
	testing.expect(t, _block(&st, &params, h + 6, nil, []wire.Tx{m6}) != "", "not enough ACKs")
	_restore(t, &st, snap)

	// One more ack — in the same block as the withdrawal, coinbase first.
	// An M6 with an input that is not treasury value is invalid.
	mixed := _tx([]wire.Outpoint{{hash = d1_id, index = 0}, {hash = {0 = 9}}}, []wire.Tx_Out{{value = 400, script_pubkey = esc}, {value = 500, script_pubkey = payout}})
	testing.expect(t, _block(&st, &params, h + 6, [][]byte{_m4(M4_ONE_BYTE, 0)}, []wire.Tx{mixed}) != "", "foreign input")
	_restore(t, &st, snap)
	// The treasury output must be output 0.
	swapped := _tx([]wire.Outpoint{{hash = d1_id, index = 0}}, []wire.Tx_Out{{value = 500, script_pubkey = payout}, {value = 400, script_pubkey = esc}})
	testing.expect(t, _block(&st, &params, h + 6, [][]byte{_m4(M4_ONE_BYTE, 0)}, []wire.Tx{swapped}) != "", "treasury output not first")
	_restore(t, &st, snap)

	testing.expect_value(t, _block(&st, &params, h + 6, [][]byte{_m4(M4_ONE_BYTE, 0)}, []wire.Tx{m6}), "")
	testing.expect_value(t, len(st.bundles), 0)
	testing.expect_value(t, st.slots[1].ctip_txid, wire.tx_id(&m6))
	testing.expect_value(t, st.slots[1].ctip_amount, i64(400))
	testing.expect_value(t, st.slots[1].treasury_count, u64(2))
}

// --- BIP301 blind merged mining ---

@(test)
test_bmm :: proc(t: ^testing.T) {
	st: State
	state_init(&st)
	defer state_destroy(&st)
	params := PARAMS_SHORT

	prev: [32]byte = {0 = 0x11, 31 = 0x22}
	hstar: [32]byte = {0 = 0x42}
	request :: proc(slot: u8, hstar: [32]byte, prev: [32]byte, salt: byte) -> wire.Tx {
		hstar, prev := hstar, prev
		spk := make([dynamic]byte, 0, 70, context.temp_allocator)
		append(&spk, 0x6a, 68, 0x00, 0xbf, 0x00, slot)
		append(&spk, ..hstar[:])
		append(&spk, ..prev[:])
		ins := make([]wire.Outpoint, 1, context.temp_allocator)
		ins[0] = wire.Outpoint{hash = {0 = salt}}
		outs := make([]wire.Tx_Out, 1, context.temp_allocator)
		outs[0] = wire.Tx_Out{script_pubkey = spk[:]}
		return _tx(ins, outs)
	}
	accept := _slot_hash(TAG_M7_BMM_ACCEPT, 9, hstar)

	// BMM needs no active sidechain.
	testing.expect_value(t, _block(&st, &params, 5, [][]byte{accept}, []wire.Tx{request(9, hstar, prev, 1)}, prev), "")
	// An accept without a request is fine.
	testing.expect_value(t, _block(&st, &params, 6, [][]byte{accept}, nil, prev), "")

	testing.expect(t, _block(&st, &params, 7, nil, []wire.Tx{request(9, hstar, prev, 1)}, prev) != "", "request without accept")
	testing.expect(t, _block(&st, &params, 7, [][]byte{accept}, []wire.Tx{request(9, {0 = 0x43}, prev, 1)}, prev) != "", "different commitment")
	testing.expect(t, _block(&st, &params, 7, [][]byte{accept}, []wire.Tx{request(8, hstar, prev, 1)}, prev) != "", "different slot")
	testing.expect(t, _block(&st, &params, 7, [][]byte{accept}, []wire.Tx{request(9, hstar, {0 = 0x12}, 1)}, prev) != "", "wrong previous block")
	testing.expect(t, _block(&st, &params, 7, [][]byte{accept}, []wire.Tx{request(9, hstar, prev, 1), request(9, hstar, prev, 2)}, prev) != "", "two requests for one slot")
}

// --- persistence ---

@(test)
test_snapshot_roundtrip :: proc(t: ^testing.T) {
	st: State
	state_init(&st)
	defer state_destroy(&st)
	params := PARAMS_SHORT
	h := _activate(t, &st, &params, 1, 2)
	h = _activate(t, &st, &params, 200, h)

	esc := _treasury_script(OP_NOP5, 200)
	d := _tx([]wire.Outpoint{{hash = {0 = 2}}}, []wire.Tx_Out{{value = 77, script_pubkey = esc}, {script_pubkey = _msg_script([]byte{1})}})
	scripts := [][]byte {
		_m1(5, []byte{0, 2, 'h', 'i', 9, 9}),
		_slot_hash(TAG_M3_PROPOSE_BUNDLE, 200, {0 = 0xcc}),
	}
	testing.expect_value(t, _block(&st, &params, h, scripts, []wire.Tx{d}), "")
	testing.expect_value(t, _block(&st, &params, h + 1, [][]byte{_m4(M4_ONE_BYTE, 0xff, 0)}), "")
	testing.expect_value(t, len(st.last_acks), 1)

	blob := serialize_state(&st, context.temp_allocator)
	st2: State
	state_init(&st2)
	defer state_destroy(&st2)
	testing.expect(t, deserialize_state(blob, &st2), "round trip")
	testing.expect_value(t, string(serialize_state(&st2, context.temp_allocator)), string(blob))
	testing.expect_value(t, active_count(&st2), 2)
	testing.expect_value(t, st2.active[0], u8(1))
	testing.expect_value(t, st2.active[1], u8(200))
	testing.expect_value(t, st2.slots[200].ctip_amount, i64(77))
	testing.expect_value(t, len(st2.proposals), 1)
	testing.expect_value(t, len(st2.bundles), 1)
	testing.expect_value(t, st2.bundles[0].vote_count, u16(2))

	// The loaded state behaves like the original: RepeatPrevious needs last_acks.
	testing.expect_value(t, _block(&st2, &params, h + 2, [][]byte{_m4(M4_REPEAT_PREVIOUS)}), "")
	testing.expect_value(t, st2.bundles[0].vote_count, u16(3))

	// Older format, truncation and trailing bytes are refused.
	bad: State
	old := make([]byte, len(blob), context.temp_allocator)
	copy(old, blob)
	old[0] = 1
	state_init(&bad)
	testing.expect(t, !deserialize_state(old, &bad), "format 1 refused")
	state_destroy(&bad)
	for cut in ([]int{0, 1, 2, len(blob) / 2, len(blob) - 1}) {
		bad = {}
		state_init(&bad)
		testing.expect(t, !deserialize_state(blob[:cut], &bad), "truncated snapshot refused")
		state_destroy(&bad)
	}
	longer := make([]byte, len(blob) + 1, context.temp_allocator)
	copy(longer, blob)
	bad = {}
	state_init(&bad)
	testing.expect(t, !deserialize_state(longer, &bad), "trailing bytes refused")
	state_destroy(&bad)
}
