// BIP300/301 message codecs — a port of the CUSF enforcer's `lib/messages.rs`
// (LayerTwo-Labs/bip300301_enforcer, commit b743632aed, 2026-12-22), which is
// the living definition of these formats: the networks that run drivechains
// are enforced by it, so where it and the BIP text differ, it wins.
//
// Coinbase messages (M1-M4, M7) are outputs whose script is EXACTLY
// `OP_RETURN <one push>`; the push starts with a 4-byte tag. Anything that
// does not parse is an ordinary script, never an error.
package drivechain

import btccrypto "../crypto"

TAG_M1_PROPOSE_SIDECHAIN :: [4]byte{0xd5, 0xe0, 0xc4, 0xaf}
TAG_M2_ACK_SIDECHAIN     :: [4]byte{0xd6, 0xe1, 0xc5, 0xdf}
TAG_M3_PROPOSE_BUNDLE    :: [4]byte{0xd4, 0x5a, 0xa9, 0x43}
TAG_M4_ACK_BUNDLES       :: [4]byte{0xd7, 0x7d, 0x17, 0x76}
TAG_M7_BMM_ACCEPT        :: [4]byte{0xd1, 0x61, 0x73, 0x68}
TAG_M8_BMM_REQUEST       :: [3]byte{0x00, 0xbf, 0x00}

// M4 encodings (the byte after the tag).
M4_REPEAT_PREVIOUS :: 0x00
M4_ONE_BYTE        :: 0x01
M4_TWO_BYTES       :: 0x02
M4_LEADING_BY_50   :: 0x03

// Votes are carried as u16 whatever the encoding; the one-byte sentinels
// 0xFF / 0xFE are widened to these.
M4_ABSTAIN :: u16(0xffff)
M4_ALARM   :: u16(0xfffe)

// TwoBytes is only allowed when some element does not fit OneByte.
M4_MAX_ONE_BYTE_VALUE :: u16(253)

Coinbase_Msg_Kind :: enum u8 {
	M1_Propose_Sidechain,
	M2_Ack_Sidechain,
	M3_Propose_Bundle,
	M4_Ack_Bundles,
	M7_Bmm_Accept,
}

Coinbase_Msg :: struct {
	kind:        Coinbase_Msg_Kind,
	sidechain:   u8,
	description: []byte,   // M1: everything after the slot byte (a view into the script)
	hash:        [32]byte, // M2: sha256d(description) · M3: m6id · M7: sidechain block hash
	m4_encoding: u8,
	m4_votes:    []u16,    // M4 OneByte/TwoBytes, one per active sidechain
}

// The data of a script that is exactly `OP_RETURN <push>`: one push opcode
// (OP_0, a direct push, or OP_PUSHDATA1/2/4 — minimal encoding not required),
// its data, and nothing after it.
op_return_single_push :: proc(spk: []byte) -> (data: []byte, ok: bool) {
	if len(spk) < 2 || spk[0] != 0x6a {
		return nil, false
	}
	op := spk[1]
	pos := 2
	n := 0
	switch {
	case op <= 0x4b:
		n = int(op)
	case op == 0x4c:
		if len(spk) - pos < 1 { return nil, false }
		n = int(spk[pos])
		pos += 1
	case op == 0x4d:
		if len(spk) - pos < 2 { return nil, false }
		n = int(spk[pos]) | int(spk[pos + 1]) << 8
		pos += 2
	case op == 0x4e:
		if len(spk) - pos < 4 { return nil, false }
		n = int(spk[pos]) | int(spk[pos + 1]) << 8 | int(spk[pos + 2]) << 16 | int(spk[pos + 3]) << 24
		pos += 4
	case:
		return nil, false // not a push
	}
	if n != len(spk) - pos {
		return nil, false // truncated push, or instructions after it
	}
	return spk[pos:], true
}

_has_tag :: proc(data: []byte, tag: [4]byte) -> bool {
	return len(data) >= 4 &&
		data[0] == tag[0] && data[1] == tag[1] &&
		data[2] == tag[2] && data[3] == tag[3]
}

// Parse one coinbase output script. ok=false means "not a BIP300/301
// message" — including a tagged script of the wrong shape, which the spec
// says MUST be treated as an ordinary script.
parse_coinbase_msg :: proc(spk: []byte, allocator := context.temp_allocator) -> (msg: Coinbase_Msg, ok: bool) {
	data := op_return_single_push(spk) or_return
	if len(data) < 4 {
		return {}, false
	}
	body := data[4:]
	switch {
	case _has_tag(data, TAG_M1_PROPOSE_SIDECHAIN):
		// <slot> <description…>; the description may be empty.
		if len(body) < 1 { return {}, false }
		msg.kind = .M1_Propose_Sidechain
		msg.sidechain = body[0]
		msg.description = body[1:]
		return msg, true
	case _has_tag(data, TAG_M2_ACK_SIDECHAIN):
		if len(body) != 33 { return {}, false }
		msg.kind = .M2_Ack_Sidechain
		msg.sidechain = body[0]
		copy(msg.hash[:], body[1:])
		return msg, true
	case _has_tag(data, TAG_M3_PROPOSE_BUNDLE):
		if len(body) != 33 { return {}, false }
		msg.kind = .M3_Propose_Bundle
		msg.sidechain = body[0]
		copy(msg.hash[:], body[1:])
		return msg, true
	case _has_tag(data, TAG_M4_ACK_BUNDLES):
		if len(body) < 1 { return {}, false }
		msg.kind = .M4_Ack_Bundles
		msg.m4_encoding = body[0]
		vec := body[1:]
		switch msg.m4_encoding {
		case M4_REPEAT_PREVIOUS, M4_LEADING_BY_50:
			if len(vec) != 0 { return {}, false }
		case M4_ONE_BYTE:
			msg.m4_votes = make([]u16, len(vec), allocator)
			for b, i in vec {
				switch b {
				case 0xff: msg.m4_votes[i] = M4_ABSTAIN
				case 0xfe: msg.m4_votes[i] = M4_ALARM
				case:      msg.m4_votes[i] = u16(b)
				}
			}
		case M4_TWO_BYTES:
			if len(vec) % 2 != 0 { return {}, false }
			msg.m4_votes = make([]u16, len(vec) / 2, allocator)
			for i in 0 ..< len(vec) / 2 {
				msg.m4_votes[i] = u16(vec[2 * i]) | u16(vec[2 * i + 1]) << 8
			}
		case:
			return {}, false
		}
		return msg, true
	case _has_tag(data, TAG_M7_BMM_ACCEPT):
		if len(body) != 33 { return {}, false }
		msg.kind = .M7_Bmm_Accept
		msg.sidechain = body[0]
		copy(msg.hash[:], body[1:])
		return msg, true
	}
	return {}, false
}

// What an M2 acks: sha256d of the M1 description (the bytes after the slot).
description_hash :: proc(description: []byte) -> [32]byte {
	return btccrypto.sha256d(description)
}

// BIP301 M8 (BMM request): a transaction whose FIRST output's script is
// exactly `OP_RETURN PUSH68 00bf00 <slot> <sidechain block hash> <prev
// mainchain block hash>`.
M8_Bmm_Request :: struct {
	sidechain:       u8,
	h_star:          [32]byte,
	prev_main_block: [32]byte,
}

parse_m8_script :: proc(spk: []byte) -> (m: M8_Bmm_Request, ok: bool) {
	if len(spk) != 2 + 68 || spk[0] != 0x6a || spk[1] != 68 ||
	   spk[2] != TAG_M8_BMM_REQUEST[0] || spk[3] != TAG_M8_BMM_REQUEST[1] || spk[4] != TAG_M8_BMM_REQUEST[2] {
		return {}, false
	}
	m.sidechain = spk[5]
	copy(m.h_star[:], spk[6:38])
	copy(m.prev_main_block[:], spk[38:70])
	return m, true
}

// A treasury (escrow) output: exactly `OP_DRIVECHAIN PUSH1 <slot> OP_TRUE`
// under the network's opcode (0xb4 = OP_NOP5 per BIP300, 0xb7 = OP_NOP8 on
// eCash). The other opcode's script is NOT a treasury output.
parse_op_drivechain :: proc(opcode: u8, spk: []byte) -> (sidechain: u8, ok: bool) {
	if len(spk) != 4 || spk[0] != opcode || spk[1] != 0x01 || spk[3] != 0x51 {
		return 0, false
	}
	return spk[2], true
}

// The human-readable fields inside an M1 description, version 0:
// `00 <title length> <title> <description> <hashID1: 32> <hashID2: 20>`.
// Consensus never looks inside the description — this is for display only.
Declaration :: struct {
	title:       string, // views into the description bytes
	description: string,
	hash_id_1:   [32]byte,
	hash_id_2:   [20]byte,
}

parse_declaration :: proc(description: []byte) -> (d: Declaration, ok: bool) {
	if len(description) < 2 || description[0] != 0 {
		return {}, false
	}
	title_len := int(description[1])
	rest := description[2:]
	if len(rest) < title_len + 52 {
		return {}, false
	}
	d.title = string(rest[:title_len])
	rest = rest[title_len:]
	d.description = string(rest[:len(rest) - 52])
	tail := rest[len(rest) - 52:]
	copy(d.hash_id_1[:], tail[:32])
	copy(d.hash_id_2[:], tail[32:])
	return d, true
}
