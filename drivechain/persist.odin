// Snapshot (de)serialization — used both for LevelDB persistence and as the
// per-block undo record (the state is small enough that full snapshots beat
// operation logs on simplicity and reorg-safety).
//
// Format 2. Format 1 held a different state machine (pre-enforcer-port) and
// is refused: the caller rebuilds the state by replaying blocks.
package drivechain

import "core:encoding/endian"

SNAPSHOT_VERSION :: 2

serialize_state :: proc(st: ^State, allocator := context.allocator) -> []byte {
	out := make([dynamic]byte, 0, 1024, allocator)

	w_u16 :: proc(out: ^[dynamic]byte, v: u16) { b: [2]byte; endian.unchecked_put_u16le(b[:], v); append(out, ..b[:]) }
	w_u32 :: proc(out: ^[dynamic]byte, v: u32) { b: [4]byte; endian.unchecked_put_u32le(b[:], v); append(out, ..b[:]) }
	w_u64 :: proc(out: ^[dynamic]byte, v: u64) { b: [8]byte; endian.unchecked_put_u64le(b[:], v); append(out, ..b[:]) }
	w_bytes :: proc(out: ^[dynamic]byte, s: []byte) { w_u32(out, u32(len(s))); append(out, ..s) }

	append(&out, byte(SNAPSHOT_VERSION))

	n_active := 0
	for s in st.slots { if s.active { n_active += 1 } }
	w_u16(&out, u16(n_active))
	for &s, i in st.slots {
		if !s.active { continue }
		append(&out, byte(i))
		w_bytes(&out, s.description)
		append(&out, ..s.hash[:])
		w_u16(&out, s.vote_count)
		w_u32(&out, s.proposal_height)
		w_u32(&out, s.activation_height)
		append(&out, s.has_ctip ? 1 : 0)
		append(&out, ..s.ctip_txid[:])
		w_u32(&out, s.ctip_vout)
		w_u64(&out, u64(s.ctip_amount))
		w_u64(&out, s.treasury_count)
	}

	w_u32(&out, u32(len(st.proposals)))
	for &p in st.proposals {
		append(&out, p.sidechain)
		w_bytes(&out, p.description)
		append(&out, ..p.hash[:])
		w_u16(&out, p.vote_count)
		w_u32(&out, p.proposal_height)
	}

	w_u32(&out, u32(len(st.bundles)))
	for &b in st.bundles {
		append(&out, b.sidechain)
		append(&out, ..b.m6id[:])
		w_u16(&out, b.vote_count)
		w_u32(&out, b.proposal_height)
	}

	w_u32(&out, u32(len(st.last_acks)))
	for &a in st.last_acks {
		append(&out, a.sidechain)
		append(&out, a.alarm ? 1 : 0)
		append(&out, ..a.m6id[:])
	}

	return out[:]
}

_Reader :: struct {
	data: []byte,
	pos:  int,
	bad:  bool,
}

_r_take :: proc(r: ^_Reader, n: int) -> []byte {
	if r.bad || n < 0 || len(r.data) - r.pos < n {
		r.bad = true
		return nil
	}
	out := r.data[r.pos:r.pos + n]
	r.pos += n
	return out
}

_r_u8 :: proc(r: ^_Reader) -> u8 {
	b := _r_take(r, 1)
	return r.bad ? 0 : b[0]
}

_r_u16 :: proc(r: ^_Reader) -> u16 {
	b := _r_take(r, 2)
	return r.bad ? 0 : endian.unchecked_get_u16le(b)
}

_r_u32 :: proc(r: ^_Reader) -> u32 {
	b := _r_take(r, 4)
	return r.bad ? 0 : endian.unchecked_get_u32le(b)
}

_r_u64 :: proc(r: ^_Reader) -> u64 {
	b := _r_take(r, 8)
	return r.bad ? 0 : endian.unchecked_get_u64le(b)
}

_r_hash :: proc(r: ^_Reader) -> (h: [32]byte) {
	b := _r_take(r, 32)
	if !r.bad { copy(h[:], b) }
	return
}

// Owned copy of a length-prefixed byte string.
_r_bytes :: proc(r: ^_Reader) -> []byte {
	n := int(_r_u32(r))
	b := _r_take(r, n)
	if r.bad { return nil }
	return _clone_bytes(b)
}

// Load a snapshot into an initialized, empty state. On false the state may
// hold a partial load: destroy and re-init it.
deserialize_state :: proc(data: []byte, st: ^State) -> bool {
	r := _Reader{data = data}
	if _r_u8(&r) != SNAPSHOT_VERSION || r.bad {
		return false
	}

	n_active := int(_r_u16(&r))
	for _ in 0 ..< n_active {
		slot := _r_u8(&r)
		desc := _r_bytes(&r)
		if r.bad { return false }
		s := &st.slots[slot]
		delete(s.description)
		s.active = true
		s.description = desc
		s.hash = _r_hash(&r)
		s.vote_count = _r_u16(&r)
		s.proposal_height = _r_u32(&r)
		s.activation_height = _r_u32(&r)
		s.has_ctip = _r_u8(&r) != 0
		s.ctip_txid = _r_hash(&r)
		s.ctip_vout = _r_u32(&r)
		s.ctip_amount = i64(_r_u64(&r))
		s.treasury_count = _r_u64(&r)
		if r.bad { return false }
	}

	n_proposals := int(_r_u32(&r))
	for _ in 0 ..< n_proposals {
		p: Proposal
		p.sidechain = _r_u8(&r)
		p.description = _r_bytes(&r)
		p.hash = _r_hash(&r)
		p.vote_count = _r_u16(&r)
		p.proposal_height = _r_u32(&r)
		if r.bad {
			delete(p.description)
			return false
		}
		append(&st.proposals, p)
	}

	n_bundles := int(_r_u32(&r))
	for _ in 0 ..< n_bundles {
		b: Bundle
		b.sidechain = _r_u8(&r)
		b.m6id = _r_hash(&r)
		b.vote_count = _r_u16(&r)
		b.proposal_height = _r_u32(&r)
		if r.bad { return false }
		append(&st.bundles, b)
	}

	n_acks := int(_r_u32(&r))
	for _ in 0 ..< n_acks {
		a: Ack_Action
		a.sidechain = _r_u8(&r)
		a.alarm = _r_u8(&r) != 0
		a.m6id = _r_hash(&r)
		if r.bad { return false }
		append(&st.last_acks, a)
	}

	if r.bad || r.pos != len(data) {
		return false
	}
	rebuild_active(st)
	return true
}
