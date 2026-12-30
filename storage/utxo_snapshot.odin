package storage

import "core:c"
import "core:os"
import "core:slice"
import crypto "../crypto"

// Bitcoin Core's UTXO snapshot file (`dumptxoutset`, format version 2), a line
// port of WriteUTXOSnapshot (rpc/blockchain.cpp) and the coin compressor
// (compressor.cpp):
//
//   'u' 't' 'x' 'o' 0xff | u16 version = 2 | network magic (4) |
//   base block hash (32) | u64 coin count
//   then, per transaction with unspent outputs, in the order of Core's
//   coins database (txid bytes, then the key encoding of the output index):
//     txid (32) | CompactSize(n) | n x { CompactSize(vout) | coin }
//   coin = VARINT(height*2 + coinbase) | VARINT(CompressAmount(value)) |
//          compressed script
//
// The file is byte-identical to the one Core writes for the same UTXO set
// (compared at signet height 160,000).

SNAPSHOT_VERSION :: u16(2)

// Core's MSB base-128 VARINT (serialize.h) — not CompactSize.
snapshot_write_varint :: proc(buf: ^[dynamic]byte, value: u64) {
	tmp: [10]byte
	n := value
	length := 0
	for {
		tmp[length] = byte(n & 0x7f) | (length != 0 ? 0x80 : 0x00)
		if n <= 0x7f {
			break
		}
		n = (n >> 7) - 1
		length += 1
	}
	for i := length; i >= 0; i -= 1 {
		append(buf, tmp[i])
	}
}

// Core's CompressAmount: most amounts are round, so the trailing decimal
// zeros are folded into the low digit.
snapshot_compress_amount :: proc(amount: u64) -> u64 {
	n := amount
	if n == 0 {
		return 0
	}
	e := u64(0)
	for n % 10 == 0 && e < 9 {
		n /= 10
		e += 1
	}
	if e < 9 {
		d := n % 10
		n /= 10
		return 1 + (n * 9 + d - 1) * 10 + e
	}
	return 1 + (n - 1) * 10 + 9
}

// Core's CompressScript + ScriptCompression: P2PKH, P2SH and P2PK get a
// one-byte tag and the hash / x coordinate; everything else is
// VARINT(length + 6) and the script.
snapshot_write_script :: proc(buf: ^[dynamic]byte, spk: []byte) {
	n := len(spk)
	switch {
	case n == 25 && spk[0] == 0x76 && spk[1] == 0xa9 && spk[2] == 20 && spk[23] == 0x88 && spk[24] == 0xac:
		append(buf, 0x00)
		append(buf, ..spk[3:23])
		return
	case n == 23 && spk[0] == 0xa9 && spk[1] == 20 && spk[22] == 0x87:
		append(buf, 0x01)
		append(buf, ..spk[2:22])
		return
	case n == 35 && spk[0] == 33 && spk[34] == 0xac && (spk[1] == 0x02 || spk[1] == 0x03):
		append(buf, spk[1])
		append(buf, ..spk[2:34])
		return
	case n == 67 && spk[0] == 65 && spk[66] == 0xac && spk[1] == 0x04:
		// Only a key that is really on the curve can be rebuilt from x.
		if crypto.pubkey_is_valid(spk[1:66]) {
			append(buf, 0x04 | (spk[65] & 0x01))
			append(buf, ..spk[2:34])
			return
		}
	}
	snapshot_write_varint(buf, u64(n) + 6)
	append(buf, ..spk)
}

@(private = "file")
_write_compact :: proc(buf: ^[dynamic]byte, v: u64) {
	switch {
	case v < 0xfd:
		append(buf, byte(v))
	case v <= 0xffff:
		append(buf, 0xfd, byte(v), byte(v >> 8))
	case v <= 0xffff_ffff:
		append(buf, 0xfe, byte(v), byte(v >> 8), byte(v >> 16), byte(v >> 24))
	case:
		append(buf, 0xff)
		for i in 0 ..< 8 {
			append(buf, byte(v >> uint(i * 8)))
		}
	}
}

// Order of two output indexes in Core's coins database, whose keys end in
// VARINT(vout): bytewise. It is numeric up to 16,511 and not beyond (a
// three-byte encoding sorts between two-byte ones).
@(private = "file")
_core_key_less :: proc(a, b: u32) -> bool {
	enc :: proc(v: u32) -> (out: [5]byte, n: int) {
		tmp: [5]byte
		x := v
		length := 0
		for {
			tmp[length] = byte(x & 0x7f) | (length != 0 ? 0x80 : 0x00)
			if x <= 0x7f { break }
			x = (x >> 7) - 1
			length += 1
		}
		for i := length; i >= 0; i -= 1 {
			out[n] = tmp[i]
			n += 1
		}
		return
	}
	ea, na := enc(a)
	eb, nb := enc(b)
	for i in 0 ..< min(na, nb) {
		if ea[i] != eb[i] {
			return ea[i] < eb[i]
		}
	}
	return na < nb
}

// Write the UTXO database (flushed: the coins cache must be empty of dirty
// entries) as a Core snapshot. `magic` is the network's message start as it
// goes on the wire. Returns the number of coins written.
utxo_db_write_snapshot :: proc(db: ^UTXO_DB, path: string, magic: [4]byte, base_hash: [32]byte) -> (coins: u64, ok: bool) {
	// The header carries the coin count: count first.
	{
		iter := leveldb_create_iterator(db.store.chainstate_db, db.store.read_opts)
		defer leveldb_iter_destroy(iter)
		leveldb_iter_seek_to_first(iter)
		for leveldb_iter_valid(iter) != 0 {
			klen: c.size_t
			_ = leveldb_iter_key(iter, &klen)
			if klen == 36 {
				coins += 1
			}
			leveldb_iter_next(iter)
		}
	}

	fd, ferr := os.open(path, os.O_WRONLY | os.O_CREATE | os.O_TRUNC, {.Read_User, .Write_User})
	if ferr != nil {
		return 0, false
	}
	defer os.close(fd)

	out := make([dynamic]byte, 0, 1 << 20)
	defer delete(out)
	flush :: proc(fd: ^os.File, out: ^[dynamic]byte) -> bool {
		off := 0
		for off < len(out) {
			n, err := os.write(fd, out[off:])
			if err != nil || n <= 0 {
				return false
			}
			off += n
		}
		clear(out)
		return true
	}

	append(&out, 'u', 't', 'x', 'o', 0xff)
	append(&out, byte(SNAPSHOT_VERSION), byte(SNAPSHOT_VERSION >> 8))
	m := magic
	append(&out, ..m[:])
	h := base_hash
	append(&out, ..h[:])
	for i in 0 ..< 8 {
		append(&out, byte(coins >> uint(i * 8)))
	}

	Pending :: struct {
		vout:   u32,
		offset: int,
		length: int,
	}
	group := make([dynamic]Pending, 0, 16)
	defer delete(group)
	buf := make([dynamic]byte, 0, 4096)
	defer delete(buf)
	cur_txid: [32]byte
	have_group := false
	written := u64(0)

	emit :: proc(out: ^[dynamic]byte, txid: ^[32]byte, group: ^[dynamic]Pending, buf: ^[dynamic]byte, written: ^u64) {
		if len(group) == 0 {
			return
		}
		if len(group) > 1 {
			slice.sort_by(group[:], proc(a, b: Pending) -> bool { return _core_key_less(a.vout, b.vout) })
		}
		append(out, ..txid[:])
		_write_compact(out, u64(len(group)))
		for p in group {
			_write_compact(out, u64(p.vout))
			append(out, ..buf[p.offset:p.offset + p.length])
		}
		written^ += u64(len(group))
		clear(group)
		clear(buf)
	}

	iter := leveldb_create_iterator(db.store.chainstate_db, db.store.read_opts)
	defer leveldb_iter_destroy(iter)
	leveldb_iter_seek_to_first(iter)
	for leveldb_iter_valid(iter) != 0 {
		klen: c.size_t
		kptr := leveldb_iter_key(iter, &klen)
		if klen == 36 && kptr != nil {
			key := ([^]byte)(kptr)[:36]
			vlen: c.size_t
			vptr := leveldb_iter_value(iter, &vlen)
			if vptr != nil && vlen >= 14 {
				val := ([^]byte)(vptr)[:vlen]
				if !have_group || !slice.equal(key[:32], cur_txid[:]) {
					emit(&out, &cur_txid, &group, &buf, &written)
					copy(cur_txid[:], key[:32])
					have_group = true
					if len(out) >= 1 << 20 {
						if !flush(fd, &out) { return written, false }
					}
				}
				height := u32(val[0]) | u32(val[1]) << 8 | u32(val[2]) << 16 | u32(val[3]) << 24
				code := u64(height) << 1 | (val[4] != 0 ? 1 : 0)
				amt := u64(val[5]) | u64(val[6]) << 8 | u64(val[7]) << 16 | u64(val[8]) << 24 |
				       u64(val[9]) << 32 | u64(val[10]) << 40 | u64(val[11]) << 48 | u64(val[12]) << 56
				prefix := 1
				switch val[13] {
				case 0xfd: prefix = 3
				case 0xfe: prefix = 5
				case 0xff: prefix = 9
				}
				spk: []byte
				if 13 + prefix <= int(vlen) {
					spk = val[13 + prefix:]
				}
				start := len(buf)
				snapshot_write_varint(&buf, code)
				snapshot_write_varint(&buf, snapshot_compress_amount(amt))
				snapshot_write_script(&buf, spk)
				vout := u32(key[32]) | u32(key[33]) << 8 | u32(key[34]) << 16 | u32(key[35]) << 24
				append(&group, Pending{vout = vout, offset = start, length = len(buf) - start})
			}
		}
		leveldb_iter_next(iter)
	}
	emit(&out, &cur_txid, &group, &buf, &written)
	if !flush(fd, &out) {
		return written, false
	}
	if os.sync(fd) != nil {
		return written, false
	}
	return written, written == coins
}
