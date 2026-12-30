package mempool

// Fee rate: satoshis per virtual byte, stored as ratio to avoid floats.
Fee_Rate :: struct {
	satoshis: i64, // total fee in satoshis
	size:     int,  // virtual size in vbytes
}

// Construct a fee rate from total fee and vsize.
fee_rate :: proc(satoshis: i64, vsize: int) -> Fee_Rate {
	return Fee_Rate{satoshis = satoshis, size = max(vsize, 1)}
}

// Convert fee rate to satoshis per kilovirtual byte (for display).
fee_rate_per_kvb :: proc(fr: Fee_Rate) -> i64 {
	if fr.size == 0 {
		return 0
	}
	return (fr.satoshis * 1000) / i64(fr.size)
}

// Compare fee rates: a < b using cross-multiplication to avoid division.
fee_rate_less :: proc(a, b: Fee_Rate) -> bool {
	return a.satoshis * i64(b.size) < b.satoshis * i64(a.size)
}

// Minimum output value to not be considered dust — Bitcoin Core's
// GetDustThreshold: the output is dust if it costs more to spend than it is
// worth at the dust relay fee.
//
//   size = serialized output + the input that would spend it
//          (witness program: 32+4+1+(107/4)+4 = 67; anything else: 148)
//   dust = size * dust_relay_fee / 1000
//
// dust_relay_fee is ALREADY Core's "3x the minimum relay fee" (3000 sat/kvB);
// an earlier version multiplied by 3 again, giving 1638 sat for P2PKH instead
// of 546 and rejecting ordinary 330/546-sat outputs as non-standard.
// Results at the default: P2PKH 546, P2SH 540, P2WPKH 294, P2WSH/P2TR 330.
DUST_RELAY_FEE_PER_KVB :: i64(3000)

get_dust_threshold :: proc(script_pubkey: []byte, dust_relay_fee: i64 = DUST_RELAY_FEE_PER_KVB) -> i64 {
	n := len(script_pubkey)

	// Provably unspendable outputs are never dust (Core IsUnspendable).
	if (n > 0 && script_pubkey[0] == 0x6a) || n > 10_000 {
		return 0
	}

	// Output serialization: 8 (value) + compact_size(script_len) + script_len
	size := 8 + _compact_size_len(n) + n

	// Witness program: 4..42 bytes, version opcode (OP_0 / OP_1..OP_16), then
	// one direct push covering the rest.
	is_witness_program := n >= 4 && n <= 42 &&
		(script_pubkey[0] == 0x00 || (script_pubkey[0] >= 0x51 && script_pubkey[0] <= 0x60)) &&
		int(script_pubkey[1]) == n - 2
	if is_witness_program {
		size += 32 + 4 + 1 + (107 / 4) + 4
	} else {
		size += 32 + 4 + 1 + 107 + 4
	}

	return i64(size) * dust_relay_fee / 1000
}

_compact_size_len :: proc(n: int) -> int {
	if n < 253 {
		return 1
	} else if n <= 0xffff {
		return 3
	} else if n <= 0xffffffff {
		return 5
	}
	return 9
}
