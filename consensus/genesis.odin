package consensus

import "../wire"

// The genesis block's only transaction, rebuilt from its well-known parts.
//
// Nodes do not download the genesis block (peers are asked for what comes
// after it), so on most datadirs it is not in the block files — only its
// header is, in the chain params. Anything that needs the body (the BIP158
// filter index: the filter chain starts at genesis) gets it from here.
//
// Self-verifying: the result is returned only if its txid equals the genesis
// header's merkle root, so a wrong constant can never produce a wrong block.
genesis_coinbase_tx :: proc(params: ^Chain_Params, allocator := context.allocator) -> (tx: wire.Tx, ok: bool) {
	Candidate :: struct {
		message: string,
		pubkey:  string, // hex
	}
	candidates := [?]Candidate{
		// Bitcoin mainnet — reused verbatim by testnet3, signet and regtest.
		{
			"The Times 03/Jan/2009 Chancellor on brink of second bailout for banks",
			"04678afdb0fe5548271967f1a67130b7105cd6a828e03909a67962e0ea1f61deb649f6bc3f4cef38c4f35504e51ec112de5c384df7ba0b8d578a4c702b6bf11d5f",
		},
		// testnet4 (BIP94).
		{
			"03/May/2024 000000000000000000001ebd58c244970b3aa9d783bb001011fbe8ea8e98e00e",
			"000000000000000000000000000000000000000000000000000000000000000000",
		},
	}

	for cand in candidates {
		// scriptSig: push(486604799 LE) push(4) push(message)
		sig := make([dynamic]byte, 0, 8 + len(cand.message), allocator)
		append(&sig, 0x04, 0xff, 0xff, 0x00, 0x1d, 0x01, 0x04)
		if len(cand.message) > 75 {
			append(&sig, 0x4c) // OP_PUSHDATA1
		}
		append(&sig, u8(len(cand.message)))
		append(&sig, cand.message)

		// scriptPubKey: push(pubkey) OP_CHECKSIG
		klen := len(cand.pubkey) / 2
		spk := make([]byte, klen + 2, allocator)
		spk[0] = u8(klen)
		for i in 0 ..< klen {
			spk[1 + i] = _genesis_nibble(cand.pubkey[2 * i]) << 4 | _genesis_nibble(cand.pubkey[2 * i + 1])
		}
		spk[klen + 1] = 0xac

		ins := make([]wire.Tx_In, 1, allocator)
		ins[0] = wire.Tx_In {
			previous_output = wire.Outpoint{index = 0xffffffff},
			script_sig      = sig[:],
			sequence        = 0xffffffff,
		}
		outs := make([]wire.Tx_Out, 1, allocator)
		outs[0] = wire.Tx_Out{value = 50 * 100_000_000, script_pubkey = spk}
		cand_tx := wire.Tx{version = 1, inputs = ins, outputs = outs}
		if wire.tx_id(&cand_tx) == params.genesis_header.merkle_root {
			return cand_tx, true
		}
	}
	return {}, false
}

_genesis_hex_byte :: proc "contextless" (hi, lo: u8) -> u8 {
	n :: proc "contextless" (c: u8) -> u8 {
		switch c {
		case '0' ..= '9': return c - '0'
		case 'a' ..= 'f': return c - 'a' + 10
		}
		return 0
	}
	return n(hi) << 4 | n(lo)
}

@(private = "file")
_genesis_nibble :: proc(c: u8) -> u8 {
	switch c {
	case '0' ..= '9': return c - '0'
	case 'a' ..= 'f': return c - 'a' + 10
	}
	return 0
}
