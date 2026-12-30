package consensus

import crypto "../crypto"
import "../script"
import "../wire"

// BIP325 signet header bytes that identify the signet commitment.
SIGNET_HEADER :: [4]byte{0xec, 0xc7, 0xda, 0xa2}

// Port of Bitcoin Core's FetchAndClearCommitmentSection (signet.cpp), which
// defines consensus on every signet. Walks the witness-commitment output's
// script op by op; the FIRST push that starts with the signet header AND
// carries data after it is the signet section: the data is the solution and
// only the 4 header bytes stay. The script is rebuilt as Core rebuilds it —
// every non-empty push re-encoded with the shortest push opcode, every other
// op (including an empty push) kept as its single opcode byte, and anything
// after a truncated push dropped — because the rebuilt coinbase is what the
// signature commits to. When no section is found the script is left as is.
_signet_fetch_and_clear :: proc(spk: []byte) -> (solution: []byte, replacement: []byte, found: bool) {
	out := make([dynamic]byte, 0, len(spk) + 8, context.temp_allocator)
	pos := 0
	walk: for pos < len(spk) {
		op := spk[pos]
		pos += 1
		data: []byte
		if op <= 0x4e { // a push
			n := 0
			switch op {
			case 0x4c:
				if len(spk) - pos < 1 { break walk }
				n = int(spk[pos])
				pos += 1
			case 0x4d:
				if len(spk) - pos < 2 { break walk }
				n = int(spk[pos]) | int(spk[pos + 1]) << 8
				pos += 2
			case 0x4e:
				if len(spk) - pos < 4 { break walk }
				n = int(spk[pos]) | int(spk[pos + 1]) << 8 | int(spk[pos + 2]) << 16 | int(spk[pos + 3]) << 24
				pos += 4
			case:
				n = int(op)
			}
			if n > len(spk) - pos { break walk }
			data = spk[pos:pos + n]
			pos += n
		}
		if len(data) == 0 {
			append(&out, op)
			continue
		}
		if !found && len(data) > 4 &&
		   data[0] == SIGNET_HEADER[0] && data[1] == SIGNET_HEADER[1] &&
		   data[2] == SIGNET_HEADER[2] && data[3] == SIGNET_HEADER[3] {
			solution = data[4:]
			data = data[:4]
			found = true
		}
		switch n := len(data); {
		case n < 0x4c:
			append(&out, byte(n))
		case n <= 0xff:
			append(&out, 0x4c, byte(n))
		case n <= 0xffff:
			append(&out, 0x4d, byte(n), byte(n >> 8))
		case:
			append(&out, 0x4e, byte(n), byte(n >> 8), byte(n >> 16), byte(n >> 24))
		}
		append(&out, ..data)
	}
	if !found {
		return nil, spk, false
	}
	return solution, out[:], true
}

// BIP325: Validate signet block signature (Core's SignetTxs::Create +
// CheckSignetBlockSolution).
check_signet_block :: proc(block: ^wire.Block, params: ^Chain_Params) -> Consensus_Error {
	if len(block.txs) == 0 {
		return .Bad_Signet_Signature
	}

	coinbase := block.txs[0]

	// 1. The signet section lives in the witness-commitment output, which is
	//    therefore required.
	commitment_idx := witness_commitment_index(block)
	if commitment_idx < 0 {
		return .Bad_Signet_Signature
	}
	original_spk := coinbase.outputs[commitment_idx].script_pubkey
	solution_data, stripped_spk, has_solution := _signet_fetch_and_clear(original_spk)

	// 2. Parse the solution: scriptSig, then the witness stack — both present,
	//    nothing after them. No section at all means an empty solution, which
	//    only a trivial challenge (OP_TRUE) accepts.
	sol_script_sig: []byte
	sol_witness: [][]byte
	if has_solution {
		r := wire.reader_init(solution_data)

		sig_err: wire.Wire_Error
		sol_script_sig, sig_err = wire.read_var_bytes(&r)
		if sig_err != .None {
			return .Bad_Signet_Signature
		}

		witness_count_val, wc_err := wire.read_compact_size(&r)
		if wc_err != .None {
			return .Bad_Signet_Signature
		}
		// The count comes straight from the block's coinbase, which is checked
		// BEFORE proof-of-work on signet: every item needs at least one byte, so
		// a count larger than the bytes left is a lie. Unchecked, 2^63 made a
		// negative-length make() (panic) and 2^40 a terabyte allocation — a
		// single unmined block from any peer took a signet node down.
		if wire.check_element_count(&r, witness_count_val, 1) != .None {
			return .Bad_Signet_Signature
		}
		witness_count := int(witness_count_val)
		sol_witness = make([][]byte, witness_count, context.temp_allocator)
		for i in 0 ..< witness_count {
			item, item_err := wire.read_var_bytes(&r, context.temp_allocator)
			if item_err != .None {
				return .Bad_Signet_Signature
			}
			sol_witness[i] = item
		}
		if wire.reader_remaining(&r) > 0 {
			return .Bad_Signet_Signature // extraneous data
		}
	}

	// 3. Compute signet block_data: raw serialization of header fields
	//    (version || prev_hash || signet_merkle_root || timestamp)
	//    Excludes bits and nonce so miners can grind without re-signing.
	//    The merkle root is taken over the coinbase with the solution removed.

	// Temporarily swap coinbase output scriptPubKey
	block.txs[0].outputs[commitment_idx].script_pubkey = stripped_spk

	// Recompute merkle root with modified coinbase
	tx_ids := make([]crypto.Hash256, len(block.txs), context.temp_allocator)
	for i in 0 ..< len(block.txs) {
		tx := block.txs[i]
		tx_ids[i] = wire.tx_id(&tx)
	}
	signet_merkle := crypto.merkle_root(tx_ids)

	// Restore original
	block.txs[0].outputs[commitment_idx].script_pubkey = original_spk

	// 4. Build virtual transactions for script verification
	challenge := params.signet_challenge[:params.signet_challenge_len]

	// BIP325 block_data: version(4) || prev_hash(32) || signet_merkle(32) || timestamp(4) = 72 bytes
	// to_spend scriptSig = OP_0 PUSH72 <block_data>
	to_spend_script_sig: [74]byte
	to_spend_script_sig[0] = 0x00 // OP_0
	to_spend_script_sig[1] = 0x48 // PUSH72 (72 = 0x48)
	// version (4 bytes LE)
	to_spend_script_sig[2] = byte(u32(block.header.version))
	to_spend_script_sig[3] = byte(u32(block.header.version) >> 8)
	to_spend_script_sig[4] = byte(u32(block.header.version) >> 16)
	to_spend_script_sig[5] = byte(u32(block.header.version) >> 24)
	// prev_hash (32 bytes)
	for i in 0 ..< 32 {
		to_spend_script_sig[6 + i] = block.header.prev_hash[i]
	}
	// signet_merkle_root (32 bytes)
	for i in 0 ..< 32 {
		to_spend_script_sig[38 + i] = signet_merkle[i]
	}
	// timestamp (4 bytes LE)
	to_spend_script_sig[70] = byte(block.header.timestamp)
	to_spend_script_sig[71] = byte(block.header.timestamp >> 8)
	to_spend_script_sig[72] = byte(block.header.timestamp >> 16)
	to_spend_script_sig[73] = byte(block.header.timestamp >> 24)

	null_hash: wire.Hash256
	to_spend_input := [1]wire.Tx_In{
		{
			previous_output = wire.Outpoint{hash = null_hash, index = 0xffffffff},
			script_sig      = to_spend_script_sig[:],
			sequence        = 0,
		},
	}
	to_spend_output := [1]wire.Tx_Out{
		{
			value         = 0,
			script_pubkey = challenge,
		},
	}
	to_spend_tx := wire.Tx{
		version  = 0,
		inputs   = to_spend_input[:],
		outputs  = to_spend_output[:],
		locktime = 0,
	}

	// Compute txid of to_spend
	to_spend_txid := wire.tx_id(&to_spend_tx)

	// to_sign: spends to_spend output 0
	op_return_script := [1]byte{0x6a} // OP_RETURN
	to_sign_input := [1]wire.Tx_In{
		{
			previous_output = wire.Outpoint{hash = to_spend_txid, index = 0},
			script_sig      = sol_script_sig,
			sequence        = 0,
		},
	}
	to_sign_output := [1]wire.Tx_Out{
		{
			value         = 0,
			script_pubkey = op_return_script[:],
		},
	}

	// Build witness for to_sign (one input, so witness[0] = sol_witness)
	to_sign_witness: [1][][]byte
	to_sign_witness[0] = sol_witness

	to_sign_tx := wire.Tx{
		version  = 0,
		inputs   = to_sign_input[:],
		outputs  = to_sign_output[:],
		witness  = to_sign_witness[:],
		locktime = 0,
	}

	// 5. Verify the script
	// BIP325: P2SH + Witness + DER_SIG + Null_Dummy (matches Bitcoin Core)
	signet_flags := script.Verify_Flags{.P2SH, .Witness, .DER_Sig, .Null_Dummy}

	spent_output := [1]wire.Tx_Out{
		{
			value         = 0,
			script_pubkey = challenge,
		},
	}

	verifier := script.Script_Verifier{
		tx            = &to_sign_tx,
		input_idx     = 0,
		amount        = 0,
		flags         = signet_flags,
		spent_outputs = spent_output[:],
	}

	serr := script.verify_script(
		&verifier,
		sol_script_sig,
		challenge,
		sol_witness,
	)

	if serr != .None {
		return .Bad_Signet_Signature
	}

	return .None
}


// --- Signet network identity ---

// A signet's message-start bytes: the first four bytes of
// sha256d(serialized challenge script) (BIP325). eCash tags the hash with the
// string "ecash" first, so an eCash signet can never share a peer network with
// the Bitcoin signet that uses the same challenge
// (ecash-com/bitcoin kernel/chainparams.cpp SigNetParams).
signet_magic :: proc(challenge: []byte, ecash: bool) -> u32 {
	buf := make([dynamic]byte, 0, len(challenge) + 16, context.temp_allocator)
	put_compact :: proc(buf: ^[dynamic]byte, n: int) {
		if n < 0xfd {
			append(buf, byte(n))
		} else {
			append(buf, 0xfd, byte(n), byte(n >> 8))
		}
	}
	if ecash {
		tag := "ecash"
		put_compact(&buf, len(tag))
		append(&buf, tag)
	}
	put_compact(&buf, len(challenge))
	append(&buf, ..challenge)
	h := crypto.sha256d(buf[:])
	return u32(h[0]) | u32(h[1]) << 8 | u32(h[2]) << 16 | u32(h[3]) << 24
}

// eCash Signet — the public test network of the eCash project (published at
// drivechain.dev/config as "eCash Signet"). It is NOT a fork and does NOT use
// eCash mainnet's rules: it is a custom Bitcoin signet (own challenge, the
// standard BIP325 magic derivation, port 38333) whose nodes run stock Bitcoin
// Core, with BIP300/301 enforced on top by a CUSF enforcer — which is what
// Forseti's --drivechain=track|enforce implements. In particular there is no
// replay-protection locktime here: nLockTime 499,999,998 is an ordinary,
// never-reachable height lock, exactly as on Bitcoin.
// The chain is young, so no assumevalid: every script is verified.
ECASH_SIGNET_CHALLENGE :: [22]byte {
	0x00, 0x14, 0x42, 0x01, 0x6c, 0x7b, 0xe2, 0x9d, 0xcc, 0x0f, 0x97,
	0x7f, 0x93, 0xe7, 0x0f, 0xb5, 0xac, 0xcc, 0xbb, 0x90, 0xbd, 0x2c,
}
ECASH_SIGNET_MAGIC :: u32(0xC3205685) // bytes 85 56 20 c3

ecash_signet_params :: proc() -> Chain_Params {
	p := SIGNET_PARAMS
	challenge := ECASH_SIGNET_CHALLENGE
	set_signet_challenge(&p, challenge[:]) // derives the magic, clears assumevalid + progress anchor
	p.name = "ecash-signet"
	return p
}

// What the eCash reference client (ecash-com/bitcoin master) runs with
// -signet: Bitcoin signet's genesis and default challenge, eCash mainnet's
// height-independent rules (replay-protection locktime 499,999,998,
// OP_DRIVECHAIN 0xb7, repurpose set), an "ecash"-tagged magic and port 38533.
// No public network uses this; it exists for private test networks of the
// mainnet rules (combine with --signetchallenge). None of mainnet's
// height-based fork rules apply (EcashHeight is 0 off mainnet).
ecash_ref_signet_params :: proc() -> Chain_Params {
	p := SIGNET_PARAMS
	p.name = "ecash-refsignet"
	p.ecash_rules = true
	p.assumevalid_height = 0
	p.assumed_chain_tx = 0
	p.assumed_chain_tx_time = 0
	p.assumed_tx_rate = 0
	p.network_magic = signet_magic(p.signet_challenge[:p.signet_challenge_len], true)
	return p
}

// A signet whose challenge is the single opcode OP_TRUE needs no block
// signature: anyone may mine it. Used for private test networks.
signet_is_trivial :: proc(p: ^Chain_Params) -> bool {
	return p.signet_challenge_len == 1 && p.signet_challenge[0] == 0x51
}

// Replace a signet's challenge script (Core's -signetchallenge) and re-derive
// the magic. A custom signet is a different chain from the default one, so
// assumevalid and the progress anchor are cleared.
set_signet_challenge :: proc(p: ^Chain_Params, challenge: []byte) -> bool {
	if p.signet_challenge_len == 0 || len(challenge) == 0 || len(challenge) > len(p.signet_challenge) {
		return false
	}
	p.signet_challenge = {}
	copy(p.signet_challenge[:], challenge)
	p.signet_challenge_len = len(challenge)
	p.network_magic = signet_magic(challenge, p.ecash_rules)
	p.assumevalid_height = 0
	p.assumed_chain_tx = 0
	p.assumed_chain_tx_time = 0
	p.assumed_tx_rate = 0
	return true
}
