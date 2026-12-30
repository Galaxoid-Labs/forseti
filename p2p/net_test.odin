package p2p

import "core:encoding/hex"
import "core:fmt"
import "core:os"
import "core:sync"
import "core:testing"
import "core:time"

import "../chain"
import "../consensus"
import crypto "../crypto"
import "../storage"
import "../wire"

// Helper: decode hex string to byte slice (temp allocated).
_hex :: proc(s: string) -> []u8 {
	bytes, _ := hex.decode(transmute([]u8)s, context.temp_allocator)
	return bytes
}

// Helper: build a minimal regtest block index with N blocks (headers only).
_make_test_chain_state :: proc(t: ^testing.T, num_blocks: int) -> (^chain.Chain_State, bool) {
	cs := new(chain.Chain_State, context.temp_allocator)
	cs.params = &consensus.REGTEST_PARAMS
	cs.block_index = chain.block_index_init(allocator = context.temp_allocator)
	cs.active_chain = make([dynamic]Hash256, 0, num_blocks + 1, context.temp_allocator)

	// Genesis block.
	genesis_header := wire.Block_Header{
		version     = 1,
		prev_hash   = HASH_ZERO,
		merkle_root = HASH_ZERO,
		timestamp   = 1296688602,
		bits        = 0x207fffff,
		nonce       = 0,
	}
	genesis_hash := wire.block_header_hash(&genesis_header)
	genesis_entry := chain.block_index_add(
		&cs.block_index,
		&genesis_header,
		0,
		storage.Block_Status{.Valid_Header, .Has_Data, .Valid_Chain},
	)
	append(&cs.active_chain, genesis_hash)

	prev_hash := genesis_hash
	for i in 1 ..= num_blocks {
		hdr := wire.Block_Header{
			version     = 1,
			prev_hash   = prev_hash,
			merkle_root = HASH_ZERO,
			timestamp   = u32(1296688602 + i * 600),
			bits        = 0x207fffff,
			nonce       = u32(i),
		}
		h := wire.block_header_hash(&hdr)
		chain.block_index_add(
			&cs.block_index,
			&hdr,
			i,
			storage.Block_Status{.Valid_Header, .Has_Data, .Valid_Chain},
		)
		append(&cs.active_chain, h)
		prev_hash = h
	}

	return cs, true
}

@(test)
test_build_block_locator :: proc(t: ^testing.T) {
	cs, ok := _make_test_chain_state(t, 100)
	testing.expect(t, ok, "failed to make test chain state")

	locator := build_block_locator(cs)
	defer delete(locator)

	// Locator should not be empty.
	testing.expect(t, len(locator) > 0, "locator should not be empty")

	// First entry should be the tip (height 100).
	tip_hash := cs.active_chain[100]
	testing.expect(t, locator[0] == tip_hash, "first locator entry should be tip")

	// Last entry should be genesis (height 0).
	genesis_hash := cs.active_chain[0]
	testing.expect(t, locator[len(locator) - 1] == genesis_hash, "last locator entry should be genesis")

	// After the first 10 entries, steps should double (exponential).
	// Locator should have reasonable size for 100 blocks (around 15-20 entries).
	testing.expect(t, len(locator) > 10, fmt.tprintf("locator should have >10 entries, got %d", len(locator)))
	testing.expect(t, len(locator) < 30, fmt.tprintf("locator should have <30 entries, got %d", len(locator)))
}

@(test)
test_block_locator_short_chain :: proc(t: ^testing.T) {
	cs, ok := _make_test_chain_state(t, 5)
	testing.expect(t, ok, "failed to make test chain state")

	locator := build_block_locator(cs)
	defer delete(locator)

	// Short chain: should have exactly 6 entries (heights 5,4,3,2,1,0).
	testing.expect_value(t, len(locator), 6)

	// Verify they're in descending height order.
	for i in 0 ..< len(locator) {
		expected_height := 5 - i
		testing.expect(t, locator[i] == cs.active_chain[expected_height],
			fmt.tprintf("locator[%d] should be height %d", i, expected_height))
	}
}

@(test)
test_block_locator_single_block :: proc(t: ^testing.T) {
	cs, ok := _make_test_chain_state(t, 0)
	testing.expect(t, ok, "failed to make test chain state")

	locator := build_block_locator(cs)
	defer delete(locator)

	// Genesis only: exactly 1 entry.
	testing.expect_value(t, len(locator), 1)
	testing.expect(t, locator[0] == cs.active_chain[0], "should be genesis")
}

@(test)
test_sync_manager_state_transitions :: proc(t: ^testing.T) {
	sm: Sync_Manager
	cs, ok := _make_test_chain_state(t, 10)
	testing.expect(t, ok, "failed to make test chain state")

	sync_manager_init(&sm, cs, &consensus.REGTEST_PARAMS)
	defer sync_manager_destroy(&sm)

	testing.expect_value(t, sm.state, Sync_State.Idle)

	// Simulate header sync transition.
	sm.state = .Syncing_Headers
	testing.expect_value(t, sm.state, Sync_State.Syncing_Headers)

	// Simulate block download transition.
	sm.state = .Downloading_Blocks
	testing.expect_value(t, sm.state, Sync_State.Downloading_Blocks)

	// Simulate completion.
	sm.state = .In_Sync
	testing.expect_value(t, sm.state, Sync_State.In_Sync)
}

@(test)
test_peer_message_framing :: proc(t: ^testing.T) {
	// Build a version message payload through the wire serialization path.
	ver := wire.Version_Message{
		version      = i32(wire.PROTOCOL_VERSION),
		services     = LOCAL_SERVICES,
		timestamp    = 1234567890,
		addr_recv    = wire.Net_Address{services = 0},
		addr_from    = wire.Net_Address{services = LOCAL_SERVICES},
		nonce        = 0xDEADBEEFCAFEBABE,
		user_agent   = "/test:0.1/",
		start_height = 100,
		relay        = true,
	}

	w := wire.writer_init(context.temp_allocator)
	wire.serialize_version(&w, &ver)
	payload := wire.writer_bytes(&w)

	// Frame it as a complete message.
	framed := wire.build_message(wire.REGTEST_MAGIC, wire.CMD_VERSION, payload, context.temp_allocator)

	// Parse it back.
	r := wire.reader_init(framed)
	hdr, hdr_err := wire.deserialize_message_header(&r)
	testing.expect_value(t, hdr_err, wire.Wire_Error.None)

	// Validate header fields.
	testing.expect_value(t, hdr.magic, wire.REGTEST_MAGIC)
	testing.expect_value(t, hdr.payload_size, u32(len(payload)))

	cmd := wire.command_from_bytes(hdr.command)
	testing.expect(t, cmd == wire.CMD_VERSION, "command should be version")

	// Validate checksum.
	parsed_payload := framed[wire.MESSAGE_HEADER_SIZE:]
	testing.expect(t, wire.validate_checksum(&hdr, parsed_payload), "checksum should be valid")

	// Deserialize the version payload.
	r2 := wire.reader_init(parsed_payload)
	ver2, ver_err := wire.deserialize_version(&r2, context.temp_allocator)
	testing.expect_value(t, ver_err, wire.Wire_Error.None)
	testing.expect_value(t, ver2.version, i32(wire.PROTOCOL_VERSION))
	testing.expect_value(t, ver2.start_height, i32(100))
	testing.expect_value(t, ver2.nonce, u64(0xDEADBEEFCAFEBABE))
}

// --- Bandwidth scoring tests ---

@(test)
test_peer_block_limit_trial :: proc(t: ^testing.T) {
	// During trial period (< PEER_TRIAL_SECS), should get PEER_TRIAL_BLOCKS
	ps := Peer_Sync_State{
		tracking_since   = 100,
		blocks_delivered = 0,
	}
	now := i64(100 + PEER_TRIAL_SECS - 1) // still in trial
	limit := _peer_block_limit(ps, now, 10.0, 3)
	testing.expect_value(t, limit, PEER_TRIAL_BLOCKS)
}

@(test)
test_peer_block_limit_scored :: proc(t: ^testing.T) {
	// After trial, scoring kicks in based on throughput share
	ps := Peer_Sync_State{
		tracking_since   = 0,
		blocks_delivered = 100,
	}
	now := i64(100) // 100 seconds elapsed → 1 block/sec

	// If total rate = 4 blocks/sec across 4 peers, this peer has 25% share
	// budget = MAX_BLOCKS_PER_PEER * 4 = 64, share = 0.25 → limit = 16
	limit := _peer_block_limit(ps, now, 4.0, 4)
	testing.expect(t, limit >= MIN_BLOCKS_PER_PEER, "should be at least min")
	testing.expect(t, limit <= MAX_BLOCKS_PER_PEER, "should be at most max")
}

@(test)
test_peer_block_limit_fast_peer :: proc(t: ^testing.T) {
	// A fast peer delivering most blocks should get MAX
	ps := Peer_Sync_State{
		tracking_since   = 0,
		blocks_delivered = 1000,
	}
	now := i64(100) // 10 blocks/sec — very fast

	// total_rate = 11 (this peer + one slow peer at 1/sec)
	limit := _peer_block_limit(ps, now, 11.0, 2)
	testing.expect_value(t, limit, MAX_BLOCKS_PER_PEER)
}

@(test)
test_peer_block_limit_slow_peer :: proc(t: ^testing.T) {
	// A slow peer should get MIN
	ps := Peer_Sync_State{
		tracking_since   = 0,
		blocks_delivered = 5,
	}
	now := i64(100) // 0.05 blocks/sec — very slow

	// total_rate = 10 (mostly from fast peers)
	limit := _peer_block_limit(ps, now, 10.0, 4)
	testing.expect_value(t, limit, MIN_BLOCKS_PER_PEER)
}

// --- Stall timeout decay ---

// --- Sync manager init/destroy ---

@(test)
test_sync_manager_init :: proc(t: ^testing.T) {
	sm: Sync_Manager
	cs, ok := _make_test_chain_state(t, 10)
	testing.expect(t, ok, "failed to make test chain")

	sync_manager_init(&sm, cs, &consensus.REGTEST_PARAMS)
	defer sync_manager_destroy(&sm)

	testing.expect_value(t, sm.state, Sync_State.Idle)
	testing.expect(t, sm.chain == cs, "chain should be set")
	testing.expect(t, sm.params == &consensus.REGTEST_PARAMS, "params should be set")
}

// --- DNS seed tests ---

@(test)
test_dns_seed_selection :: proc(t: ^testing.T) {
	// Verify correct seeds returned for each network.

	// Mainnet should have 4 seeds.
	testing.expect_value(t, len(MAINNET_SEEDS), 4)
	testing.expect(t, MAINNET_SEEDS[0] == "seed.bitcoin.sipa.be", "first mainnet seed")

	// Testnet3 should have 3 seeds.
	testing.expect_value(t, len(TESTNET3_SEEDS), 3)
	testing.expect(t, TESTNET3_SEEDS[0] == "testnet-seed.bitcoin.jonasschnelli.ch", "first testnet seed")

	// Regtest should have 0 seeds.
	testing.expect_value(t, len(REGTEST_SEEDS), 0)

	// Verify default ports.
	testing.expect_value(t, DEFAULT_PORT_MAINNET, 8333)
	testing.expect_value(t, DEFAULT_PORT_TESTNET3, 18333)
	testing.expect_value(t, DEFAULT_PORT_REGTEST, 18444)
}

// --- Compact block reconstruction tests ---

// Helper: make a simple tx with a given "fingerprint" byte in the locktime field
// so we can verify it's the right tx after reconstruction.
_make_cmpct_test_tx :: proc(fingerprint: u32) -> wire.Tx {
	inputs := make([]wire.Tx_In, 1, context.temp_allocator)
	inputs[0] = wire.Tx_In{
		previous_output = wire.Outpoint{hash = HASH_ZERO, index = fingerprint},
		script_sig      = nil,
		sequence        = 0xffffffff,
	}
	outputs := make([]wire.Tx_Out, 1, context.temp_allocator)
	outputs[0] = wire.Tx_Out{value = i64(fingerprint) * 1000, script_pubkey = nil}
	return wire.Tx{version = 2, inputs = inputs, outputs = outputs, locktime = fingerprint}
}

@(test)
test_compact_block_reconstruction :: proc(t: ^testing.T) {
	// Build a compact block with 3 txs: coinbase (prefilled) + 2 regular txs (as shortids).
	// Populate a mock shortid→tx map simulating mempool match.

	coinbase_tx := _make_cmpct_test_tx(0)
	tx1 := _make_cmpct_test_tx(1)
	tx2 := _make_cmpct_test_tx(2)

	// Compute wtxids for the two regular txs.
	wtxid1 := wire.tx_witness_id(&tx1)
	wtxid2 := wire.tx_witness_id(&tx2)

	// Use a fixed nonce and block header for key derivation.
	header := wire.Block_Header{version = 1, timestamp = 12345, bits = 0x1d00ffff, nonce = 99}
	block_hash := wire.block_header_hash(&header)
	cmpct_nonce: u64 = 42

	// Compute SipHash keys (same logic as sync_handle_compact_block).
	key_buf: [40]byte
	copy(key_buf[:32], block_hash[:])
	key_buf[32] = u8(cmpct_nonce)
	key_hash := crypto.sha256_hash(key_buf[:])
	k0 := _u64le(key_hash[:8])
	k1 := _u64le(key_hash[8:16])

	// Compute shortids.
	sid1 := crypto.compact_block_shortid(k0, k1, wtxid1)
	sid2 := crypto.compact_block_shortid(k0, k1, wtxid2)

	// Verify shortids are 6 bytes.
	testing.expect(t, sid1 & 0xffff000000000000 == 0, "sid1 should be 6 bytes")
	testing.expect(t, sid2 & 0xffff000000000000 == 0, "sid2 should be 6 bytes")

	// Build shortid→tx map (simulating mempool lookup).
	sid_map := make(map[u64]^wire.Tx, 4, context.temp_allocator)
	sid_map[sid1] = &tx1
	sid_map[sid2] = &tx2

	// Build the compact block message.
	prefilled := []wire.Prefilled_Tx{{index = 0, tx = coinbase_tx}}
	shortids := []u64{sid1, sid2}

	// Simulate reconstruction: total_txs = 3 (1 prefilled + 2 shortids).
	total_txs := len(shortids) + len(prefilled)
	testing.expect_value(t, total_txs, 3)

	// Build tx_ptrs.
	tx_ptrs := make([]^wire.Tx, total_txs, context.temp_allocator)
	shortid_cursor := 0
	missing_count := 0

	prefilled_positions := make(map[u64]int, len(prefilled), context.temp_allocator)
	for i in 0 ..< len(prefilled) {
		prefilled_positions[prefilled[i].index] = i
	}

	for pos in 0 ..< total_txs {
		pi, is_prefilled := prefilled_positions[u64(pos)]
		if is_prefilled {
			tx_ptrs[pos] = &prefilled[pi].tx
		} else {
			sid := shortids[shortid_cursor]
			shortid_cursor += 1
			mp_tx, found := sid_map[sid]
			if found {
				tx_ptrs[pos] = mp_tx
			} else {
				missing_count += 1
			}
		}
	}

	// All txs should be found.
	testing.expect_value(t, missing_count, 0)

	// Verify correct txs at each position.
	testing.expect_value(t, tx_ptrs[0].locktime, u32(0)) // coinbase
	testing.expect_value(t, tx_ptrs[1].locktime, u32(1)) // tx1
	testing.expect_value(t, tx_ptrs[2].locktime, u32(2)) // tx2

	// Assemble block and verify.
	block := _assemble_block(&header, tx_ptrs)
	testing.expect_value(t, len(block.txs), 3)
	testing.expect_value(t, block.txs[0].locktime, u32(0))
	testing.expect_value(t, block.txs[1].locktime, u32(1))
	testing.expect_value(t, block.txs[2].locktime, u32(2))
}

@(test)
test_compact_block_missing_tx :: proc(t: ^testing.T) {
	// Same as above but one tx is NOT in the simulated mempool.
	coinbase_tx := _make_cmpct_test_tx(0)
	tx1 := _make_cmpct_test_tx(1)
	tx2 := _make_cmpct_test_tx(2)

	wtxid1 := wire.tx_witness_id(&tx1)
	wtxid2 := wire.tx_witness_id(&tx2)

	header := wire.Block_Header{version = 1, timestamp = 54321, bits = 0x1d00ffff, nonce = 77}
	block_hash := wire.block_header_hash(&header)
	cmpct_nonce: u64 = 99

	key_buf: [40]byte
	copy(key_buf[:32], block_hash[:])
	key_buf[32] = u8(cmpct_nonce)
	key_hash := crypto.sha256_hash(key_buf[:])
	k0 := _u64le(key_hash[:8])
	k1 := _u64le(key_hash[8:16])

	sid1 := crypto.compact_block_shortid(k0, k1, wtxid1)
	sid2 := crypto.compact_block_shortid(k0, k1, wtxid2)

	// Only tx1 is in the "mempool" — tx2 is missing.
	sid_map := make(map[u64]^wire.Tx, 4, context.temp_allocator)
	sid_map[sid1] = &tx1

	prefilled := []wire.Prefilled_Tx{{index = 0, tx = coinbase_tx}}
	shortids := []u64{sid1, sid2}
	total_txs := len(shortids) + len(prefilled)

	tx_ptrs := make([]^wire.Tx, total_txs, context.temp_allocator)
	shortid_cursor := 0
	missing_count := 0
	missing_indices := make([dynamic]u64, 0, 4, context.temp_allocator)

	prefilled_positions := make(map[u64]int, len(prefilled), context.temp_allocator)
	for i in 0 ..< len(prefilled) {
		prefilled_positions[prefilled[i].index] = i
	}

	for pos in 0 ..< total_txs {
		pi, is_prefilled := prefilled_positions[u64(pos)]
		if is_prefilled {
			tx_ptrs[pos] = &prefilled[pi].tx
		} else {
			sid := shortids[shortid_cursor]
			shortid_cursor += 1
			mp_tx, found := sid_map[sid]
			if found {
				tx_ptrs[pos] = mp_tx
			} else {
				missing_count += 1
				append(&missing_indices, u64(pos))
			}
		}
	}

	// Exactly 1 tx should be missing.
	testing.expect_value(t, missing_count, 1)
	testing.expect_value(t, len(missing_indices), 1)
	testing.expect_value(t, missing_indices[0], u64(2)) // tx2 was at position 2

	// Simulate blocktxn response: fill the missing slot.
	tx_ptrs[missing_indices[0]] = &tx2

	// Assemble block and verify.
	block := _assemble_block(&header, tx_ptrs)
	testing.expect_value(t, len(block.txs), 3)
	testing.expect_value(t, block.txs[0].locktime, u32(0))
	testing.expect_value(t, block.txs[1].locktime, u32(1))
	testing.expect_value(t, block.txs[2].locktime, u32(2))
}

// --- BIP324 Crypto Primitive Tests ---

@(test)
test_bip324_key_derivation :: proc(t: ^testing.T) {
	// Derive keys from a known shared secret and verify both sides get matching session_id.
	shared_secret: [32]byte
	shared_secret[0] = 0xAB
	shared_secret[31] = 0xCD

	test_magic: u32 = 0xD9B4BEF9  // mainnet magic

	keys_init := bip324_derive_keys(shared_secret, true, test_magic)
	keys_resp := bip324_derive_keys(shared_secret, false, test_magic)

	// Session IDs must match.
	testing.expect_value(t, keys_init.session_id, keys_resp.session_id)

	// Initiator's send keys should be responder's recv keys.
	testing.expect_value(t, keys_init.send_L_key, keys_resp.recv_L_key)
	testing.expect_value(t, keys_init.send_P_key, keys_resp.recv_P_key)
	testing.expect_value(t, keys_init.recv_L_key, keys_resp.send_L_key)
	testing.expect_value(t, keys_init.recv_P_key, keys_resp.send_P_key)

	// Garbage terminators: initiator's send = responder's recv, vice versa.
	testing.expect_value(t, keys_init.send_garbage_term, keys_resp.recv_garbage_term)
	testing.expect_value(t, keys_init.recv_garbage_term, keys_resp.send_garbage_term)
}

@(test)
test_bip324_key_derivation_vector :: proc(t: ^testing.T) {
	// BIP324 test vector 1: verify HKDF key derivation against known values.
	// mid_shared_secret from packet_encoding_test_vectors.csv (in_initiating=1).
	shared_secret: [32]byte
	copy(shared_secret[:], _hex("c6992a117f5edbea70c3f511d32d26b9798be4b81a62eaee1a5acaa8459a3592"))

	keys := bip324_derive_keys(shared_secret, true, 0xD9B4BEF9)

	expected_init_L: [32]byte
	copy(expected_init_L[:], _hex("9a6478b5fbab1f4dd2f78994b774c03211c78312786e602da75a0d1767fb55cf"))
	testing.expect(t, keys.send_L_key == expected_init_L,
		fmt.tprintf("initiator_L mismatch: got %s", string(hex.encode(keys.send_L_key[:], context.temp_allocator))))

	expected_init_P: [32]byte
	copy(expected_init_P[:], _hex("7d0c7820ba6a4d29ce40baf2caa6035e04f1e1cefd59f3e7e59e9e5af84f1f51"))
	testing.expect(t, keys.send_P_key == expected_init_P,
		fmt.tprintf("initiator_P mismatch: got %s", string(hex.encode(keys.send_P_key[:], context.temp_allocator))))

	expected_resp_L: [32]byte
	copy(expected_resp_L[:], _hex("17bc726421e4054ac6a1d54915085aaa766f4d3cf67bbd168e6080eac289d15e"))
	testing.expect(t, keys.recv_L_key == expected_resp_L,
		fmt.tprintf("responder_L mismatch: got %s", string(hex.encode(keys.recv_L_key[:], context.temp_allocator))))

	expected_resp_P: [32]byte
	copy(expected_resp_P[:], _hex("9f0fc1c0e85fd9a8eee07e6fc41dba2ff54c7729068a239ac97c37c524cca1c0"))
	testing.expect(t, keys.recv_P_key == expected_resp_P,
		fmt.tprintf("responder_P mismatch: got %s", string(hex.encode(keys.recv_P_key[:], context.temp_allocator))))

	expected_send_garbage: [16]byte
	copy(expected_send_garbage[:], _hex("faef555dfcdb936425d84aba524758f3"))
	testing.expect(t, keys.send_garbage_term == expected_send_garbage,
		fmt.tprintf("send_garbage_term mismatch: got %s", string(hex.encode(keys.send_garbage_term[:], context.temp_allocator))))

	expected_recv_garbage: [16]byte
	copy(expected_recv_garbage[:], _hex("02cb8ff24307a6e27de3b4e7ea3fa65b"))
	testing.expect(t, keys.recv_garbage_term == expected_recv_garbage,
		fmt.tprintf("recv_garbage_term mismatch: got %s", string(hex.encode(keys.recv_garbage_term[:], context.temp_allocator))))

	expected_session_id: [32]byte
	copy(expected_session_id[:], _hex("ce72dffb015da62b0d0f5474cab8bc72605225b0cee3f62312ec680ec5f41ba5"))
	testing.expect(t, keys.session_id == expected_session_id,
		fmt.tprintf("session_id mismatch: got %s", string(hex.encode(keys.session_id[:], context.temp_allocator))))
}

@(test)
test_fschacha20 :: proc(t: ^testing.T) {
	// Encrypt then decrypt should roundtrip.
	key: [32]byte
	key[0] = 0x42

	enc_ctx: FSChaCha20
	dec_ctx: FSChaCha20
	fschacha20_init(&enc_ctx, key)
	fschacha20_init(&dec_ctx, key)

	plaintext := [8]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	ciphertext: [8]byte
	recovered: [8]byte

	fschacha20_crypt(&enc_ctx, ciphertext[:], plaintext[:])
	fschacha20_crypt(&dec_ctx, recovered[:], ciphertext[:])

	testing.expect_value(t, recovered, plaintext)

	// Ciphertext should differ from plaintext.
	testing.expect(t, ciphertext != plaintext, "ciphertext should differ from plaintext")
}

@(test)
test_fschacha20_rekey :: proc(t: ^testing.T) {
	// Verify that after 2^24 encryptions, the key changes (rekey).
	key: [32]byte
	key[0] = 0x99

	ctx: FSChaCha20
	fschacha20_init(&ctx, key)

	// Encrypt REKEY_INTERVAL messages.
	dummy_in := [3]byte{0x00, 0x00, 0x00}
	dummy_out: [3]byte
	for i in u64(0) ..< REKEY_INTERVAL {
		fschacha20_crypt(&ctx, dummy_out[:], dummy_in[:])
	}

	// After REKEY_INTERVAL encryptions, rekey should have occurred.
	testing.expect_value(t, ctx.chunk_counter, u32(0))
	testing.expect_value(t, ctx.rekey_counter, u64(1))
}

@(test)
test_fschacha20poly1305 :: proc(t: ^testing.T) {
	key: [32]byte
	key[0] = 0x77

	// Seal
	seal_ctx: FSChaCha20Poly1305
	fschacha20poly1305_init(&seal_ctx, key)

	plaintext := [16]byte{0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x2c, 0x20, 0x42, 0x49, 0x50, 0x33, 0x32, 0x34, 0x21, 0x00, 0x00}
	aad := [4]byte{0xAA, 0xBB, 0xCC, 0xDD}
	ciphertext: [16]byte
	tag: [16]byte

	fschacha20poly1305_seal(&seal_ctx, ciphertext[:], tag[:], aad[:], plaintext[:])

	// Open
	open_ctx: FSChaCha20Poly1305
	fschacha20poly1305_init(&open_ctx, key)

	recovered: [16]byte
	ok := fschacha20poly1305_open(&open_ctx, recovered[:], aad[:], ciphertext[:], tag[:])
	testing.expect(t, ok, "AEAD open should succeed")
	testing.expect_value(t, recovered, plaintext)

	// Tampered tag should fail.
	tamper_ctx: FSChaCha20Poly1305
	fschacha20poly1305_init(&tamper_ctx, key)
	bad_tag := tag
	bad_tag[0] ~= 0xFF
	bad_out: [16]byte
	bad_ok := fschacha20poly1305_open(&tamper_ctx, bad_out[:], aad[:], ciphertext[:], bad_tag[:])
	testing.expect(t, !bad_ok, "tampered tag should fail AEAD open")
}

@(test)
test_bip324_short_command_ids :: proc(t: ^testing.T) {
	// All 28 commands should roundtrip.
	for i in 0 ..< 28 {
		cmd := V2_SHORT_COMMANDS[i]
		id, ok := bip324_command_to_short_id(cmd)
		testing.expect(t, ok, "should find short ID for command")
		testing.expect_value(t, id, u8(i + 1))

		back_cmd, back_ok := bip324_short_id_to_command(id)
		testing.expect(t, back_ok, "should find command for short ID")
		testing.expect_value(t, back_cmd, cmd)
	}

	// Unknown command should not have a short ID.
	_, unk_ok := bip324_command_to_short_id("unknown")
	testing.expect(t, !unk_ok, "unknown command should not have short ID")

	// Invalid ID should fail.
	_, inv_ok := bip324_short_id_to_command(0)
	testing.expect(t, !inv_ok, "ID 0 should not map to a command")
	_, inv2_ok := bip324_short_id_to_command(29)
	testing.expect(t, !inv2_ok, "ID 29 should not map to a command")
}

@(test)
test_bip324_message_encode_decode :: proc(t: ^testing.T) {
	// Short command (ping = ID 18).
	payload := [8]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	encoded := bip324_encode_message_content("ping", payload[:], context.temp_allocator)
	testing.expect_value(t, len(encoded), 1 + 1 + 8) // header + msg_type_id + payload
	testing.expect_value(t, encoded[0], u8(0))        // header: ignore=false
	testing.expect_value(t, encoded[1], u8(18))        // msg_type_id=18 (ping)

	cmd, dec_payload, ignore, ok := bip324_decode_message_content(encoded)
	testing.expect(t, ok, "decode should succeed")
	testing.expect(t, !ignore, "should not be ignore")
	testing.expect_value(t, cmd, "ping")
	testing.expect_value(t, len(dec_payload), 8)
	for i in 0 ..< 8 {
		testing.expect_value(t, dec_payload[i], payload[i])
	}

	// Long command (not in short ID table).
	long_encoded := bip324_encode_message_content("version", nil, context.temp_allocator)
	testing.expect_value(t, len(long_encoded), 1 + 1 + 12) // header + 0x00 + 12-byte cmd
	testing.expect_value(t, long_encoded[0], u8(0))         // header: ignore=false
	testing.expect_value(t, long_encoded[1], u8(0))         // msg_type=0 (long form)

	long_cmd, long_payload, long_ignore, long_ok := bip324_decode_message_content(long_encoded)
	testing.expect(t, long_ok, "long decode should succeed")
	testing.expect(t, !long_ignore, "should not be ignore")
	testing.expect_value(t, long_cmd, "version")
	testing.expect_value(t, len(long_payload), 0)
}

// --- BIP324 V2 Transport Tests ---

@(test)
test_v2_transport_handshake :: proc(t: ^testing.T) {
	crypto.init_secp256k1()
	defer crypto.destroy_secp256k1()

	// Simulate initiator and responder handshake.
	initiator: V2_Transport
	responder: V2_Transport

	ok_i := v2_transport_init(&initiator, true, wire.SIGNET_MAGIC)
	testing.expect(t, ok_i, "initiator init should succeed")
	defer v2_transport_destroy(&initiator)

	ok_r := v2_transport_init(&responder, false, wire.SIGNET_MAGIC)
	testing.expect(t, ok_r, "responder init should succeed")
	defer v2_transport_destroy(&responder)

	// Exchange ell64 bytes.
	init_ell := v2_transport_get_ell64(&initiator)
	resp_ell := v2_transport_get_ell64(&responder)

	// Initiator receives responder's ell64.
	msgs_i, err_i := v2_transport_receive(&initiator, resp_ell[:])
	testing.expect(t, err_i == .None || err_i == .Need_More_Data, "initiator should accept ell64")

	// Send handshake bytes (garbage term + auth + version).
	testing.expect(t, initiator.handshake_to_send != nil, "initiator should have handshake bytes to send")
	init_hs := initiator.handshake_to_send
	initiator.handshake_to_send = nil // caller takes ownership

	// Responder receives initiator's ell64.
	msgs_r, err_r := v2_transport_receive(&responder, init_ell[:])
	testing.expect(t, err_r == .None || err_r == .Need_More_Data, "responder should accept ell64")

	// Responder sends handshake bytes.
	testing.expect(t, responder.handshake_to_send != nil, "responder should have handshake bytes to send")
	resp_hs := responder.handshake_to_send
	responder.handshake_to_send = nil

	// Session IDs should match.
	testing.expect_value(t, initiator.keys.session_id, responder.keys.session_id)

	// Feed handshake bytes to the other side.
	// Responder gets initiator's handshake.
	msgs_r2, err_r2 := v2_transport_receive(&responder, init_hs)
	testing.expect(t, err_r2 == .None || err_r2 == .Need_More_Data,
		fmt.tprintf("responder handshake completion: %v", err_r2))

	// Initiator gets responder's handshake.
	msgs_i2, err_i2 := v2_transport_receive(&initiator, resp_hs)
	testing.expect(t, err_i2 == .None || err_i2 == .Need_More_Data,
		fmt.tprintf("initiator handshake completion: %v", err_i2))

	// Both should be Active.
	testing.expect_value(t, initiator.state, V2_State.Active)
	testing.expect_value(t, responder.state, V2_State.Active)

	delete(init_hs)
	delete(resp_hs)
}

@(test)
test_v2_transport_encrypt_decrypt :: proc(t: ^testing.T) {
	crypto.init_secp256k1()
	defer crypto.destroy_secp256k1()

	// Set up a connected pair.
	initiator: V2_Transport
	responder: V2_Transport
	v2_transport_init(&initiator, true, wire.REGTEST_MAGIC)
	defer v2_transport_destroy(&initiator)
	v2_transport_init(&responder, false, wire.REGTEST_MAGIC)
	defer v2_transport_destroy(&responder)

	// Exchange ell64.
	init_ell := v2_transport_get_ell64(&initiator)
	resp_ell := v2_transport_get_ell64(&responder)

	v2_transport_receive(&initiator, resp_ell[:])
	init_hs := initiator.handshake_to_send
	initiator.handshake_to_send = nil

	v2_transport_receive(&responder, init_ell[:])
	resp_hs := responder.handshake_to_send
	responder.handshake_to_send = nil

	v2_transport_receive(&responder, init_hs)
	v2_transport_receive(&initiator, resp_hs)

	testing.expect_value(t, initiator.state, V2_State.Active)
	testing.expect_value(t, responder.state, V2_State.Active)

	// Encrypt a ping message from initiator.
	ping_payload := [8]byte{0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE}
	encrypted := v2_transport_encrypt(&initiator, "ping", ping_payload[:])
	defer delete(encrypted)

	// Decrypt on responder side.
	msgs, err := v2_transport_receive(&responder, encrypted)
	testing.expect_value(t, err, V2_Error.None)
	testing.expect_value(t, len(msgs), 1)

	if len(msgs) > 0 {
		testing.expect_value(t, msgs[0].command, "ping")
		testing.expect_value(t, len(msgs[0].payload), 8)
		for i in 0 ..< 8 {
			testing.expect_value(t, msgs[0].payload[i], ping_payload[i])
		}
	}

	// And the reverse direction: responder → initiator.
	pong_payload := [8]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}
	encrypted2 := v2_transport_encrypt(&responder, "pong", pong_payload[:])
	defer delete(encrypted2)

	msgs2, err2 := v2_transport_receive(&initiator, encrypted2)
	testing.expect_value(t, err2, V2_Error.None)
	testing.expect_value(t, len(msgs2), 1)
	if len(msgs2) > 0 {
		testing.expect_value(t, msgs2[0].command, "pong")
	}

	delete(init_hs)
	delete(resp_hs)
}

// --- BIP324 Test Vector Verification ---

@(test)
test_bip324_test_vector_ecdh :: proc(t: ^testing.T) {
	// BIP324 packet_encoding_test_vectors.csv — Test Vector 1.
	// Verifies our ECDH output matches the official expected shared secret.
	crypto.init_secp256k1()
	defer crypto.destroy_secp256k1()

	seckey_bytes := _hex("61062ea5071d800bbfd59e2e8b53d47d194b095ae5a4df04936b49772ef0d4d7")
	our_ell_bytes := _hex("ec0adff257bbfe500c188c80b4fdd640f6b45a482bbc15fc7cef5931deff0aa186f6eb9bba7b85dc4dcc28b28722de1e3d9108b985e2967045668f66098e475b")
	their_ell_bytes := _hex("a4a94dfce69b4a2a0a099313d10f9f7e7d649d60501c9e1d274c300e0d89aafaffffffffffffffffffffffffffffffffffffffffffffffffffffffff8faf88d5")
	expected_secret_bytes := _hex("c6992a117f5edbea70c3f511d32d26b9798be4b81a62eaee1a5acaa8459a3592")

	our_ell64: [64]byte
	their_ell64: [64]byte
	copy(our_ell64[:], our_ell_bytes)
	copy(their_ell64[:], their_ell_bytes)

	expected_secret: [32]byte
	copy(expected_secret[:], expected_secret_bytes)

	// Call ECDH as initiator (party=0).
	secret, ok := crypto.ellswift_ecdh_bip324(our_ell64, their_ell64, seckey_bytes, true)
	testing.expect(t, ok, "ECDH should succeed")
	testing.expect(t, secret == expected_secret,
		fmt.tprintf("ECDH secret mismatch:\n  got:      %s\n  expected: %s",
			string(hex.encode(secret[:], context.temp_allocator)),
			string(hex.encode(expected_secret[:], context.temp_allocator))))
}

@(test)
test_bip324_test_vector_keys :: proc(t: ^testing.T) {
	// BIP324 packet_encoding_test_vectors.csv — Test Vector 1.
	// Verifies key derivation from known shared secret.
	// Test vector is for initiator (in_initiating=1).
	shared_secret_bytes := _hex("c6992a117f5edbea70c3f511d32d26b9798be4b81a62eaee1a5acaa8459a3592")
	shared_secret: [32]byte
	copy(shared_secret[:], shared_secret_bytes)

	// Try with mainnet magic (test vectors default to mainnet).
	mainnet_magic: u32 = 0xD9B4BEF9
	keys := bip324_derive_keys(shared_secret, true, mainnet_magic)

	// Expected values from test vector (initiator side, so send=initiator, recv=responder).
	expected_session_id := _hex("ce72dffb015da62b0d0f5474cab8bc72605225b0cee3f62312ec680ec5f41ba5")
	expected_init_L := _hex("9a6478b5fbab1f4dd2f78994b774c03211c78312786e602da75a0d1767fb55cf")
	expected_init_P := _hex("7d0c7820ba6a4d29ce40baf2caa6035e04f1e1cefd59f3e7e59e9e5af84f1f51")
	expected_resp_L := _hex("17bc726421e4054ac6a1d54915085aaa766f4d3cf67bbd168e6080eac289d15e")
	expected_resp_P := _hex("9f0fc1c0e85fd9a8eee07e6fc41dba2ff54c7729068a239ac97c37c524cca1c0")
	expected_send_garbage := _hex("faef555dfcdb936425d84aba524758f3")
	expected_recv_garbage := _hex("02cb8ff24307a6e27de3b4e7ea3fa65b")

	// For initiator: send = initiator keys, recv = responder keys.
	session_ok := true
	for i in 0 ..< 32 { if keys.session_id[i] != expected_session_id[i] { session_ok = false; break } }
	testing.expect(t, session_ok,
		fmt.tprintf("session_id mismatch:\n  got:      %s\n  expected: %s",
			string(hex.encode(keys.session_id[:], context.temp_allocator)),
			string(hex.encode(expected_session_id, context.temp_allocator))))

	send_L_ok := true
	for i in 0 ..< 32 { if keys.send_L_key[i] != expected_init_L[i] { send_L_ok = false; break } }
	testing.expect(t, send_L_ok,
		fmt.tprintf("send_L_key (initiator_L) mismatch:\n  got:      %s\n  expected: %s",
			string(hex.encode(keys.send_L_key[:], context.temp_allocator)),
			string(hex.encode(expected_init_L, context.temp_allocator))))

	send_P_ok := true
	for i in 0 ..< 32 { if keys.send_P_key[i] != expected_init_P[i] { send_P_ok = false; break } }
	testing.expect(t, send_P_ok,
		fmt.tprintf("send_P_key (initiator_P) mismatch:\n  got:      %s\n  expected: %s",
			string(hex.encode(keys.send_P_key[:], context.temp_allocator)),
			string(hex.encode(expected_init_P, context.temp_allocator))))

	recv_L_ok := true
	for i in 0 ..< 32 { if keys.recv_L_key[i] != expected_resp_L[i] { recv_L_ok = false; break } }
	testing.expect(t, recv_L_ok,
		fmt.tprintf("recv_L_key (responder_L) mismatch:\n  got:      %s\n  expected: %s",
			string(hex.encode(keys.recv_L_key[:], context.temp_allocator)),
			string(hex.encode(expected_resp_L, context.temp_allocator))))

	recv_P_ok := true
	for i in 0 ..< 32 { if keys.recv_P_key[i] != expected_resp_P[i] { recv_P_ok = false; break } }
	testing.expect(t, recv_P_ok,
		fmt.tprintf("recv_P_key (responder_P) mismatch:\n  got:      %s\n  expected: %s",
			string(hex.encode(keys.recv_P_key[:], context.temp_allocator)),
			string(hex.encode(expected_resp_P, context.temp_allocator))))

	send_gt_ok := true
	for i in 0 ..< 16 { if keys.send_garbage_term[i] != expected_send_garbage[i] { send_gt_ok = false; break } }
	testing.expect(t, send_gt_ok, "send_garbage_term mismatch")

	recv_gt_ok := true
	for i in 0 ..< 16 { if keys.recv_garbage_term[i] != expected_recv_garbage[i] { recv_gt_ok = false; break } }
	testing.expect(t, recv_gt_ok, "recv_garbage_term mismatch")
}

@(test)
test_bip324_packet_encoding_vector :: proc(t: ^testing.T) {
	// BIP324 packet_encoding_test_vectors.csv — rows 0 and 1 (in_initiating=1).
	// Verifies FSChaCha20 (continuous stream) + FSChaCha20Poly1305 encryption.

	send_L_key: [32]byte
	send_P_key: [32]byte
	copy(send_L_key[:], _hex("9a6478b5fbab1f4dd2f78994b774c03211c78312786e602da75a0d1767fb55cf"))
	copy(send_P_key[:], _hex("7d0c7820ba6a4d29ce40baf2caa6035e04f1e1cefd59f3e7e59e9e5af84f1f51"))

	send_L: FSChaCha20
	send_P: FSChaCha20Poly1305
	fschacha20_init(&send_L, send_L_key)
	fschacha20poly1305_init(&send_P, send_P_key)

	// --- Row 0: in_idx=0, in_contents="", in_ignore=0, in_aad="" ---
	// Process row 0 to advance FSChaCha20 stream and FSChaCha20Poly1305 counter.
	{
		len_plain_0 := [3]byte{0, 0, 0} // contents.size() = 0
		len_ct_0: [3]byte
		fschacha20_crypt(&send_L, len_ct_0[:], len_plain_0[:])

		aead_plain_0 := [1]byte{0x00} // header only
		aead_ct_0: [1]byte
		aead_tag_0: [16]byte
		fschacha20poly1305_seal(&send_P, aead_ct_0[:], aead_tag_0[:], nil, aead_plain_0[:])
	}

	// --- Row 1: in_idx=1, in_contents=0x8e, in_ignore=0, in_aad="" ---
	len_plain := [3]byte{1, 0, 0} // contents.size() = 1
	len_ct: [3]byte
	fschacha20_crypt(&send_L, len_ct[:], len_plain[:])

	aead_plain := [2]byte{0x00, 0x8e} // header + contents
	aead_ct: [2]byte
	aead_tag: [16]byte
	fschacha20poly1305_seal(&send_P, aead_ct[:], aead_tag[:], nil, aead_plain[:])

	wire: [21]byte
	copy(wire[:3], len_ct[:])
	copy(wire[3:5], aead_ct[:])
	copy(wire[5:], aead_tag[:])

	expected: [21]byte
	copy(expected[:], _hex("7530d2a18720162ac09c25329a60d75adf36eda3c3"))

	testing.expect(t, wire == expected,
		fmt.tprintf("packet encoding mismatch:\n  got:      %s\n  expected: %s",
			string(hex.encode(wire[:], context.temp_allocator)),
			string(hex.encode(expected[:], context.temp_allocator))))
}

// --- Inbound Connection Tests ---

@(test)
test_connection_budget :: proc(t: ^testing.T) {
	// Verify max_inbound = max(max_connections - max_outbound - 1, 0)

	// Default: 125 total → 125 - 8 - 1 = 116 inbound
	testing.expect_value(t, max(125 - MAX_OUTBOUND_FULL_RELAY - 1, 0), 116)

	// Small: 10 total → 10 - 8 - 1 = 1 inbound
	testing.expect_value(t, max(10 - MAX_OUTBOUND_FULL_RELAY - 1, 0), 1)

	// Tight: 9 total → 9 - 8 - 1 = 0 inbound
	testing.expect_value(t, max(9 - MAX_OUTBOUND_FULL_RELAY - 1, 0), 0)

	// At outbound: 8 total → 8 - 8 - 1 = -1 → clamped to 0
	testing.expect_value(t, max(8 - MAX_OUTBOUND_FULL_RELAY - 1, 0), 0)

	// Zero: 0 total → 0 - 8 - 1 = -9 → clamped to 0
	testing.expect_value(t, max(0 - MAX_OUTBOUND_FULL_RELAY - 1, 0), 0)
}

@(test)
test_node_p2p_v2_service_bit :: proc(t: ^testing.T) {
	// Verify NODE_P2P_V2 == 2048 (1 << 11).
	testing.expect_value(t, NODE_P2P_V2, u64(2048))

	// Verify LOCAL_SERVICES includes NODE_NETWORK, NODE_NETWORK_LIMITED, NODE_WITNESS.
	testing.expect(t, LOCAL_SERVICES & NODE_NETWORK != 0, "LOCAL_SERVICES should include NODE_NETWORK")
	testing.expect(t, LOCAL_SERVICES & NODE_NETWORK_LIMITED != 0, "LOCAL_SERVICES should include NODE_NETWORK_LIMITED")
	testing.expect(t, LOCAL_SERVICES & NODE_WITNESS != 0, "LOCAL_SERVICES should include NODE_WITNESS")

	// DEFAULT_MAX_CONNECTIONS should be 125.
	testing.expect_value(t, DEFAULT_MAX_CONNECTIONS, 125)
	// MAX_OUTBOUND_FULL_RELAY should be 8.
	testing.expect_value(t, MAX_OUTBOUND_FULL_RELAY, 8)
}

@(test)
test_v2_responder_init :: proc(t: ^testing.T) {
	crypto.init_secp256k1()
	defer crypto.destroy_secp256k1()

	// Verify v2_transport_init succeeds in responder mode (initiating=false).
	transport: V2_Transport
	ok := v2_transport_init(&transport, false, wire.SIGNET_MAGIC)
	testing.expect(t, ok, "v2_transport_init should succeed for responder")
	defer v2_transport_destroy(&transport)

	// Should produce a valid ell64 (64 bytes, not all zeros).
	ell := v2_transport_get_ell64(&transport)
	all_zero := true
	for b in ell {
		if b != 0 {
			all_zero = false
			break
		}
	}
	testing.expect(t, !all_zero, "responder ell64 should not be all zeros")

	// State should be Awaiting_EllSwift (waiting for initiator's ell64).
	testing.expect_value(t, transport.state, V2_State.Awaiting_EllSwift)
}

@(test)
test_node_bloom_service_bit :: proc(t: ^testing.T) {
	// BIP111: NODE_BLOOM should be bit 2 (value 4).
	testing.expect_value(t, NODE_BLOOM, u64(4))

	// Default LOCAL_SERVICES should NOT include NODE_BLOOM (disabled by default).
	testing.expect(t, LOCAL_SERVICES & NODE_BLOOM == 0, "NODE_BLOOM should not be in default LOCAL_SERVICES")

	// When enabled, it should be set.
	services := LOCAL_SERVICES | NODE_BLOOM
	testing.expect(t, services & NODE_BLOOM != 0, "NODE_BLOOM should be set when enabled")
}

@(test)
test_bip159_node_network_limited :: proc(t: ^testing.T) {
	// BIP159: NODE_NETWORK_LIMITED should be bit 10 (value 1024).
	testing.expect_value(t, NODE_NETWORK_LIMITED, u64(1024))

	// Full nodes set BOTH NODE_NETWORK and NODE_NETWORK_LIMITED.
	testing.expect(t, LOCAL_SERVICES & NODE_NETWORK != 0, "full node should set NODE_NETWORK")
	testing.expect(t, LOCAL_SERVICES & NODE_NETWORK_LIMITED != 0, "full node should set NODE_NETWORK_LIMITED")
}

@(test)
test_wire_mempool_command :: proc(t: ^testing.T) {
	// BIP35: mempool command should roundtrip through wire encoding.
	bytes := wire.command_to_bytes(wire.CMD_MEMPOOL)
	back := wire.command_from_bytes(bytes)
	testing.expect_value(t, back, wire.CMD_MEMPOOL)
}

@(test)
test_wire_bloom_filter_commands :: proc(t: ^testing.T) {
	// BIP111: bloom filter commands should roundtrip through wire encoding.
	for cmd in ([3]string{wire.CMD_FILTERLOAD, wire.CMD_FILTERADD, wire.CMD_FILTERCLEAR}) {
		bytes := wire.command_to_bytes(cmd)
		back := wire.command_from_bytes(bytes)
		testing.expect(t, back == cmd, fmt.tprintf("command %s should roundtrip", cmd))
	}
}

@(test)
test_headers_up_to_date_ignores_zero_start_height :: proc(t: ^testing.T) {
	// Regression: first mainnet peer advertised start_height=0, convincing a
	// fresh node (best header 0) it was In_Sync at genesis — header sync never
	// started. Peers reporting height <= 0 must not count as "we are synced".
	testing.expect(t, !_headers_up_to_date(0, 0), "fresh node + zero-height peer must NOT be up to date")
	testing.expect(t, !_headers_up_to_date(0, -1), "negative peer height must NOT be up to date")
	testing.expect(t, !_headers_up_to_date(0, 900_000), "fresh node behind real peer is not up to date")
	testing.expect(t, !_headers_up_to_date(899_999, 900_000), "one header behind is not up to date")
	testing.expect(t, _headers_up_to_date(900_000, 900_000), "equal heights are up to date")
	testing.expect(t, _headers_up_to_date(900_001, 900_000), "ahead of peer is up to date")
	// A synced node among only zero-height peers: no shortcut taken; the
	// getheaders race runs instead, which is harmless.
	testing.expect(t, !_headers_up_to_date(900_000, 0), "zero-height peers never trigger the shortcut")
}

@(test)
test_bip339_wtx_inv_type :: proc(t: ^testing.T) {
	// Regression: Inv_Type lacked WTx (MSG_WTX = 5). BIP339 wtxid-relay peers
	// announce transactions with inv type 5, so every modern peer's tx
	// announcements fell through the inv handler's switch — the mempool
	// stayed permanently empty at the tip and every compact block had to
	// fetch ~all of its transactions via getblocktxn.
	testing.expect_value(t, u32(wire.Inv_Type.WTx), 5)
	// MSG_WITNESS_TX stays a distinct getdata-only value.
	testing.expect_value(t, u32(wire.Inv_Type.Witness_Tx), 0x40000001)

	// Wire roundtrip preserves the type.
	inv := [1]wire.Inv_Vector{{type = .WTx, hash = {0 = 0xaa, 31 = 0xbb}}}
	msg := wire.Inv_Message{inventory = inv[:]}
	w := wire.writer_init(context.temp_allocator)
	wire.serialize_inv(&w, &msg)
	r := wire.reader_init(wire.writer_bytes(&w))
	decoded, err := wire.deserialize_inv(&r, context.temp_allocator)
	testing.expect(t, err == .None, "inv roundtrip failed")
	testing.expect_value(t, len(decoded.inventory), 1)
	testing.expect_value(t, u32(decoded.inventory[0].type), 5)
	testing.expect_value(t, decoded.inventory[0].hash[0], 0xaa)
}

@(test)
test_parse_proxy_endpoint :: proc(t: ^testing.T) {
	ep, ok := parse_proxy_endpoint("127.0.0.1:9050", 9050)
	testing.expect(t, ok, "ip:port parses")
	testing.expect_value(t, ep.port, 9050)

	ep2, ok2 := parse_proxy_endpoint("10.0.0.1", 9050)
	testing.expect(t, ok2, "bare ip gets default port")
	testing.expect_value(t, ep2.port, 9050)

	_, bad := parse_proxy_endpoint("localhost:9050", 9050)
	testing.expect(t, !bad, "hostname proxy rejected (proxy must be an IP)")
	_, bad2 := parse_proxy_endpoint("10.0.0.1:99999", 9050)
	testing.expect(t, !bad2, "bad port rejected")
}

@(test)
test_anchors_roundtrip :: proc(t: ^testing.T) {
	dir := fmt.tprintf("%s/forseti_anchors_%d", _tmp_dir(), 42)
	os.make_directory(dir)
	defer os.remove(fmt.tprintf("%s/anchors.dat", dir))
	defer os.remove(dir)

	cm: Conn_Manager
	cm.data_dir = dir
	cm.peers = make(map[Peer_Id]^Peer, 4)
	defer delete(cm.peers)

	p1 := new(Peer, context.temp_allocator)
	p1.address = "203.0.113.7"
	p1.port = 8333
	p1.conn_type = .Block_Relay
	p1.state = .Active
	p2 := new(Peer, context.temp_allocator)
	p2.address = "203.0.113.9"
	p2.port = 8333
	p2.conn_type = .Full_Relay // must NOT be anchored
	p2.state = .Active
	cm.peers[1] = p1
	cm.peers[2] = p2

	anchors_save(&cm)
	data, rerr := os.read_entire_file(fmt.tprintf("%s/anchors.dat", dir), context.temp_allocator)
	testing.expect(t, rerr == nil, "anchors.dat written")
	testing.expect_value(t, string(data), "203.0.113.7:8333\n")

	// Consume: network_active=false so no dial actually happens, but the
	// file must be read and DELETED.
	clear(&cm.peers)
	cm.network_active = false
	dialed := anchors_connect(&cm)
	testing.expect_value(t, dialed, 1)
	testing.expect(t, !os.exists(fmt.tprintf("%s/anchors.dat", dir)), "anchors.dat consumed")
}

// --- Download window (Bitcoin Core BLOCK_DOWNLOAD_WINDOW) ---

// sync_request_blocks must never request a block whose height is more than
// BLOCK_DOWNLOAD_WINDOW ahead of the connected tip. Without the bound, a block
// stalled at tip+1 lets peers keep delivering later blocks, which land in the
// flat files far out of chain order and break Core-compatible readers (electrs).
@(test)
test_download_window_bounds_frontier :: proc(t: ^testing.T) {
	CONNECTED :: 100                       // connected tip height
	AHEAD     :: BLOCK_DOWNLOAD_WINDOW + 500 // headers extend well past the window

	cs := new(chain.Chain_State, context.temp_allocator)
	cs.params = &consensus.REGTEST_PARAMS
	cs.block_index = chain.block_index_init(allocator = context.temp_allocator)
	cs.active_chain = make([dynamic]Hash256, 0, CONNECTED + 1, context.temp_allocator)

	// hash_by_height[h] lets us address any block (connected or header-only) by height.
	hash_by_height := make([]Hash256, CONNECTED + AHEAD + 1, context.temp_allocator)

	genesis := wire.Block_Header{
		version = 1, prev_hash = HASH_ZERO, merkle_root = HASH_ZERO,
		timestamp = 1296688602, bits = 0x207fffff, nonce = 0,
	}
	gh := wire.block_header_hash(&genesis)
	chain.block_index_add(&cs.block_index, &genesis, 0, storage.Block_Status{.Valid_Header, .Has_Data, .Valid_Chain})
	append(&cs.active_chain, gh)
	hash_by_height[0] = gh

	prev := gh
	// Connected chain 1..CONNECTED (Has_Data + Valid_Chain → tip = CONNECTED).
	for i in 1 ..= CONNECTED {
		hdr := wire.Block_Header{
			version = 1, prev_hash = prev, merkle_root = HASH_ZERO,
			timestamp = u32(1296688602 + i * 600), bits = 0x207fffff, nonce = u32(i),
		}
		h := wire.block_header_hash(&hdr)
		chain.block_index_add(&cs.block_index, &hdr, i, storage.Block_Status{.Valid_Header, .Has_Data, .Valid_Chain})
		append(&cs.active_chain, h)
		hash_by_height[i] = h
		prev = h
	}
	// Header-only blocks CONNECTED+1 .. CONNECTED+AHEAD (downloadable, not connected).
	for i in CONNECTED + 1 ..= CONNECTED + AHEAD {
		hdr := wire.Block_Header{
			version = 1, prev_hash = prev, merkle_root = HASH_ZERO,
			timestamp = u32(1296688602 + i * 600), bits = 0x207fffff, nonce = u32(i),
		}
		h := wire.block_header_hash(&hdr)
		chain.block_index_add(&cs.block_index, &hdr, i, storage.Block_Status{.Valid_Header})
		hash_by_height[i] = h
		prev = h
	}

	sm: Sync_Manager
	sync_manager_init(&sm, cs, &consensus.REGTEST_PARAMS)
	defer sync_manager_destroy(&sm)
	sm.best_header_height = CONNECTED + AHEAD
	_build_download_queue(&sm)

	// Pretend tip+1 .. tip+(WINDOW-4) are already in flight (owner is a peer NOT in
	// the round-robin list, so it doesn't consume the active peers' capacity). This
	// forces the cursor to the window edge to request anything new.
	for hgt in CONNECTED + 1 ..= CONNECTED + BLOCK_DOWNLOAD_WINDOW - 4 {
		sm.blocks_in_flight[hash_by_height[hgt]] = Peer_Id(999)
	}

	// Three active peers, zero delivery → limit 8 each → capacity 24. Only 4 blocks
	// remain within the window, so WITHOUT the window the cursor would reach
	// CONNECTED+WINDOW+20; WITH it, it must stop exactly at CONNECTED+WINDOW.
	peers := make(map[Peer_Id]^Peer, context.temp_allocator)
	for pi in 0 ..< 3 {
		p := new(Peer, context.temp_allocator)
		p.state = .Active
		p.sending = true // queue outbound sends; never flush to a socket
		pid := Peer_Id(pi + 1)
		peers[pid] = p
		sm.peer_sync[pid] = Peer_Sync_State{tracking_since = 0, blocks_delivered = 0, blocks_in_flight = 0}
		append(&sm.peer_rr_list, pid)
	}

	sync_request_blocks(&sm, &peers)

	// Free the getdata bytes queued on each peer (sending=true means the send
	// path enqueued them without ever flushing/freeing).
	for _, p in peers {
		for msg in p.send_queue {
			delete(msg)
		}
		delete(p.send_queue)
	}

	// Inspect what got requested.
	max_h := 0
	over_window := 0
	for h in sm.blocks_in_flight {
		e, ok := cs.block_index.entries[h]
		if !ok { continue }
		if e.height > max_h { max_h = e.height }
		if e.height > CONNECTED + BLOCK_DOWNLOAD_WINDOW { over_window += 1 }
	}

	testing.expect_value(t, over_window, 0) // nothing beyond the window
	// Requested right up to the window edge (proves the cap, not just a low peer limit).
	testing.expect_value(t, max_h, CONNECTED + BLOCK_DOWNLOAD_WINDOW)

	edge_plus1 := hash_by_height[CONNECTED + BLOCK_DOWNLOAD_WINDOW + 1]
	_, present := sm.blocks_in_flight[edge_plus1]
	testing.expect(t, !present, "block one past the window must not be requested")
}

// --- Audit regressions ---

// A block hash commits only to the header. A body that does not hash to the
// header's Merkle root (or is a CVE-2012-2459 duplicate-subtree mutation of
// it) must be rejected BEFORE staging: once staged under the real hash, the
// genuine block was dropped as a duplicate and the node wedged on the fake.
@(test)
test_block_body_must_match_header :: proc(t: ^testing.T) {
	sm: Sync_Manager
	cs, ok := _make_test_chain_state(t, 3)
	testing.expect(t, ok, "failed to make test chain state")
	sync_manager_init(&sm, cs, &consensus.REGTEST_PARAMS)
	defer sync_manager_destroy(&sm)

	a := _make_cmpct_test_tx(1)
	b := _make_cmpct_test_tx(2)
	c := _make_cmpct_test_tx(3)
	other := _make_cmpct_test_tx(99)

	ids := [3]Hash256{wire.tx_id(&a), wire.tx_id(&b), wire.tx_id(&c)}
	root := crypto.merkle_root(ids[:])

	hdr := wire.Block_Header{
		version = 1, prev_hash = cs.active_chain[3], merkle_root = root,
		timestamp = 1296688602 + 4 * 600, bits = 0x207fffff, nonce = 4,
	}
	hash := wire.block_header_hash(&hdr)
	entry := chain.block_index_add(&cs.block_index, &hdr, 4, storage.Block_Status{.Valid_Header})

	good := wire.Block{header = hdr, txs = []wire.Tx{a, b, c}}
	testing.expect(t, _block_body_matches_header(&sm, &good, hash), "the real body must match")

	wrong := wire.Block{header = hdr, txs = []wire.Tx{a, b, other}}
	testing.expect(t, !_block_body_matches_header(&sm, &wrong, hash), "different transactions must not match")

	// [a,b,c,c] hashes to the SAME root as [a,b,c] (odd level duplicates the
	// last node) — the classic mutation.
	mutated := wire.Block{header = hdr, txs = []wire.Tx{a, b, c, c}}
	testing.expect(t, !_block_body_matches_header(&sm, &mutated, hash), "duplicate-subtree mutation must not match")

	empty := wire.Block{header = hdr}
	testing.expect(t, !_block_body_matches_header(&sm, &empty, hash), "an empty body must not match")

	// Through the handler: nothing staged, requeued if it was requested, and
	// the sync state is untouched (an unsolicited block used to flip a
	// header-syncing node to In_Sync).
	peers := make(map[Peer_Id]^Peer, 1, context.temp_allocator)
	sm.state = .Syncing_Headers
	sm.blocks_in_flight[hash] = 7
	testing.expect(t, !sync_handle_block(&sm, 7, &wrong, &peers), "handler must report the mismatch")
	testing.expect(t, !entry.buffered, "a mismatched body must never be staged")
	testing.expect_value(t, len(sm.requeue_list), 1)
	testing.expect_value(t, sm.state, Sync_State.Syncing_Headers)
}

// Reconstructed compact-block transactions must be deep copies. They used to
// alias mempool entries, which are freed when the block connects (and by any
// RBF/eviction while waiting on getblocktxn) — the block was then re-serialized
// for relay from freed memory.
@(test)
test_compact_clone_is_independent :: proc(t: ^testing.T) {
	src := new(wire.Tx)
	src.version = 2
	src.inputs = make([]wire.Tx_In, 1)
	src.inputs[0].script_sig = make([]byte, 4)
	src.inputs[0].script_sig[0] = 0xAA
	src.witness = make([][][]byte, 1)
	src.witness[0] = make([][]byte, 1)
	src.witness[0][0] = make([]byte, 3)
	src.witness[0][0][0] = 0xBB
	src.outputs = make([]wire.Tx_Out, 1)
	src.outputs[0].script_pubkey = make([]byte, 2)
	src.outputs[0].script_pubkey[0] = 0xCC

	clone := _clone_tx(src)
	defer _free_cloned_tx(&clone)

	// Scribble over, then free, the source — as mempool removal does.
	src.inputs[0].script_sig[0] = 0
	src.witness[0][0][0] = 0
	src.outputs[0].script_pubkey[0] = 0
	delete(src.inputs[0].script_sig)
	delete(src.witness[0][0])
	delete(src.witness[0])
	delete(src.witness)
	delete(src.inputs)
	delete(src.outputs[0].script_pubkey)
	delete(src.outputs)
	free(src)

	testing.expect_value(t, clone.inputs[0].script_sig[0], u8(0xAA))
	testing.expect_value(t, clone.witness[0][0][0], u8(0xBB))
	testing.expect_value(t, clone.outputs[0].script_pubkey[0], u8(0xCC))
}

// Discouraged addresses: remembered, bounded, and never the placeholder.
@(test)
test_discourage_list_is_bounded :: proc(t: ^testing.T) {
	cm: Conn_Manager
	cm.discouraged = make(map[string]i64)
	defer {
		for k in cm.discouraged { delete(k) }
		delete(cm.discouraged)
	}
	conn_manager_discourage(&cm, "unknown")
	conn_manager_discourage(&cm, "")
	testing.expect_value(t, len(cm.discouraged), 0)

	conn_manager_discourage(&cm, "203.0.113.7")
	conn_manager_discourage(&cm, "203.0.113.7") // refresh, not a second entry
	testing.expect_value(t, len(cm.discouraged), 1)
	testing.expect(t, conn_manager_is_discouraged(&cm, "203.0.113.7"), "remembered")
	testing.expect(t, !conn_manager_is_discouraged(&cm, "203.0.113.8"), "others unaffected")

	// An expired entry no longer counts.
	cm.discouraged["203.0.113.7"] = 1
	testing.expect(t, !conn_manager_is_discouraged(&cm, "203.0.113.7"), "expired")

	for i in 0 ..< MAX_DISCOURAGED_ADDRS + 500 {
		conn_manager_discourage(&cm, fmt.tprintf("10.%d.%d.%d", i >> 16 & 255, i >> 8 & 255, i & 255))
	}
	testing.expect(t, len(cm.discouraged) <= MAX_DISCOURAGED_ADDRS, "list must stay bounded")
	testing.expect(t, conn_manager_is_discouraged(&cm, fmt.tprintf("10.%d.%d.%d", 0, (MAX_DISCOURAGED_ADDRS + 499) >> 8 & 255, (MAX_DISCOURAGED_ADDRS + 499) & 255)), "newest entry kept")
}

// A control request that arrives after (or is still queued when) the P2P
// thread stops must be answered, not left waiting: submitblock waits on
// `done` without a timeout.
@(test)
test_control_requests_fail_once_p2p_has_stopped :: proc(t: ^testing.T) {
	cm := new(Conn_Manager)
	defer free(cm)
	cm.control_queue = make([dynamic]Control_Request, 0, 4)

	// Queued before the stop.
	done1: sync.Sema
	res1: i64
	conn_manager_control(cm, Control_Request{action = .Submit_Block, done = &done1, result = &res1})
	w := control_wait_new()
	conn_manager_control(cm, Control_Request{action = .Prune_Now, wait = w})

	_control_queue_close(cm)
	testing.expect(t, sync.sema_wait_with_timeout(&done1, time.Second), "queued request is completed on close")
	testing.expect_value(t, res1, CONTROL_SHUTTING_DOWN)
	testing.expect(t, sync.sema_wait_with_timeout(&w.done, time.Second), "refcounted waiter is completed on close")
	testing.expect_value(t, w.result, CONTROL_SHUTTING_DOWN)
	control_wait_release(w)

	// Sent after the stop.
	done2: sync.Sema
	res2: i64
	conn_manager_control(cm, Control_Request{action = .Submit_Block, done = &done2, result = &res2})
	testing.expect(t, sync.sema_wait_with_timeout(&done2, time.Second), "late request is completed at once")
	testing.expect_value(t, res2, CONTROL_SHUTTING_DOWN)
	testing.expect_value(t, len(cm.control_queue), 0)
}

// --- 2026-12-30: steady-state fetching, minimum chain work, forks ---

// A bare chain state: genesis + `connected` connected blocks. Returns the
// headers by height (index 0 = genesis).
_test_chain :: proc(cs: ^chain.Chain_State, connected: int) -> [dynamic]wire.Block_Header {
	cs.params = &consensus.REGTEST_PARAMS
	cs.block_index = chain.block_index_init(allocator = context.temp_allocator)
	cs.active_chain = make([dynamic]Hash256, 0, connected + 1, context.temp_allocator)
	hdrs := make([dynamic]wire.Block_Header, 0, connected + 8, context.temp_allocator)
	prev := HASH_ZERO
	for i in 0 ..= connected {
		hdr := wire.Block_Header{
			version = 1, prev_hash = prev, merkle_root = HASH_ZERO,
			timestamp = u32(1296688602 + i * 600), bits = 0x207fffff, nonce = u32(i),
		}
		prev = wire.block_header_hash(&hdr)
		chain.block_index_add(&cs.block_index, &hdr, i, storage.Block_Status{.Valid_Header, .Has_Data, .Valid_Chain})
		append(&cs.active_chain, prev)
		append(&hdrs, hdr)
	}
	return hdrs
}

_test_header_on :: proc(cs: ^chain.Chain_State, parent: ^wire.Block_Header, height: int, nonce: u32) -> wire.Block_Header {
	p := parent^
	hdr := wire.Block_Header{
		version = 1, prev_hash = wire.block_header_hash(&p), merkle_root = HASH_ZERO,
		timestamp = u32(1296688602 + height * 600), bits = 0x207fffff, nonce = nonce,
	}
	chain.block_index_add(&cs.block_index, &hdr, height, storage.Block_Status{.Valid_Header})
	return hdr
}

_test_peers :: proc(sm: ^Sync_Manager, n: int) -> map[Peer_Id]^Peer {
	peers := make(map[Peer_Id]^Peer, context.temp_allocator)
	for pi in 0 ..< n {
		p := new(Peer, context.temp_allocator)
		p.state = .Active
		p.sending = true // queue outbound sends; never touch a socket
		pid := Peer_Id(pi + 1)
		peers[pid] = p
		sm.peer_sync[pid] = Peer_Sync_State{}
		append(&sm.peer_rr_list, pid)
	}
	return peers
}

_test_peers_free :: proc(peers: map[Peer_Id]^Peer) {
	for _, p in peers {
		for msg in p.send_queue {
			delete(msg)
		}
		delete(p.send_queue)
	}
}

// At a fork the queue must hold the blocks of the BEST header chain. It used
// to bucket every index entry by height, so two blocks of one height
// overwrote each other.
@(test)
test_download_queue_follows_best_chain :: proc(t: ^testing.T) {
	cs := new(chain.Chain_State, context.temp_allocator)
	hdrs := _test_chain(cs, 5)
	stale := _test_header_on(cs, &hdrs[5], 6, 1000)
	b6 := _test_header_on(cs, &hdrs[5], 6, 2000)
	b7 := _test_header_on(cs, &b6, 7, 2001)

	sm: Sync_Manager
	sync_manager_init(&sm, cs, &consensus.REGTEST_PARAMS)
	defer sync_manager_destroy(&sm)
	_build_download_queue(&sm)

	testing.expect_value(t, len(sm.blocks_to_download), 2)
	if len(sm.blocks_to_download) == 2 {
		testing.expect(t, sm.blocks_to_download[0] == wire.block_header_hash(&b6), "height 6 on the best chain")
		testing.expect(t, sm.blocks_to_download[1] == wire.block_header_hash(&b7), "height 7")
	}
	for h in sm.blocks_to_download {
		testing.expect(t, h != wire.block_header_hash(&stale), "the stale sibling is not queued")
	}
}

// Core's nMinimumChainWork: no block download from a header chain below it.
@(test)
test_min_chain_work_gates_block_download :: proc(t: ^testing.T) {
	cs := new(chain.Chain_State, context.temp_allocator)
	hdrs := _test_chain(cs, 3)
	_test_header_on(cs, &hdrs[3], 4, 77)

	params := consensus.REGTEST_PARAMS
	params.minimum_chain_work = consensus.u256_from_hex("ffffffffffff")
	sm: Sync_Manager
	sync_manager_init(&sm, cs, &params)
	defer sync_manager_destroy(&sm)
	peers := _test_peers(&sm, 2)
	defer _test_peers_free(peers)

	sm.state = .Syncing_Headers
	_begin_block_download(&sm, &peers, 0)
	testing.expect_value(t, sm.state, Sync_State.Idle)
	testing.expect_value(t, len(sm.blocks_in_flight), 0)

	// An announcement must not get around it either.
	sm.state = .In_Sync
	one := [1]wire.Block_Header{_test_header_on(cs, &hdrs[3], 4, 78)}
	_handle_announced_headers(&sm, 1, one[:], &peers)
	testing.expect_value(t, len(sm.blocks_in_flight), 0)

	// With the minimum met the same call downloads.
	params.minimum_chain_work = consensus.u256_from_hex("02")
	_begin_block_download(&sm, &peers, 0)
	testing.expect_value(t, sm.state, Sync_State.Downloading_Blocks)
	testing.expect(t, len(sm.blocks_in_flight) > 0, "blocks requested")
}

// In_Sync: an announced block is requested from the announcer and TRACKED;
// if it does not arrive another peer is asked.
@(test)
test_announced_block_is_tracked_and_refetched :: proc(t: ^testing.T) {
	cs := new(chain.Chain_State, context.temp_allocator)
	hdrs := _test_chain(cs, 5)
	h6 := _test_header_on(cs, &hdrs[5], 6, 42)
	hash6 := wire.block_header_hash(&h6)

	sm: Sync_Manager
	sync_manager_init(&sm, cs, &consensus.REGTEST_PARAMS)
	defer sync_manager_destroy(&sm)
	peers := _test_peers(&sm, 3)
	defer _test_peers_free(peers)
	sm.state = .In_Sync

	one := [1]wire.Block_Header{h6}
	_handle_announced_headers(&sm, 1, one[:], &peers)
	owner, tracked := sm.blocks_in_flight[hash6]
	testing.expect(t, tracked, "announced block is tracked")
	testing.expect_value(t, owner, Peer_Id(1))
	testing.expect_value(t, sm.peer_sync[1].blocks_in_flight, 1)

	// A second announcement of the same block does not request it twice.
	_handle_announced_headers(&sm, 2, one[:], &peers)
	testing.expect_value(t, sm.blocks_in_flight[hash6], Peer_Id(1))
	testing.expect_value(t, sm.peer_sync[2].blocks_in_flight, 0)

	// Not stale yet: nothing changes.
	sm.last_stall_check = 0
	sync_check_stalls(&sm, &peers)
	testing.expect_value(t, sm.blocks_in_flight[hash6], Peer_Id(1))

	// Stale: moved to another peer, counts follow.
	sm.block_request_time[hash6] -= TIP_BLOCK_REFETCH_SECS + 1
	sm.last_stall_check = 0
	sync_check_stalls(&sm, &peers)
	owner = sm.blocks_in_flight[hash6]
	testing.expect(t, owner != 1 && owner != 0, "re-requested from a different peer")
	testing.expect_value(t, sm.peer_sync[1].blocks_in_flight, 0)
	testing.expect_value(t, sm.peer_sync[owner].blocks_in_flight, 1)

	// Arrived some other way: tracking is dropped.
	cs.block_index.entries[hash6].status += {.Has_Data}
	sm.block_request_time[hash6] -= TIP_BLOCK_REFETCH_SECS + 1
	sm.last_stall_check = 0
	sync_check_stalls(&sm, &peers)
	testing.expect_value(t, len(sm.blocks_in_flight), 0)
	testing.expect_value(t, sm.peer_sync[owner].blocks_in_flight, 0)
}

// Headers announced during block download are queued (in order) when the
// queue runs out, not requested on the spot; and many missing blocks while
// In_Sync resume the regular download.
@(test)
test_announced_headers_far_ahead_use_the_download_queue :: proc(t: ^testing.T) {
	cs := new(chain.Chain_State, context.temp_allocator)
	hdrs := _test_chain(cs, 5)
	batch := make([dynamic]wire.Block_Header, 0, 40, context.temp_allocator)
	parent := hdrs[5]
	for i in 0 ..< 40 {
		parent = _test_header_on(cs, &parent, 6 + i, u32(500 + i))
		append(&batch, parent)
	}

	sm: Sync_Manager
	sync_manager_init(&sm, cs, &consensus.REGTEST_PARAMS)
	defer sync_manager_destroy(&sm)
	peers := _test_peers(&sm, 2)
	defer _test_peers_free(peers)

	sm.state = .Downloading_Blocks
	_handle_announced_headers(&sm, 1, batch[:], &peers)
	testing.expect(t, sm.queue_stale, "queue marked for a rebuild")
	testing.expect_value(t, len(sm.blocks_in_flight), 0)

	sm.state = .In_Sync
	sm.queue_stale = false
	_handle_announced_headers(&sm, 1, batch[:], &peers)
	testing.expect_value(t, sm.state, Sync_State.Downloading_Blocks)
	testing.expect_value(t, len(sm.blocks_to_download), 40)
	testing.expect(t, len(sm.blocks_in_flight) > 0 && len(sm.blocks_in_flight) <= 2 * MAX_BLOCKS_PER_PEER, "requested through the per-peer limits")
}

// Blocks staged in RAM ahead of the tip are bounded in bytes, not only by the window.
@(test)
test_staged_block_bytes_pause_requests :: proc(t: ^testing.T) {
	cs := new(chain.Chain_State, context.temp_allocator)
	hdrs := _test_chain(cs, 5)
	parent := hdrs[5]
	first: Hash256
	for i in 0 ..< 10 {
		parent = _test_header_on(cs, &parent, 6 + i, u32(900 + i))
		if i == 0 { first = wire.block_header_hash(&parent) }
	}

	sm: Sync_Manager
	sync_manager_init(&sm, cs, &consensus.REGTEST_PARAMS)
	defer sync_manager_destroy(&sm)
	peers := _test_peers(&sm, 2)
	defer _test_peers_free(peers)
	_build_download_queue(&sm)
	sm.state = .Downloading_Blocks

	cs.block_buffer_bytes = MAX_STAGED_BLOCK_BYTES
	sync_request_blocks(&sm, &peers)
	testing.expect_value(t, len(sm.blocks_in_flight), 0)
	testing.expect_value(t, sm.download_cursor, 0)

	// The block the tip is waiting for (requeued) is still asked for.
	append(&sm.requeue_list, first)
	sync_request_blocks(&sm, &peers)
	testing.expect_value(t, len(sm.blocks_in_flight), 1)

	cs.block_buffer_bytes = 0
	sync_request_blocks(&sm, &peers)
	testing.expect(t, len(sm.blocks_in_flight) > 1, "requests resume once the staging area drains")
}

// --- Address manager hardening ---

_test_addr :: proc(a, b, c, d: byte, ts: u32) -> Known_Address {
	bytes := make([]byte, 4, context.temp_allocator)
	bytes[0], bytes[1], bytes[2], bytes[3] = a, b, c, d
	return Known_Address{services = 1, net = .IPv4, addr = bytes, port = 8333, timestamp = ts}
}

// One peer (one source network) cannot take over the table, however many
// addresses it sends and whatever timestamps it claims.
@(test)
test_addr_manager_resists_flooding :: proc(t: ^testing.T) {
	am: Addr_Manager
	addr_manager_init(&am)
	defer addr_manager_destroy(&am)
	NOW :: i64(1_800_000_000)

	// 100 honest addresses from seeds, each its own /16.
	for i in 0 ..< 100 {
		ka := _test_addr(byte(20 + i / 200), byte(i), 1, 1, u32(NOW - 86400))
		testing.expect(t, addr_manager_add(&am, &ka, 0, NOW))
	}

	// An attacker floods 20,000 addresses spread over many /16s, all stamped
	// far in the future so that oldest-first eviction would never touch them.
	attacker := addr_group_of_string("198.51.100.7")
	accepted := 0
	for i in 0 ..< 20_000 {
		ka := _test_addr(byte(60 + i / 5000), byte(i / 20), byte(i % 20), 9, 0xffff_fff0)
		if addr_manager_add(&am, &ka, attacker, NOW) {
			accepted += 1
		}
	}
	testing.expect_value(t, accepted, MAX_ADDRS_PER_SOURCE_GROUP)
	testing.expect_value(t, addr_manager_count(&am), 100 + MAX_ADDRS_PER_SOURCE_GROUP)

	// No stored time is in the future; the attacker's are aged, not trusted.
	for ka in am.addresses {
		testing.expect(t, i64(ka.timestamp) <= NOW, "timestamp clamped")
	}

	// One address network cannot hold more than its share either.
	in_group := 0
	for i in 0 ..< 250 {
		ka := _test_addr(45, 67, byte(i), 1, u32(NOW))
		if addr_manager_add(&am, &ka, addr_group_of_string(fmt.tprintf("%d.1.1.1", 100 + i % 50)), NOW) {
			in_group += 1
		}
	}
	testing.expect_value(t, in_group, MAX_ADDRS_PER_ADDR_GROUP)

	// Unroutable and port-0 addresses are refused.
	for bad in ([][4]byte{{10, 0, 0, 1}, {127, 0, 0, 1}, {192, 168, 1, 1}, {172, 16, 0, 1}, {0, 0, 0, 0}, {169, 254, 1, 1}, {224, 0, 0, 1}}) {
		ka := _test_addr(bad[0], bad[1], bad[2], bad[3], u32(NOW))
		testing.expect(t, !addr_manager_add(&am, &ka, 0, NOW), "unroutable refused")
	}
	zero_port := _test_addr(8, 8, 8, 8, u32(NOW))
	zero_port.port = 0
	testing.expect(t, !addr_manager_add(&am, &zero_port, 0, NOW))

	// Removing entries gives the quota back.
	before := am.by_source[attacker]
	for i := len(am.addresses) - 1; i >= 0; i -= 1 {
		if am.addresses[i].source_group == attacker {
			_addr_manager_remove(&am, i)
			break
		}
	}
	testing.expect_value(t, am.by_source[attacker], before - 1)
}

@(test)
test_addr_rate_limit_and_dial_diversity :: proc(t: ^testing.T) {
	// Token bucket: 1 unsolicited address, then 0.1/s; a getaddr grants 1000.
	p := new(Peer, context.temp_allocator)
	testing.expect(t, _addr_token_take(p, 1000))
	testing.expect(t, !_addr_token_take(p, 1000))
	testing.expect(t, !_addr_token_take(p, 1005))
	testing.expect(t, _addr_token_take(p, 1011))
	p.addr_tokens = min(p.addr_tokens + ADDR_TOKENS_MAX, ADDR_TOKENS_MAX)
	n := 0
	for _addr_token_take(p, 1011) { n += 1 }
	testing.expect_value(t, n, 1000)

	testing.expect(t, addr_group_of_string("1.2.3.4") == addr_group_of_string("1.2.200.9"), "same /16")
	testing.expect(t, addr_group_of_string("1.2.3.4") != addr_group_of_string("1.3.3.4"))
	testing.expect(t, addr_group_of_string("example.onion") != 0)

	// Dial candidates avoid the groups we are already connected to.
	am: Addr_Manager
	addr_manager_init(&am)
	defer addr_manager_destroy(&am)
	a1 := _test_addr(5, 5, 1, 1, 1_700_000_000)
	a2 := _test_addr(5, 5, 2, 2, 1_700_000_000)
	a3 := _test_addr(9, 9, 1, 1, 1_700_000_000)
	addr_manager_add(&am, &a1)
	addr_manager_add(&am, &a2)
	addr_manager_add(&am, &a3)
	avoid := [1]u32{addr_group_of_string("5.5.77.77")}
	for _ in 0 ..< 20 {
		s, _, ok := addr_manager_get_connectable(&am, avoid[:])
		testing.expect(t, ok)
		testing.expect_value(t, s, "9.9.1.1")
		delete(s)
	}
	both := [2]u32{addr_group_of_string("5.5.0.0"), addr_group_of_string("9.9.0.0")}
	_, _, none := addr_manager_get_connectable(&am, both[:])
	testing.expect(t, !none)
}

// Where tests put their scratch directories.
_tmp_dir :: proc() -> string {
	when ODIN_OS == .Windows {
		dir, _ := os.temp_directory(context.temp_allocator)
		return dir
	} else {
		return "/tmp"
	}
}
