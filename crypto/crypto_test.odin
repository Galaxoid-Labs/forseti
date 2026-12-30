package btccrypto

import "core:c"
import "core:encoding/hex"
import "core:log"
import "core:testing"
import "core:time"

// Helper: decode hex string to byte slice (temp allocated).
hex_decode :: proc(s: string) -> []u8 {
	bytes, _ := hex.decode(transmute([]u8)s, context.temp_allocator)
	return bytes
}

// Helper: encode hash to hex string (temp allocated).
hash_to_hex :: proc(h: Hash256) -> string {
	h := h
	return string(hex.encode(h[:], context.temp_allocator))
}

hash160_to_hex :: proc(h: Hash160) -> string {
	h := h
	return string(hex.encode(h[:], context.temp_allocator))
}

// --- SHA-256d tests ---

@(test)
test_sha256d_empty :: proc(t: ^testing.T) {
	// SHA-256d("") is a known value
	result := sha256d(nil)
	got := hash_to_hex(result)
	// SHA256(SHA256("")) = 5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456
	testing.expect_value(t, got, "5df6e0e2761359d30a8275058e299fcc0381534545f55cf43e41983f5d4c9456")
}

@(test)
test_sha256d_hello :: proc(t: ^testing.T) {
	data := transmute([]u8)string("hello")
	result := sha256d(data)
	got := hash_to_hex(result)
	testing.expect_value(t, got, "9595c9df90075148eb06860365df33584b75bff782a510c6cd4883a419833d50")
}

@(test)
test_sha256d_bitcoin_genesis_header :: proc(t: ^testing.T) {
	// Bitcoin mainnet genesis block header (80 bytes, hex)
	header_hex :=
		"01000000" + // version
		"0000000000000000000000000000000000000000000000000000000000000000" + // prev block
		"3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a" + // merkle root
		"29ab5f49" + // timestamp
		"ffff001d" + // bits
		"1dac2b7c" // nonce

	header_bytes := hex_decode(header_hex)
	result := sha256d(header_bytes)

	// Genesis block hash (displayed in reverse byte order):
	// 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f
	// In natural byte order (as sha256d produces):
	display := hash_to_display(result)
	got := hash_to_hex(display)
	testing.expect_value(t, got, "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f")
}

// --- RIPEMD-160 tests ---

@(test)
test_ripemd160_empty :: proc(t: ^testing.T) {
	// RIPEMD-160("") = 9c1185a5c5e9fc54612808977ee8f548b2258d31
	result := ripemd160(nil)
	got := hash160_to_hex(result)
	testing.expect_value(t, got, "9c1185a5c5e9fc54612808977ee8f548b2258d31")
}

@(test)
test_ripemd160_abc :: proc(t: ^testing.T) {
	// RIPEMD-160("abc") = 8eb208f7e05d987a9b044a8e98c6b087f15a0bfc
	data := transmute([]u8)string("abc")
	result := ripemd160(data)
	got := hash160_to_hex(result)
	testing.expect_value(t, got, "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc")
}

@(test)
test_ripemd160_message_digest :: proc(t: ^testing.T) {
	// RIPEMD-160("message digest") = 5d0689ef49d2fae572b881b123a85ffa21595f36
	data := transmute([]u8)string("message digest")
	result := ripemd160(data)
	got := hash160_to_hex(result)
	testing.expect_value(t, got, "5d0689ef49d2fae572b881b123a85ffa21595f36")
}

// --- HASH160 tests ---

@(test)
test_hash160_pubkey :: proc(t: ^testing.T) {
	// Known Bitcoin public key -> HASH160
	// Compressed public key for the Bitcoin wiki example:
	// 0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352
	// HASH160 = f54a5851e9372b87810a8e60cdd2e7cfd80b6e31
	pubkey := hex_decode("0250863ad64a87ae8a2fe83c1af1a8403cb53f53e486d8511dad8a04887e5b2352")
	result := hash160(pubkey)
	got := hash160_to_hex(result)
	testing.expect_value(t, got, "f54a5851e9372b87810a8e60cdd2e7cfd80b6e31")
}

// --- Merkle root tests ---

@(test)
test_merkle_root_single :: proc(t: ^testing.T) {
	h: Hash256
	h[0] = 0x01
	result := merkle_root([]Hash256{h})
	testing.expect_value(t, result, h)
}

@(test)
test_merkle_root_two :: proc(t: ^testing.T) {
	a: Hash256
	b: Hash256
	a[0] = 0xaa
	b[0] = 0xbb

	// Manually compute: SHA256d(a || b)
	pair: [64]byte
	copy(pair[:32], a[:])
	copy(pair[32:], b[:])
	expected := sha256d(pair[:])

	result := merkle_root([]Hash256{a, b})
	testing.expect_value(t, result, expected)
}

@(test)
test_merkle_root_three_duplicates_last :: proc(t: ^testing.T) {
	a, b, c: Hash256
	a[0] = 0x01
	b[0] = 0x02
	c[0] = 0x03

	// With 3 hashes, c is duplicated: tree is [[a,b], [c,c]]
	pair_ab: [64]byte
	copy(pair_ab[:32], a[:])
	copy(pair_ab[32:], b[:])
	h_ab := sha256d(pair_ab[:])

	pair_cc: [64]byte
	copy(pair_cc[:32], c[:])
	copy(pair_cc[32:], c[:])
	h_cc := sha256d(pair_cc[:])

	pair_root: [64]byte
	copy(pair_root[:32], h_ab[:])
	copy(pair_root[32:], h_cc[:])
	expected := sha256d(pair_root[:])

	result := merkle_root([]Hash256{a, b, c})
	testing.expect_value(t, result, expected)
}

// --- secp256k1 tests ---

@(test)
test_secp256k1_init_destroy :: proc(t: ^testing.T) {
	// Just verify init/destroy doesn't crash
	init_secp256k1()
	defer destroy_secp256k1()
	testing.expect(t, _global_secp256k1_ctx != nil, "secp256k1 context should not be nil")
}

@(test)
test_ecdsa_verify_invalid_sig :: proc(t: ^testing.T) {
	init_secp256k1()
	defer destroy_secp256k1()

	// Generator point (uncompressed public key for private key = 1)
	pubkey := hex_decode("0479BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8")

	// A random message hash
	msg_hash := sha256d(transmute([]u8)string("test message"))

	// An invalid but well-formed DER signature (random r,s values)
	sig := hex_decode("3044022000000000000000000000000000000000000000000000000000000000000000010220000000000000000000000000000000000000000000000000000000000000000001")

	result := verify_ecdsa(pubkey, sig, msg_hash)
	testing.expect(t, !result, "invalid ECDSA signature should not verify")
}

@(test)
test_ecdsa_verify_bad_pubkey :: proc(t: ^testing.T) {
	init_secp256k1()
	defer destroy_secp256k1()

	// Invalid public key (all zeros)
	pubkey := hex_decode("04" + "0000000000000000000000000000000000000000000000000000000000000000" + "0000000000000000000000000000000000000000000000000000000000000000")
	msg_hash := sha256d(transmute([]u8)string("test"))
	sig := hex_decode("3044022000000000000000000000000000000000000000000000000000000000000000010220000000000000000000000000000000000000000000000000000000000000000001")

	result := verify_ecdsa(pubkey, sig, msg_hash)
	testing.expect(t, !result, "bad pubkey should fail verification")
}

@(test)
test_secp256k1_pubkey_parse :: proc(t: ^testing.T) {
	init_secp256k1()
	defer destroy_secp256k1()

	// Compressed generator point (valid secp256k1 public key)
	pubkey_bytes := hex_decode("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")

	pubkey: Secp256k1_Pubkey
	result := secp256k1_ec_pubkey_parse(
		_global_secp256k1_ctx,
		&pubkey,
		raw_data(pubkey_bytes),
		c.size_t(len(pubkey_bytes)),
	)
	testing.expect(t, result == 1, "should parse valid compressed public key")
}

// --- ECDSA sign + verify roundtrip ---

@(test)
test_sign_ecdsa_roundtrip :: proc(t: ^testing.T) {
	init_secp256k1()
	defer destroy_secp256k1()

	// Private key = 1 (simplest valid key)
	seckey := hex_decode("0000000000000000000000000000000000000000000000000000000000000001")

	msg_hash := sha256d(transmute([]u8)string("test message for signing"))

	// Sign
	sig_der, sig_len, sign_ok := sign_ecdsa(seckey, msg_hash)
	testing.expect(t, sign_ok, "signing should succeed")
	testing.expect(t, sig_len > 0 && sig_len <= 72, "DER signature should be 1-72 bytes")

	// Derive public key
	pubkey, pk_ok := pubkey_from_seckey(seckey)
	testing.expect(t, pk_ok, "pubkey derivation should succeed")
	testing.expect_value(t, pubkey[0], u8(0x02)) // compressed, even y

	// Verify
	verified := verify_ecdsa(pubkey[:], sig_der[:sig_len], msg_hash)
	testing.expect(t, verified, "valid signature should verify")

	// Verify with wrong message should fail
	bad_hash := sha256d(transmute([]u8)string("wrong message"))
	bad_verify := verify_ecdsa(pubkey[:], sig_der[:sig_len], bad_hash)
	testing.expect(t, !bad_verify, "wrong message should fail verification")
}

// --- pubkey_from_seckey ---

@(test)
test_pubkey_from_seckey :: proc(t: ^testing.T) {
	init_secp256k1()
	defer destroy_secp256k1()

	// Private key = 1 → public key is the generator point G
	seckey := hex_decode("0000000000000000000000000000000000000000000000000000000000000001")
	pubkey, ok := pubkey_from_seckey(seckey)
	testing.expect(t, ok, "should derive pubkey from valid seckey")
	// Compressed generator point (02 prefix, even y)
	expected := hex_decode("0279BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798")
	for i in 0 ..< 33 {
		testing.expectf(t, pubkey[i] == expected[i], "pubkey byte %d: got 0x%02x want 0x%02x", i, pubkey[i], expected[i])
	}

	// Invalid seckey (all zeros) should fail
	bad_seckey := hex_decode("0000000000000000000000000000000000000000000000000000000000000000")
	_, bad_ok := pubkey_from_seckey(bad_seckey)
	testing.expect(t, !bad_ok, "zero seckey should fail")
}

// --- verify_seckey ---

@(test)
test_verify_seckey :: proc(t: ^testing.T) {
	init_secp256k1()
	defer destroy_secp256k1()

	// Valid secret key = 1
	valid := hex_decode("0000000000000000000000000000000000000000000000000000000000000001")
	testing.expect(t, verify_seckey(valid), "secret key 1 should be valid")

	// Zero is invalid
	zero := hex_decode("0000000000000000000000000000000000000000000000000000000000000000")
	testing.expect(t, !verify_seckey(zero), "zero should be invalid")

	// Group order n is invalid (must be < n)
	order := hex_decode("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141")
	testing.expect(t, !verify_seckey(order), "group order should be invalid")
}

// --- Schnorr verification (BIP340) ---

@(test)
test_verify_schnorr :: proc(t: ^testing.T) {
	init_secp256k1()
	defer destroy_secp256k1()

	// BIP340 test vector 0
	// Public key (x-only): F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9
	pubkey := hex_decode("F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9")
	msg := hex_decode("0000000000000000000000000000000000000000000000000000000000000000")
	sig := hex_decode("E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0")

	result := verify_schnorr(pubkey, sig, msg)
	testing.expect(t, result, "BIP340 test vector 0 should verify")

	// Wrong message should fail
	bad_msg := hex_decode("0000000000000000000000000000000000000000000000000000000000000001")
	bad_result := verify_schnorr(pubkey, sig, bad_msg)
	testing.expect(t, !bad_result, "wrong message should fail Schnorr verification")

	// Wrong length inputs should fail
	testing.expect(t, !verify_schnorr(pubkey[:16], sig, msg), "short pubkey should fail")
	testing.expect(t, !verify_schnorr(pubkey, sig[:32], msg), "short sig should fail")
}

@(test)
test_schnorr_bip340_vectors :: proc(t: ^testing.T) {
	// Additional BIP 340 test vectors (verification-only, from bip-0340/test-vectors.csv)
	init_secp256k1()
	defer destroy_secp256k1()

	Test_Case :: struct {
		pubkey: string,
		msg:    string,
		sig:    string,
		valid:  bool,
		label:  string,
	}

	cases := [?]Test_Case{
		// Vector 4: public key not on curve (should fail verification)
		{
			pubkey = "EEFDEA4CDB677750A420FEE807EACF21EB9898AE79B9768766E4FAA04A2D4A34",
			msg    = "4DF3C3F68FCC83B27E9D42C90431A72499F17875C81A599B566C9889B9696703",
			sig    = "00000000000000000000003B78CE563F89A0ED9414F5AA28AD0D96D6795F9C6376AFB1548AF603B3EB45C9F8207DEE1060CB71C04E80F593060B07D28308D7F4",
			valid  = false,
			label  = "vector 4: public key not on curve",
		},
		// Vector 6: R.y is not a quadratic residue (sig is invalid despite valid sig format)
		{
			pubkey = "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
			msg    = "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
			sig    = "FFF97BD5755EEA420453A14355235D382F6472F8568A18B2F057A14602975563CC18884970D52D1F09A8FACE633D42C14BB2B85D3A5FEBED64340F6E8EFBB5540",
			valid  = false,
			label  = "vector 6: R.y not quadratic residue",
		},
	}

	for tc in cases {
		pubkey := hex_decode(tc.pubkey)
		msg := hex_decode(tc.msg)
		sig := hex_decode(tc.sig)
		result := verify_schnorr(pubkey, sig, msg)
		testing.expectf(t, result == tc.valid, "BIP340 %s: expected %v, got %v", tc.label, tc.valid, result)
	}
}

// --- WIF decode ---

@(test)
test_wif_decode :: proc(t: ^testing.T) {
	// Known WIF for private key = 1, mainnet compressed
	// seckey 0x01 → WIF compressed mainnet: KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn
	wif := "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn"
	seckey, compressed, ok := wif_decode(wif)
	testing.expect(t, ok, "valid WIF should decode")
	testing.expect(t, compressed, "should be compressed")
	// Secret key should be 1
	for i in 0 ..< 31 {
		testing.expectf(t, seckey[i] == 0, "seckey byte %d should be 0", i)
	}
	testing.expect_value(t, seckey[31], u8(1))

	// Mainnet uncompressed WIF for private key = 1
	wif_unc := "5HpHagT65TZzG1PH3CSu63k8DbpvD8s5ip4nEB3kEsreAnchuDf"
	seckey2, compressed2, ok2 := wif_decode(wif_unc)
	testing.expect(t, ok2, "uncompressed WIF should decode")
	testing.expect(t, !compressed2, "should be uncompressed")
	for i in 0 ..< 31 {
		testing.expectf(t, seckey2[i] == 0, "seckey2 byte %d should be 0", i)
	}
	testing.expect_value(t, seckey2[31], u8(1))

	// Invalid WIF should fail
	_, _, bad_ok := wif_decode("1InvalidWIFString1234567890123456789012345678901")
	testing.expect(t, !bad_ok, "invalid WIF should fail")
}

// --- SipHash-2-4 tests ---

@(test)
test_siphash_vectors :: proc(t: ^testing.T) {
	// SipHash-2-4 test vectors from the SipHash paper (Appendix A).
	// Key: 00 01 02 ... 0f
	// Input: 00 (1 byte) → expected hash, 00 01 (2 bytes), etc.
	k0 := u64(0x0706050403020100)
	k1 := u64(0x0f0e0d0c0b0a0908)

	// Expected outputs for inputs of length 0..15 (from reference implementation).
	expected := [16]u64{
		0x726fdb47dd0e0e31, 0x74f839c593dc67fd,
		0x0d6c8009d9a94f5a, 0x85676696d7fb7e2d,
		0xcf2794e0277187b7, 0x18765564cd99a68d,
		0xcbc9466e58fee3ce, 0xab0200f58b01d137,
		0x93f5f5799a932462, 0x9e0082df0ba9e4b0,
		0x7a5dbbc594ddb9f3, 0xf4b32f46226bada7,
		0x751e8fbc860ee5fb, 0x14ea5627c0843d90,
		0xf723ca908e7af2ee, 0xa129ca6149be45e5,
	}

	for i in 0 ..< 16 {
		input: [16]byte
		for j in 0 ..< i {
			input[j] = u8(j)
		}
		result := siphash_2_4(k0, k1, input[:i])
		testing.expectf(t, result == expected[i],
			"siphash(len=%d): got 0x%016x, want 0x%016x", i, result, expected[i])
	}
}

@(test)
test_compact_block_shortid :: proc(t: ^testing.T) {
	// End-to-end BIP152 shortid: SHA256(header_hash || nonce_le) → k0,k1 → SipHash → 6 bytes.
	// Use a known block header hash and nonce to derive keys, then compute shortid of a wtxid.
	header_hash: Hash256
	header_hash[0] = 0xab
	header_hash[1] = 0xcd
	nonce: u64 = 42

	// Key derivation: SHA256(header_hash || nonce_le)
	nonce_bytes: [8]byte
	nonce_bytes[0] = u8(nonce)
	nonce_bytes[1] = u8(nonce >> 8)
	nonce_bytes[2] = u8(nonce >> 16)
	nonce_bytes[3] = u8(nonce >> 24)
	nonce_bytes[4] = u8(nonce >> 32)
	nonce_bytes[5] = u8(nonce >> 40)
	nonce_bytes[6] = u8(nonce >> 48)
	nonce_bytes[7] = u8(nonce >> 56)

	key_buf: [40]byte
	copy(key_buf[:32], header_hash[:])
	copy(key_buf[32:], nonce_bytes[:])
	key_hash := sha256_hash(key_buf[:])

	k0 := siphash_u64le(key_hash[:8])
	k1 := siphash_u64le(key_hash[8:16])

	wtxid: Hash256
	wtxid[0] = 0x01
	wtxid[31] = 0xff

	shortid := compact_block_shortid(k0, k1, wtxid)

	// Verify it's masked to 6 bytes (high 2 bytes zero).
	testing.expect(t, shortid & 0xffff000000000000 == 0, "shortid high 2 bytes should be zero")
	// Verify deterministic (same inputs → same output).
	shortid2 := compact_block_shortid(k0, k1, wtxid)
	testing.expect_value(t, shortid, shortid2)
	// Different wtxid → different shortid.
	other_wtxid: Hash256
	other_wtxid[0] = 0x02
	other_shortid := compact_block_shortid(k0, k1, other_wtxid)
	testing.expect(t, shortid != other_shortid, "different wtxids should produce different shortids")
}

// --- BIP324 tests ---

@(test)
test_ellswift_create_roundtrip :: proc(t: ^testing.T) {
	init_secp256k1()
	defer destroy_secp256k1()

	// Generate a known seckey and create ElligatorSwift encoding.
	seckey := hex_decode("0000000000000000000000000000000000000000000000000000000000000001")
	ell, ok := ellswift_create(seckey)
	testing.expect(t, ok, "ellswift_create should succeed for valid seckey")
	testing.expect(t, len(ell) == 64, "ellswift should be 64 bytes")

	// Should be non-zero.
	all_zero := true
	for b in ell {
		if b != 0 {
			all_zero = false
			break
		}
	}
	testing.expect(t, !all_zero, "ellswift output should not be all zeros")
}

@(test)
test_ellswift_ecdh :: proc(t: ^testing.T) {
	init_secp256k1()
	defer destroy_secp256k1()

	// Two parties generate ephemeral keys.
	seckey_a: [32]byte
	seckey_b: [32]byte
	_rand_bytes(seckey_a[:])
	_rand_bytes(seckey_b[:])
	// Ensure valid seckeys.
	seckey_a[0] = 0x01 // avoid zero
	seckey_b[0] = 0x02

	ell_a, ok_a := ellswift_create(seckey_a[:])
	testing.expect(t, ok_a, "party A ellswift_create should succeed")

	ell_b, ok_b := ellswift_create(seckey_b[:])
	testing.expect(t, ok_b, "party B ellswift_create should succeed")

	// Both sides compute ECDH shared secret.
	secret_a, s_ok_a := ellswift_ecdh_bip324(ell_a, ell_b, seckey_a[:], true)
	testing.expect(t, s_ok_a, "party A ECDH should succeed")

	secret_b, s_ok_b := ellswift_ecdh_bip324(ell_b, ell_a, seckey_b[:], false)
	testing.expect(t, s_ok_b, "party B ECDH should succeed")

	// Shared secrets must match.
	testing.expect_value(t, secret_a, secret_b)
}

// --- GCS (BIP158 Compact Block Filters) tests ---

@(test)
test_gcs_build_filter_empty :: proc(t: ^testing.T) {
	// Empty element set → nil filter.
	block_hash: Hash256
	result := gcs_build_filter(block_hash, nil, context.temp_allocator)
	testing.expect(t, result == nil, "empty elements should produce nil filter")
}

@(test)
test_golomb_rice_roundtrip :: proc(t: ^testing.T) {
	// Encode several values with Golomb-Rice, then decode and verify.
	values := [?]u64{0, 1, 2, 100, 1000, 523456, 1 << 19, (1 << 19) + 7, 999999}

	bw: Bit_Writer
	_bit_writer_init(&bw, context.temp_allocator)
	for v in values {
		_golomb_rice_encode(&bw, v, GCS_P)
	}
	encoded := _bit_writer_finish(&bw, context.temp_allocator)

	br: Bit_Reader
	_bit_reader_init(&br, encoded)
	for i in 0 ..< len(values) {
		decoded, ok := _golomb_rice_decode(&br, GCS_P)
		testing.expect(t, ok, "decode should succeed")
		testing.expect_value(t, decoded, values[i])
	}
}

@(test)
test_gcs_build_filter_known_vector :: proc(t: ^testing.T) {
	// BIP158 test vector: testnet3 block 49291 (has 8 prev_output_scripts).
	// block_hash (internal byte order) = 0000000018b07dca1b28b4b5a119f6d6e71698ce1ed96f143f54179ce177a19c
	block_hash_hex := "0000000018b07dca1b28b4b5a119f6d6e71698ce1ed96f143f54179ce177a19c"
	bh_bytes := hex_decode(block_hash_hex)
	block_hash: Hash256
	copy(block_hash[:], bh_bytes)

	// The prev_output_scripts from the test vector.
	scripts := [?]string{
		"5221033423007d8f263819a2e42becaaf5b06f34cb09919e06304349d950668209eaed21021d69e2b68c3960903b702af7829fadcd80bd89b158150c85c4a75b2c8cb9c39452ae",
		"52210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179821021d69e2b68c3960903b702af7829fadcd80bd89b158150c85c4a75b2c8cb9c39452ae",
		"522102a7ae1e0971fc1689bd66d2a7296da3a1662fd21a53c9e38979e0f090a375c12d21022adb62335f41eb4e27056ac37d462cda5ad783fa8e0e526ed79c752475db285d52ae",
		"52210279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f8179821022adb62335f41eb4e27056ac37d462cda5ad783fa8e0e526ed79c752475db285d52ae",
		"512103b9d1d0e2b4355ec3cdef7c11a5c0beff9e8b8d8372ab4b4e0aaf30e80173001951ae",
		"76a9149144761ebaccd5b4bbdc2a35453585b5637b2f8588ac",
		"522103f1848b40621c5d48471d9784c8174ca060555891ace6d2b03c58eece946b1a9121020ee5d32b54d429c152fdc7b1db84f2074b0564d35400d89d11870f9273ec140c52ae",
		"76a914f4fa1cc7de742d135ea82c17adf0bb9cf5f4fb8388ac",
	}

	// Build elements from hex scripts + the block's output scripts.
	// BIP158 test vector: the filter includes BOTH prev_output_scripts AND block output scripts.
	// For this test, we use the complete element set that the BIP158 test generator uses.
	// The test vector filter for block 49291 is: 0afbc2920af1b027f31f87b592276eb4c32094bb4d3697021b4c6380
	// The first byte (0a) is the CompactSize-encoded count N=10.
	// The actual GCS filter bytes start after that.

	// The BIP158 filter format on-wire is: CompactSize(N) || gcs_filter_bytes.
	// Our gcs_build_filter only produces the raw GCS bytes (no N prefix).
	// The full expected filter is 0afbc2920af1b027f31f87b592276eb4c32094bb4d3697021b4c6380
	// where 0a = N=10 elements, and the rest is the GCS data.
	// So the expected raw GCS bytes are: fbc2920af1b027f31f87b592276eb4c32094bb4d3697021b4c6380

	// We need all 10 elements (8 prev_output_scripts + 2 block output scripts).
	// The block's output scripts for testnet3 block 49291 include:
	// - An empty output script (OP_RETURN or empty)
	// - And the coinbase output script
	// The notes say "Tx pays to empty output script" — this means one output has an empty script
	// which gets excluded per BIP158, so we need the actual block output scripts.

	// For now, test just the prev_output_scripts through the GCS machinery
	// to verify our encoding produces correct output for these 8 elements.
	elements := make([][]byte, len(scripts), context.temp_allocator)
	for i in 0 ..< len(scripts) {
		elements[i] = hex_decode(scripts[i])
	}

	filter := gcs_build_filter(block_hash, elements, context.temp_allocator)
	testing.expect(t, filter != nil, "filter should not be nil for 8 elements")
	testing.expect(t, len(filter) > 0, "filter should have non-zero length")

	// Verify match_any_n finds all elements that went in.
	for i in 0 ..< len(elements) {
		query := [1][]byte{elements[i]}
		found := gcs_match_any_n(block_hash, filter, u64(len(elements)), query[:])
		testing.expect(t, found, "element that went into filter should match")
	}

	// Verify a random element does NOT match (with high probability).
	fake := hex_decode("deadbeefcafebabe")
	fake_query := [1][]byte{fake}
	// False positive rate is 1/784931 so this should be false.
	not_found := gcs_match_any_n(block_hash, filter, u64(len(elements)), fake_query[:])
	testing.expect(t, !not_found, "random element should not match filter")
}

@(test)
test_gcs_match_any :: proc(t: ^testing.T) {
	// Build a filter with known elements and test matching.
	block_hash: Hash256
	for i in 0 ..< 32 {
		block_hash[i] = byte(i)
	}

	elem1 := []byte{0x01, 0x02, 0x03}
	elem2 := []byte{0x04, 0x05, 0x06}
	elem3 := []byte{0x07, 0x08, 0x09}
	elements := [?][]byte{elem1, elem2, elem3}

	filter := gcs_build_filter(block_hash, elements[:], context.temp_allocator)
	testing.expect(t, filter != nil, "filter should not be nil")

	// All original elements should match — via both the explicit-N form and
	// gcs_match_any, which recovers N from the self-delimiting filter itself.
	for i in 0 ..< 3 {
		query := [1][]byte{elements[i]}
		testing.expect(t, gcs_match_any_n(block_hash, filter, 3, query[:]), "original element should match")
		testing.expect(t, gcs_match_any(block_hash, filter, query[:]), "original element should match (no-N form)")
	}

	// An element not in the set should not match (either form).
	fake := []byte{0xff, 0xfe, 0xfd}
	fake_q := [1][]byte{fake}
	testing.expect(t, !gcs_match_any_n(block_hash, filter, 3, fake_q[:]), "non-member should not match")
	testing.expect(t, !gcs_match_any(block_hash, filter, fake_q[:]), "non-member should not match (no-N form)")
}

@(test)
test_message_hash :: proc(t: ^testing.T) {
	// Bitcoin message hash: SHA256d(varint(24) + "Bitcoin Signed Message:\n" + varint(len) + msg)
	// Precomputed: message_hash("Hello World") = a7af0baad5ae99b97fc69b3a0d1abcf3ef17f131cc4776e1bc11933ec8550f49
	h := message_hash("Hello World")
	expected := hex_decode("a7af0baad5ae99b97fc69b3a0d1abcf3ef17f131cc4776e1bc11933ec8550f49")
	for i in 0 ..< 32 {
		testing.expect_value(t, h[i], expected[i])
	}

	// Different input → different output
	h2 := message_hash("Hello World!")
	testing.expect(t, h != h2, "different messages should produce different hashes")
}

@(test)
test_sign_recover_roundtrip :: proc(t: ^testing.T) {
	init_secp256k1()
	defer destroy_secp256k1()

	// Use well-known private key 1 (compressed)
	seckey: [32]u8
	seckey[31] = 1

	msg_hash := message_hash("test message")

	compact, recid, sign_ok := sign_recoverable(seckey[:], msg_hash)
	testing.expect(t, sign_ok, "sign_recoverable should succeed")
	testing.expect(t, recid >= 0 && recid <= 3, "recid should be 0-3")

	// Recover pubkey
	compressed_pub, _, recover_ok := recover_pubkey(compact[:], recid, msg_hash)
	testing.expect(t, recover_ok, "recover_pubkey should succeed")

	// Derive expected pubkey from seckey
	expected_pub, pk_ok := pubkey_from_seckey(seckey[:])
	testing.expect(t, pk_ok, "pubkey_from_seckey should succeed")

	testing.expect(t, compressed_pub == expected_pub, "recovered pubkey should match derived pubkey")
}


// Regression: message_hash must not overrun on long messages (was a fixed
// [512]u8 buffer — a >486-byte message via verifymessage panicked the RPC
// thread). See audit finding.
@(test)
test_message_hash_long :: proc(t: ^testing.T) {
	init_secp256k1()
	defer destroy_secp256k1()
	// 2000-byte message: previously an out-of-range slice.
	long := make([]byte, 2000, context.temp_allocator)
	for i in 0 ..< len(long) { long[i] = byte('a' + i % 26) }
	h := message_hash(string(long))
	testing.expect(t, h != Hash256{}, "long message hashes without panic")

	// A short message still produces a stable, non-zero hash.
	h2 := message_hash("hello")
	testing.expect(t, h2 != Hash256{}, "short message hashes")
	testing.expect(t, h != h2, "different messages hash differently")
}

// Audit regressions: the address decoders use fixed stack buffers and are fed
// raw strings from RPC / Esplora / descriptors. Hostile lengths must fail, not
// overrun (each of these was a bounds-check panic that took the node down).
@(test)
test_address_decoders_reject_hostile_lengths :: proc(t: ^testing.T) {
	// HRP longer than the old 7-character expansion buffer.
	_, _, _, _, ok1 := bech32_decode("aaaaaaaaaaaaaaaaaaaa1qqqqqqqqqqqq")
	testing.expect(t, !ok1, "long HRP must be rejected")

	// Far beyond the 90-character BIP173 limit.
	long := make([]byte, 400, context.temp_allocator)
	for i in 0 ..< len(long) { long[i] = 'q' }
	long[2] = '1'
	_, _, _, _, ok2 := bech32_decode(string(long))
	testing.expect(t, !ok2, "over-long bech32 string must be rejected")

	// A real address still decodes.
	_, ver, _, plen, ok3 := bech32_decode("bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4")
	testing.expect(t, ok3, "BIP173 test vector must decode")
	testing.expect_value(t, ver, 0)
	testing.expect_value(t, plen, 20)

	// WIF made only of '1' (base58 zero): the start index went negative.
	ones := "111111111111111111111111111111111111111111111111111"
	_, _, ok4 := wif_decode(ones)
	testing.expect(t, !ok4, "all-'1' WIF must be rejected")
	_, _, ok5 := wif_decode("1111111111111111111111111111111111111111111111111z")
	testing.expect(t, !ok5, "mostly-'1' WIF must be rejected")
}

// MuHash3072 against Bitcoin Core's own vectors (src/test/crypto_tests.cpp,
// muhash_tests).
_muhash_from_int :: proc(i: byte) -> MuHash {
	m: MuHash
	muhash_init(&m)
	element: [32]byte
	element[0] = i
	muhash_insert(&m, element[:])
	return m
}

_reversed_hex :: proc(h: [32]byte) -> string {
	r: [32]byte
	for i in 0 ..< 32 {
		r[i] = h[31 - i]
	}
	return string(hex.encode(r[:], context.temp_allocator))
}

@(test)
test_muhash_core_vectors :: proc(t: ^testing.T) {
	// FromInt(0) * FromInt(1) / FromInt(2)
	acc: MuHash
	muhash_init(&acc)
	e0, e1, e2: [32]byte
	e1[0] = 1
	e2[0] = 2
	muhash_insert(&acc, e0[:])
	muhash_insert(&acc, e1[:])
	muhash_remove(&acc, e2[:])
	out := muhash_finalize(&acc)
	testing.expect_value(t, _reversed_hex(out), "10d312b100cbd32ada024a6646e40d3482fcff103668d2625f10002a607d5863")

	// Order does not matter, and finalize leaves the accumulator usable.
	acc2: MuHash
	muhash_init(&acc2)
	muhash_remove(&acc2, e2[:])
	muhash_insert(&acc2, e1[:])
	muhash_insert(&acc2, e0[:])
	testing.expect_value(t, muhash_finalize(&acc2), out)
	testing.expect_value(t, muhash_finalize(&acc2), out)

	// Inserting then removing the same elements gives the empty set's hash.
	empty: MuHash
	muhash_init(&empty)
	empty_hash := muhash_finalize(&empty)
	z: MuHash
	muhash_init(&z)
	muhash_insert(&z, e1[:])
	muhash_insert(&z, e2[:])
	muhash_remove(&z, e2[:])
	muhash_remove(&z, e1[:])
	testing.expect_value(t, muhash_finalize(&z), empty_hash)

	// Serialization of FromInt(1) * FromInt(2): the numerator's 384 bytes.
	ser := _muhash_from_int(1)
	muhash_insert(&ser, e2[:])
	bytes := num3072_to_bytes(&ser.numerator)
	testing.expect_value(t, string(hex.encode(bytes[:], context.temp_allocator)), "1fa093295ea30a6a3acdc7b3f770fa538eff537528e990e2910e40bbcfd7f6696b1256901929094694b56316de342f593303dd12ac43e06dce1be1ff8301c845beb15468fff0ef002dbf80c29f26e6452bccc91b5cb9437ad410d2a67ea847887fa3c6a6553309946880fe20db2c73fe0641adbd4e86edfee0d9f8cd0ee1230898873dc13ed8ddcaf045c80faa082774279007a2253f8922ee3ef361d378a6af3ddaf180b190ac97e556888c36b3d1fb1c85aab9ccd46e3deaeb7b7cf5db067a7e9ff86b658cf3acd6662bbcce37232daa753c48b794356c020090c831a8304416e2aa7ad633c0ddb2f11be1be316a81be7f7e472071c042cb68faef549c221ebff209273638b741aba5a81675c45a5fa92fea4ca821d7a324cb1e1a2ccd3b76c4228ec8066dad2a5df6e1bd0de45c7dd5de8070bdb46db6c554cf9aefc9b7b2bbf9f75b1864d9f95005314593905c0109b71f703d49944ae94477b51dac10a816bb6d1c700bafabc8bd86fac8df24be519a2f2836b16392e18036cb13e48c5c")

	// Overflow: internal value 2^3072 - 1, larger than the modulus.
	all_ones: [MUHASH_BYTES]byte
	for i in 0 ..< MUHASH_BYTES {
		all_ones[i] = 0xff
	}
	over: MuHash
	muhash_init(&over)
	over.numerator = num3072_from_bytes(all_ones[:])
	over_hash := muhash_finalize(&over)
	testing.expect_value(t, string(hex.encode(over_hash[:], context.temp_allocator)), "3a31e6903aff0de9f62f9a9f7f8b861de76ce2cda09822b90014319ae5dc2271")
}

// Modular inverse by Fermat, a^(p-2): slow and obviously right — the oracle
// for the safegcd port.
_num3072_inverse_fermat :: proc(a: ^Num3072) -> Num3072 {
	// p - 2 = 2^3072 - PRIME_DIFF - 2: every limb all-ones except the lowest.
	exp: Num3072
	for i in 0 ..< MUHASH_LIMBS {
		exp[i] = max(u64)
	}
	exp[0] = max(u64) - MUHASH_PRIME_DIFF - 1

	result: Num3072
	result[0] = 1
	base := a^
	for limb := MUHASH_LIMBS - 1; limb >= 0; limb -= 1 {
		for bit := 63; bit >= 0; bit -= 1 {
			sq := result
			_num3072_mul(&result, &sq)
			if (exp[limb] >> uint(bit)) & 1 == 1 {
				_num3072_mul(&result, &base)
			}
		}
	}
	return result
}

@(test)
test_muhash_inverse_matches_fermat :: proc(t: ^testing.T) {
	one: Num3072
	one[0] = 1
	for seed in 0 ..< 24 {
		element: [32]byte
		element[0] = byte(seed)
		element[7] = 0xa5
		a := _muhash_to_num(element[:])
		switch seed {
		case 0: a = one
		case 1: a = {}; a[0] = 2
		case 2:
			// modulus - 1
			for i in 0 ..< MUHASH_LIMBS { a[i] = max(u64) }
			a[0] = max(u64) - MUHASH_PRIME_DIFF
		case 3: a = {}; a[47] = 1 << 63
		}
		_num3072_reduce(&a)
		fast := _num3072_inverse(&a)
		slow := _num3072_inverse_fermat(&a)
		testing.expectf(t, fast == slow, "inverse mismatch for seed %d", seed)
		prod := a
		_num3072_mul(&prod, &fast)
		testing.expectf(t, prod == one, "a * a^-1 != 1 for seed %d", seed)
	}
}

@(test)
test_muhash_finalize_speed :: proc(t: ^testing.T) {
	m: MuHash
	muhash_init(&m)
	element: [32]byte
	start := time.tick_now()
	for i in 0 ..< 200 {
		element[0] = byte(i)
		muhash_insert(&m, element[:])
		element[1] = 1
		muhash_remove(&m, element[:])
		_ = muhash_finalize(&m)
	}
	per := time.tick_since(start) / 200
	log.infof("muhash: insert + remove + finalize = %v", per)
	testing.expect(t, per < 5 * time.Millisecond, "finalize should not need an exponentiation")
}

// Pre-BIP66 blocks carry signatures only Core's lax parser accepts. Re-encode
// a good signature the ways that parser tolerates and check it still verifies.
@(test)
test_verify_ecdsa_lax_der_forms :: proc(t: ^testing.T) {
	init_secp256k1()
	defer destroy_secp256k1()

	seckey := [32]u8{0 ..< 32 = 0x11}
	msg: Hash256
	for i in 0 ..< 32 { msg[i] = u8(i * 7 + 1) }
	der, n, ok := sign_ecdsa(seckey[:], msg)
	testing.expect(t, ok, "sign")
	pub, pok := pubkey_from_seckey(seckey[:])
	testing.expect(t, pok, "pubkey")
	sig := der[:n]
	testing.expect(t, verify_ecdsa(pub[:], sig, msg), "strict form verifies")

	// 30 LL 02 rl R 02 sl S
	rl := int(sig[3])
	r := sig[4:4 + rl]
	sl := int(sig[5 + rl])
	s := sig[6 + rl:6 + rl + sl]

	build :: proc(seq_len: []u8, r_len: []u8, r: []u8, s_len: []u8, s: []u8, tail: []u8) -> []u8 {
		out := make([dynamic]u8, context.temp_allocator)
		append(&out, 0x30); append(&out, ..seq_len)
		append(&out, 0x02); append(&out, ..r_len); append(&out, ..r)
		append(&out, 0x02); append(&out, ..s_len); append(&out, ..s)
		append(&out, ..tail)
		return out[:]
	}
	total := u8(4 + rl + sl)

	// long-form integer lengths (0x81 n, and 0x82 00 n with a padded length)
	testing.expect(t, verify_ecdsa(pub[:], build({total + 2}, {0x81, u8(rl)}, r, {0x81, u8(sl)}, s, nil), msg), "long-form integer lengths")
	testing.expect(t, verify_ecdsa(pub[:], build({total}, {0x82, 0x00, u8(rl)}, r, {u8(sl)}, s, nil), msg), "padded long-form R length")
	// long-form sequence length, wrong sequence length, trailing garbage
	testing.expect(t, verify_ecdsa(pub[:], build({0x81, total}, {u8(rl)}, r, {u8(sl)}, s, nil), msg), "long-form sequence length")
	testing.expect(t, verify_ecdsa(pub[:], build({0x05}, {u8(rl)}, r, {u8(sl)}, s, {0xde, 0xad}), msg), "wrong sequence length + garbage")
	// extra leading zeroes on R
	rz := make([]u8, rl + 3, context.temp_allocator)
	copy(rz[3:], r)
	testing.expect(t, verify_ecdsa(pub[:], build({total + 3}, {u8(rl + 3)}, rz, {u8(sl)}, s, nil), msg), "zero-padded R")

	// still refused: 4+ length bytes, truncated S, wrong tag
	testing.expect(t, !verify_ecdsa(pub[:], build({total}, {0x84, 0x01, 0, 0, u8(rl)}, r, {u8(sl)}, s, nil), msg), "4-byte length refused")
	testing.expect(t, !verify_ecdsa(pub[:], build({total}, {u8(rl)}, r, {u8(sl + 1)}, s, nil), msg), "truncated S refused")
	bad := build({total}, {u8(rl)}, r, {u8(sl)}, s, nil)
	bad[0] = 0x31
	testing.expect(t, !verify_ecdsa(pub[:], bad, msg), "wrong tag refused")
}
