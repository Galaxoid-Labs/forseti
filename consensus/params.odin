package consensus

import "../wire"

Chain_Params :: struct {
	name:                      string,
	network_magic:             u32,
	genesis_hash:              [32]byte, // natural byte order (internal)
	pow_limit:                 [32]byte, // big-endian 256-bit target
	pow_limit_bits:            u32,
	pow_no_retargeting:        bool,
	allow_min_difficulty:      bool,  // Testnet 20-minute min-difficulty rule
	enforce_bip94:             bool,  // Testnet4: don't allow min-difficulty at retarget boundaries
	target_timespan:           u32, // seconds
	target_spacing:            u32, // seconds
	retarget_interval:         int,
	subsidy_halving_interval:  int,
	// BIP activation heights
	p2sh_height:               int,  // BIP16
	bip34_height:              int,
	bip65_height:              int,
	bip66_height:              int,
	csv_height:                int,
	segwit_height:             int,
	taproot_height:            int,
	// BIP325 signet challenge script
	signet_challenge:          [128]byte,
	signet_challenge_len:      int,
	// Assumevalid: skip script verification below this height
	assumevalid_height:        int,
	// Bitcoin Core's nMinimumChainWork (big-endian u256; zero = no minimum):
	// blocks are not downloaded until the best header chain carries at least
	// this much work, so a peer cannot make a fresh node spend days
	// validating a long low-work chain. `--minimumchainwork` overrides.
	minimum_chain_work:        [32]byte,
	// Sync progress estimation (Bitcoin Core's chainTxData): cumulative tx
	// count at a known recent time plus the network's recent tx rate, used to
	// extrapolate total chain txs so progress/ETA are measured in
	// transactions (block counts wildly misestimate work).
	assumed_chain_tx:          i64,
	assumed_chain_tx_time:     i64,
	assumed_tx_rate:           f64,
	// Address encoding prefixes
	p2pkh_prefix:              u8,
	p2sh_prefix:               u8,
	bech32_hrp:                string,
	// Hardcoded genesis block header
	genesis_header:            wire.Block_Header,

	// --- eCash (ECX) hard fork. All zero/false on every Bitcoin network. ---
	// Height at which the chain leaves Bitcoin's rules. The block at this
	// height must carry exactly ecash_fork_bits (a one-time difficulty reset);
	// from here the legacy retarget runs every 288 blocks, damped.
	ecash_height:              int,
	ecash_fork_bits:           u32,
	// First block whose difficulty comes from per-block ASERT (aserti3-2d).
	ecash_asert_height:        int,
	// Coinbases created at or after this height need ECASH_COINBASE_MATURITY
	// confirmations; earlier ones keep 100, so nothing spendable is re-locked.
	ecash_maturity_height:     int,
	// Height-independent eCash rules: replay-protection locktime,
	// OP_DRIVECHAIN (0xb7), and the repurpose transaction set.
	ecash_rules:               bool,
}

ECASH_RETARGET_INTERVAL  :: 288
ECASH_COINBASE_MATURITY  :: 4032 // 4 weeks of 10-minute blocks
// A transaction with exactly this nLockTime is always final on eCash and can
// never be mined on Bitcoin (there it is a block height 499,999,998 in the
// future) — opt-in replay protection.
ECASH_REPLAY_LOCKTIME    :: u32(500_000_000 - 2)

// Retarget period at `height` (also what timestamp rules key on).
retarget_interval_at :: proc "contextless" (params: ^Chain_Params, height: int) -> int {
	if params.ecash_height > 0 && height >= params.ecash_height {
		return ECASH_RETARGET_INTERVAL
	}
	return params.retarget_interval
}

asert_active :: proc "contextless" (params: ^Chain_Params, height: int) -> bool {
	return params.ecash_asert_height > 0 && height >= params.ecash_asert_height
}

// Confirmations a coinbase created at `coinbase_height` needs before it can be spent.
coinbase_maturity :: proc "contextless" (params: ^Chain_Params, coinbase_height: int) -> int {
	if params.ecash_maturity_height > 0 && coinbase_height >= params.ecash_maturity_height {
		return ECASH_COINBASE_MATURITY
	}
	return COINBASE_MATURITY
}

ECASH_PARAMS: Chain_Params

MAINNET_PARAMS: Chain_Params
TESTNET3_PARAMS: Chain_Params
TESTNET4_PARAMS: Chain_Params
SIGNET_PARAMS: Chain_Params
REGTEST_PARAMS: Chain_Params

@(init)
_init_params :: proc "contextless" () {
	MAINNET_PARAMS = Chain_Params {
		name                     = "mainnet",
		network_magic            = wire.MAINNET_MAGIC,
		pow_limit_bits           = 0x1d00ffff,
		pow_no_retargeting       = false,
		target_timespan          = 14 * 24 * 60 * 60, // 2 weeks
		target_spacing           = 10 * 60,            // 10 minutes
		retarget_interval        = 2016,
		subsidy_halving_interval = 210_000,
		p2sh_height              = 173_805,
		bip34_height             = 227_931,
		bip65_height             = 388_381,
		bip66_height             = 363_725,
		csv_height               = 419_328,
		segwit_height            = 481_824,
		taproot_height           = 709_632,
		p2pkh_prefix             = 0x00,
		p2sh_prefix              = 0x05,
		bech32_hrp               = "bc",
	}
	// Assumevalid: skip script verification below this height. Matches Bitcoin
	// Core's defaultAssumeValid (kernel/chainparams.cpp, v30.x): block 938,343
	// = 00000000000000000000ccebd6d74d9194d8dcdc1d177c478e094bfad51ba5ac.
	MAINNET_PARAMS.assumevalid_height = 938_343
	MAINNET_PARAMS.minimum_chain_work = u256_from_hex("dee8e2a309ad8a9820433c68") // Core v30 kernel/chainparams.cpp
	// Anchor from our own validated chain at block 956,927 (2026-07-06).
	MAINNET_PARAMS.assumed_chain_tx = 1_391_821_549
	MAINNET_PARAMS.assumed_chain_tx_time = 1_783_348_198
	MAINNET_PARAMS.assumed_tx_rate = 7.8

	// mainnet pow_limit: 00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff
	for i in 4 ..< 32 {
		MAINNET_PARAMS.pow_limit[i] = 0xff
	}
	// mainnet genesis hash (internal byte order, reversed from display)
	// Display: 000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f
	MAINNET_PARAMS.genesis_hash = {
		0x6f, 0xe2, 0x8c, 0x0a, 0xb6, 0xf1, 0xb3, 0x72,
		0xc1, 0xa6, 0xa2, 0x46, 0xae, 0x63, 0xf7, 0x4f,
		0x93, 0x1e, 0x83, 0x65, 0xe1, 0x5a, 0x08, 0x9c,
		0x68, 0xd6, 0x19, 0x00, 0x00, 0x00, 0x00, 0x00,
	}

	TESTNET3_PARAMS = Chain_Params {
		name                     = "testnet3",
		network_magic            = wire.TESTNET3_MAGIC,
		pow_limit_bits           = 0x1d00ffff,
		pow_no_retargeting       = false,
		allow_min_difficulty     = true,
		target_timespan          = 14 * 24 * 60 * 60,
		target_spacing           = 10 * 60,
		retarget_interval        = 2016,
		subsidy_halving_interval = 210_000,
		p2sh_height              = 514,
		bip34_height             = 21_111,
		bip65_height             = 581_885,
		bip66_height             = 330_776,
		csv_height               = 770_112,
		segwit_height            = 834_624,
		taproot_height           = 2_032_291,
		p2pkh_prefix             = 0x6F,
		p2sh_prefix              = 0xC4,
		bech32_hrp               = "tb",
	}
	TESTNET3_PARAMS.pow_limit = MAINNET_PARAMS.pow_limit
	// Bitcoin Core defaultAssumeValid (v30.x): block 4,842,348
	// = 000000007a61e4230b28ac5cb6b5e5a0130de37ac1faf2f8987d2fa6505b67f4.
	TESTNET3_PARAMS.assumevalid_height = 4_842_348
	TESTNET3_PARAMS.minimum_chain_work = u256_from_hex("16dd270dd94fac1d7632")
	// Core v30 chainTxData (getchaintxstats 4096 at …d45dee34).
	TESTNET3_PARAMS.assumed_chain_tx = 508_468_699
	TESTNET3_PARAMS.assumed_chain_tx_time = 1_751_816_758
	TESTNET3_PARAMS.assumed_tx_rate = 7.172978845985714

	TESTNET4_PARAMS = Chain_Params {
		name                     = "testnet4",
		network_magic            = wire.TESTNET4_MAGIC,
		pow_limit_bits           = 0x1d00ffff,
		pow_no_retargeting       = false,
		allow_min_difficulty     = true,
		enforce_bip94            = true,
		target_timespan          = 14 * 24 * 60 * 60,
		target_spacing           = 10 * 60,
		retarget_interval        = 2016,
		subsidy_halving_interval = 210_000,
		p2sh_height              = 1,
		bip34_height             = 1,
		bip65_height             = 1,
		bip66_height             = 1,
		csv_height               = 1,
		segwit_height            = 1,
		taproot_height           = 1,
		p2pkh_prefix             = 0x6F,
		p2sh_prefix              = 0xC4,
		bech32_hrp               = "tb",
	}
	TESTNET4_PARAMS.pow_limit = MAINNET_PARAMS.pow_limit
	// Bitcoin Core defaultAssumeValid (v30.x): block 123,613
	// = 0000000002368b1e4ee27e2e85676ae6f9f9e69579b29093e9a82c170bf7cf8a.
	TESTNET4_PARAMS.assumevalid_height = 123_613
	TESTNET4_PARAMS.minimum_chain_work = u256_from_hex("034a4690fe592dc49c7c")
	// Core v30 chainTxData (getchaintxstats 4096 at …ac839d9b).
	TESTNET4_PARAMS.assumed_chain_tx = 11_414_302
	TESTNET4_PARAMS.assumed_chain_tx_time = 1_752_470_331
	TESTNET4_PARAMS.assumed_tx_rate = 0.2842619757327476

	SIGNET_PARAMS = Chain_Params {
		name                     = "signet",
		network_magic            = wire.SIGNET_MAGIC,
		pow_limit_bits           = 0x1e0377ae,
		pow_no_retargeting       = false,
		target_timespan          = 14 * 24 * 60 * 60,
		target_spacing           = 10 * 60,
		retarget_interval        = 2016,
		subsidy_halving_interval = 210_000,
		p2sh_height              = 1,
		bip34_height             = 1,
		bip65_height             = 1,
		bip66_height             = 1,
		csv_height               = 1,
		segwit_height            = 1,
		taproot_height           = 1,
		p2pkh_prefix             = 0x6F,
		p2sh_prefix              = 0xC4,
		bech32_hrp               = "tb",
	}
	// signet pow_limit: 00000377ae000000000000000000000000000000000000000000000000000000
	SIGNET_PARAMS.pow_limit[2] = 0x03
	SIGNET_PARAMS.pow_limit[3] = 0x77
	SIGNET_PARAMS.pow_limit[4] = 0xae

	// signet genesis hash (internal byte order, reversed from display)
	// Display: 00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6
	SIGNET_PARAMS.genesis_hash = {
		0xf6, 0x1e, 0xee, 0x3b, 0x63, 0xa3, 0x80, 0xa4,
		0x77, 0xa0, 0x63, 0xaf, 0x32, 0xb2, 0xbb, 0xc9,
		0x7c, 0x9f, 0xf9, 0xf0, 0x1f, 0x2c, 0x42, 0x25,
		0xe9, 0x73, 0x98, 0x81, 0x08, 0x00, 0x00, 0x00,
	}

	// Default signet challenge: OP_1 PUSH33 <key1> PUSH33 <key2> OP_2 OP_CHECKMULTISIG (71 bytes)
	// key1: 03ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430
	// key2: 0359ef5021964fe22d6f8e05b2463c9540ce96883fe3b278760f048f5189f2e6c4
	SIGNET_PARAMS.signet_challenge_len = 71
	SIGNET_PARAMS.signet_challenge[0] = 0x51 // OP_1
	SIGNET_PARAMS.signet_challenge[1] = 0x21 // PUSH33
	// key1: 03ad5e0edad18cb1f0fc0d28a3d4f1f3e445640337489abb10404f2d1e086be430
	SIGNET_PARAMS.signet_challenge[2]  = 0x03
	SIGNET_PARAMS.signet_challenge[3]  = 0xad
	SIGNET_PARAMS.signet_challenge[4]  = 0x5e
	SIGNET_PARAMS.signet_challenge[5]  = 0x0e
	SIGNET_PARAMS.signet_challenge[6]  = 0xda
	SIGNET_PARAMS.signet_challenge[7]  = 0xd1
	SIGNET_PARAMS.signet_challenge[8]  = 0x8c
	SIGNET_PARAMS.signet_challenge[9]  = 0xb1
	SIGNET_PARAMS.signet_challenge[10] = 0xf0
	SIGNET_PARAMS.signet_challenge[11] = 0xfc
	SIGNET_PARAMS.signet_challenge[12] = 0x0d
	SIGNET_PARAMS.signet_challenge[13] = 0x28
	SIGNET_PARAMS.signet_challenge[14] = 0xa3
	SIGNET_PARAMS.signet_challenge[15] = 0xd4
	SIGNET_PARAMS.signet_challenge[16] = 0xf1
	SIGNET_PARAMS.signet_challenge[17] = 0xf3
	SIGNET_PARAMS.signet_challenge[18] = 0xe4
	SIGNET_PARAMS.signet_challenge[19] = 0x45
	SIGNET_PARAMS.signet_challenge[20] = 0x64
	SIGNET_PARAMS.signet_challenge[21] = 0x03
	SIGNET_PARAMS.signet_challenge[22] = 0x37
	SIGNET_PARAMS.signet_challenge[23] = 0x48
	SIGNET_PARAMS.signet_challenge[24] = 0x9a
	SIGNET_PARAMS.signet_challenge[25] = 0xbb
	SIGNET_PARAMS.signet_challenge[26] = 0x10
	SIGNET_PARAMS.signet_challenge[27] = 0x40
	SIGNET_PARAMS.signet_challenge[28] = 0x4f
	SIGNET_PARAMS.signet_challenge[29] = 0x2d
	SIGNET_PARAMS.signet_challenge[30] = 0x1e
	SIGNET_PARAMS.signet_challenge[31] = 0x08
	SIGNET_PARAMS.signet_challenge[32] = 0x6b
	SIGNET_PARAMS.signet_challenge[33] = 0xe4
	SIGNET_PARAMS.signet_challenge[34] = 0x30
	SIGNET_PARAMS.signet_challenge[35] = 0x21 // PUSH33
	// key2
	SIGNET_PARAMS.signet_challenge[36] = 0x03
	SIGNET_PARAMS.signet_challenge[37] = 0x59
	SIGNET_PARAMS.signet_challenge[38] = 0xef
	SIGNET_PARAMS.signet_challenge[39] = 0x50
	SIGNET_PARAMS.signet_challenge[40] = 0x21
	SIGNET_PARAMS.signet_challenge[41] = 0x96
	SIGNET_PARAMS.signet_challenge[42] = 0x4f
	SIGNET_PARAMS.signet_challenge[43] = 0xe2
	SIGNET_PARAMS.signet_challenge[44] = 0x2d
	SIGNET_PARAMS.signet_challenge[45] = 0x6f
	SIGNET_PARAMS.signet_challenge[46] = 0x8e
	SIGNET_PARAMS.signet_challenge[47] = 0x05
	SIGNET_PARAMS.signet_challenge[48] = 0xb2
	SIGNET_PARAMS.signet_challenge[49] = 0x46
	SIGNET_PARAMS.signet_challenge[50] = 0x3c
	SIGNET_PARAMS.signet_challenge[51] = 0x95
	SIGNET_PARAMS.signet_challenge[52] = 0x40
	SIGNET_PARAMS.signet_challenge[53] = 0xce
	SIGNET_PARAMS.signet_challenge[54] = 0x96
	SIGNET_PARAMS.signet_challenge[55] = 0x88
	SIGNET_PARAMS.signet_challenge[56] = 0x3f
	SIGNET_PARAMS.signet_challenge[57] = 0xe3
	SIGNET_PARAMS.signet_challenge[58] = 0xb2
	SIGNET_PARAMS.signet_challenge[59] = 0x78
	SIGNET_PARAMS.signet_challenge[60] = 0x76
	SIGNET_PARAMS.signet_challenge[61] = 0x0f
	SIGNET_PARAMS.signet_challenge[62] = 0x04
	SIGNET_PARAMS.signet_challenge[63] = 0x8f
	SIGNET_PARAMS.signet_challenge[64] = 0x51
	SIGNET_PARAMS.signet_challenge[65] = 0x89
	SIGNET_PARAMS.signet_challenge[66] = 0xf2
	SIGNET_PARAMS.signet_challenge[67] = 0xe6
	SIGNET_PARAMS.signet_challenge[68] = 0xc4
	SIGNET_PARAMS.signet_challenge[69] = 0x52 // OP_2
	SIGNET_PARAMS.signet_challenge[70] = 0xae // OP_CHECKMULTISIG

	// Assumevalid: skip script verification below this height
	// Bitcoin Core defaultAssumeValid for the default signet challenge (v30.x):
	// block 293,175 = 00000008414aab61092ef93f1aacc54cf9e9f16af29ddad493b908a01ff5c329.
	SIGNET_PARAMS.assumevalid_height = 293_175
	SIGNET_PARAMS.minimum_chain_work = u256_from_hex("067d328e681a") // default signet only; custom signets have none
	// Core v30 chainTxData (getchaintxstats 4096 at …f56368aef). Custom
	// signets have none (consensus/signet.odin clears it).
	SIGNET_PARAMS.assumed_chain_tx = 26_185_472
	SIGNET_PARAMS.assumed_chain_tx_time = 1_756_723_017
	SIGNET_PARAMS.assumed_tx_rate = 0.7452721495389969

	REGTEST_PARAMS = Chain_Params {
		name                     = "regtest",
		network_magic            = wire.REGTEST_MAGIC,
		pow_limit_bits           = 0x207fffff,
		pow_no_retargeting       = true,
		target_timespan          = 14 * 24 * 60 * 60,
		target_spacing           = 10 * 60,
		retarget_interval        = 2016,
		subsidy_halving_interval = 150,
		p2sh_height              = 0,
		// Core's regtest values (1 = "always active": the genesis block is
		// never validated, so nothing changes; getdeploymentinfo reports them).
		bip34_height             = 1,
		bip65_height             = 1,
		bip66_height             = 1,
		csv_height               = 1,
		segwit_height            = 0,
		taproot_height           = 0,
		p2pkh_prefix             = 0x6F,
		p2sh_prefix              = 0xC4,
		bech32_hrp               = "bcrt",
	}
	REGTEST_PARAMS.assumed_tx_rate = 0.001 // Core: "a non-zero rate to make it testable"
	// regtest pow_limit: 7fffff0000000000000000000000000000000000000000000000000000000000
	REGTEST_PARAMS.pow_limit[0] = 0x7f
	REGTEST_PARAMS.pow_limit[1] = 0xff
	REGTEST_PARAMS.pow_limit[2] = 0xff

	// Genesis block headers (version=1, prev_hash=zeros for all networks)
	defer {
		// eCash (ECX) mainnet: Bitcoin's chain — same genesis, same history,
		// same address formats — up to the fork height, then its own rules,
		// on its own P2P network (different magic, so the two never peer).
		// Values from ecash-com/bitcoin master (v1.4.0) kernel/chainparams.cpp.
		ECASH_PARAMS = MAINNET_PARAMS
		ECASH_PARAMS.name = "ecash"
		ECASH_PARAMS.network_magic = wire.ECASH_MAGIC
		ECASH_PARAMS.ecash_height = 973_728          // a 2016 boundary (2016 * 483) and a 288 boundary
		ECASH_PARAMS.ecash_fork_bits = 0x1901a6e1    // difficulty ~2.6e9 at the fork block
		ECASH_PARAMS.ecash_asert_height = 987_840
		ECASH_PARAMS.ecash_maturity_height = 987_840 // activates with ASERT
		ECASH_PARAMS.ecash_rules = true
		// The eCash node's nMinimumChainWork (ecash-com/bitcoin master): Bitcoin's
		// work at block 966,143 — below the fork, so the eCash chain passes it.
		ECASH_PARAMS.minimum_chain_work = u256_from_hex("0145ec036acc5ba740052af1a0")
		// The eCash node's chainTxData (getchaintxstats 4096 at block 966,143),
		// so verificationprogress and the sync ETA match the reference client.
		ECASH_PARAMS.assumed_chain_tx = 1_434_982_600
		ECASH_PARAMS.assumed_chain_tx_time = 1_788_925_573
		ECASH_PARAMS.assumed_tx_rate = 7.851784479579372
	}

	// Merkle root is Satoshi's coinbase tx for all except testnet4 (BIP94)
	// Display: 4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b
	genesis_merkle := [32]byte{
		0x3b, 0xa3, 0xed, 0xfd, 0x7a, 0x7b, 0x12, 0xb2,
		0x7a, 0xc7, 0x2c, 0x3e, 0x67, 0x76, 0x8f, 0x61,
		0x7f, 0xc8, 0x1b, 0xc3, 0x88, 0x8a, 0x51, 0x32,
		0x3a, 0x9f, 0xb8, 0xaa, 0x4b, 0x1e, 0x5e, 0x4a,
	}

	MAINNET_PARAMS.genesis_header.version = 1
	MAINNET_PARAMS.genesis_header.merkle_root = genesis_merkle
	MAINNET_PARAMS.genesis_header.timestamp = 1231006505
	MAINNET_PARAMS.genesis_header.bits = 0x1d00ffff
	MAINNET_PARAMS.genesis_header.nonce = 2083236893

	TESTNET3_PARAMS.genesis_header.version = 1
	TESTNET3_PARAMS.genesis_header.merkle_root = genesis_merkle
	TESTNET3_PARAMS.genesis_header.timestamp = 1296688602
	TESTNET3_PARAMS.genesis_header.bits = 0x1d00ffff
	TESTNET3_PARAMS.genesis_header.nonce = 414098458

	// Testnet4 has a different genesis coinbase (BIP94).
	// Display: 7aa0a7ae1e223414cb807e40cd57e667b718e42aaf9306db9102fe28912b7b4e
	testnet4_genesis_merkle := [32]byte{
		0x4e, 0x7b, 0x2b, 0x91, 0x28, 0xfe, 0x02, 0x91,
		0xdb, 0x06, 0x93, 0xaf, 0x2a, 0xe4, 0x18, 0xb7,
		0x67, 0xe6, 0x57, 0xcd, 0x40, 0x7e, 0x80, 0xcb,
		0x14, 0x34, 0x22, 0x1e, 0xae, 0xa7, 0xa0, 0x7a,
	}

	TESTNET4_PARAMS.genesis_header.version = 1
	TESTNET4_PARAMS.genesis_header.merkle_root = testnet4_genesis_merkle
	TESTNET4_PARAMS.genesis_header.timestamp = 1714777860
	TESTNET4_PARAMS.genesis_header.bits = 0x1d00ffff
	TESTNET4_PARAMS.genesis_header.nonce = 393743547

	SIGNET_PARAMS.genesis_header.version = 1
	SIGNET_PARAMS.genesis_header.merkle_root = genesis_merkle
	SIGNET_PARAMS.genesis_header.timestamp = 1598918400
	SIGNET_PARAMS.genesis_header.bits = 0x1e0377ae
	SIGNET_PARAMS.genesis_header.nonce = 52613770

	REGTEST_PARAMS.genesis_header.version = 1
	REGTEST_PARAMS.genesis_header.merkle_root = genesis_merkle
	REGTEST_PARAMS.genesis_header.timestamp = 1296688602
	REGTEST_PARAMS.genesis_header.bits = 0x207fffff
	REGTEST_PARAMS.genesis_header.nonce = 2
}
