package script

// Verify_Flag controls which script validation rules are enforced.
Verify_Flag :: enum {
	P2SH,                              // BIP16
	DER_Sig,                           // BIP66: strict DER signature encoding
	Low_S,                             // BIP62: require low-S signatures
	Strict_Enc,                        // Strict signature/pubkey encoding
	Null_Dummy,                        // BIP147: dummy element for CHECKMULTISIG must be empty
	Sig_Push_Only,                     // BIP62: scriptSig must be push-only
	Clean_Stack,                       // BIP62: stack must have exactly one element after eval
	Check_Locktime,                    // BIP65: OP_CHECKLOCKTIMEVERIFY
	Check_Sequence,                    // BIP112: OP_CHECKSEQUENCEVERIFY
	Witness,                           // BIP141: segregated witness
	Minimal_Data,                      // BIP62: push opcodes must use minimal encoding
	Minimal_If,                        // Require minimal encoding for IF/NOTIF arguments
	Null_Fail,                         // BIP146: failed sigs must be empty
	Witness_Pub_Key_Compressed,        // BIP143: witness pubkeys must be compressed
	Discourage_Upgradable_Nops,        // Discourage use of NOPs reserved for upgrades
	Discourage_Upgradable_Witness,     // Discourage unknown witness versions
	Const_Script_Code,                 // policy: no OP_CODESEPARATOR / signature FindAndDelete in pre-segwit scripts
	Taproot,                           // BIP341/342: validate witness v1 (P2TR) spends
	Ecash,                             // eCash chain: OP_DRIVECHAIN (0xb7) + replay-protection locktime in CLTV
}

// eCash: a transaction with this nLockTime is neither a height lock nor a
// time lock as far as OP_CHECKLOCKTIMEVERIFY is concerned (it always fails).
ECASH_REPLAY_LOCKTIME :: u32(500_000_000 - 2)
// eCash OP_DRIVECHAIN: the byte Bitcoin calls OP_NOP8.
OP_DRIVECHAIN_ECASH   :: u8(0xb7)

Verify_Flags :: bit_set[Verify_Flag]

// Mandatory consensus flags for all blocks.
MANDATORY_FLAGS :: Verify_Flags{.P2SH}

// Standard flags for relay/mempool policy.
STANDARD_FLAGS :: Verify_Flags{
	.P2SH,
	.DER_Sig,
	.Low_S,
	.Strict_Enc,
	.Null_Dummy,
	.Sig_Push_Only,
	.Clean_Stack,
	.Check_Locktime,
	.Check_Sequence,
	.Witness,
	.Minimal_Data,
	.Minimal_If,
	.Null_Fail,
	.Witness_Pub_Key_Compressed,
	.Discourage_Upgradable_Nops,
	.Discourage_Upgradable_Witness,
	.Const_Script_Code,
	.Taproot,
}
