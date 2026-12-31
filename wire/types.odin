package wire

import crypto "../crypto"

// Hash type alias for convenience within wire package.
Hash256 :: crypto.Hash256
HASH_ZERO :: crypto.HASH_ZERO

// --- Protocol constants ---

MAINNET_MAGIC  :: u32(0xD9B4BEF9)
ECASH_MAGIC    :: u32(0xB7DCA5EC) // bytes ec a5 dc b7 (eCash / ECX mainnet)
TESTNET3_MAGIC :: u32(0x0709110B)
TESTNET4_MAGIC :: u32(0x283F161C)
SIGNET_MAGIC   :: u32(0x40CF030A)
REGTEST_MAGIC  :: u32(0xDAB5BFFA)

PROTOCOL_VERSION :: u32(70016)

NODE_VERSION    :: "0.3.0"
NODE_USER_AGENT :: "/Forseti:" + NODE_VERSION + "/"

// On the eCash network the user agent leads with "eCash": eCash tooling — the
// CUSF enforcer among them — recognises an eCash node by a user agent that
// starts with "/eCash". Every other network uses the plain Forseti agent.
ECASH_NODE_USER_AGENT :: "/eCash Forseti:" + NODE_VERSION + "/"

user_agent :: proc(ecash: bool) -> string {
	return ecash ? ECASH_NODE_USER_AGENT : NODE_USER_AGENT
}

MAX_BLOCK_WEIGHT    :: 4_000_000
MAX_BLOCK_SIZE      :: 1_000_000 // legacy pre-SegWit limit
BLOCK_HEADER_SIZE   :: 80
COMMAND_SIZE        :: 12
MESSAGE_HEADER_SIZE :: 24
MAX_MESSAGE_PAYLOAD :: 32 * 1024 * 1024 // 32 MB

// Maximum number of items in inv/getdata messages.
MAX_INV_SIZE :: 50_000

// --- Wire errors ---

Wire_Error :: enum {
	None,
	Unexpected_EOF,
	Invalid_Compact_Size,
	Non_Canonical_Compact_Size,
	Payload_Too_Large,
	Bad_Checksum,
	Invalid_Witness_Flag,
	Superfluous_Witness, // witness marker present but every witness stack is empty
	Invalid_Data,
}

// --- Core transaction/block types ---

// Outpoint references a specific output from a previous transaction.
Outpoint :: struct {
	hash:  Hash256,
	index: u32,
}

// Tx_In represents a transaction input.
Tx_In :: struct {
	previous_output: Outpoint,
	script_sig:      []byte,
	sequence:        u32,
}

// Tx_Out represents a transaction output.
Tx_Out :: struct {
	value:         i64,
	script_pubkey: []byte,
}

// Tx represents a full Bitcoin transaction.
// witness[i] holds the witness stack for input i (nil if non-SegWit).
Tx :: struct {
	version:  i32,
	inputs:   []Tx_In,
	outputs:  []Tx_Out,
	witness:  [][][]byte, // [input_idx][stack_item_idx]data
	locktime: u32,
}

// Block_Header represents the 80-byte block header.
Block_Header :: struct {
	version:     i32,
	prev_hash:   Hash256,
	merkle_root: Hash256,
	timestamp:   u32,
	bits:        u32,
	nonce:       u32,
}

// Block represents a full block with header and transactions.
Block :: struct {
	header: Block_Header,
	txs:    []Tx,
}

// --- Inventory types ---

Inv_Type :: enum u32 {
	Error          = 0,
	Tx             = 1,
	Block          = 2,
	Filtered_Block = 3,
	Compact_Block  = 4,
	WTx            = 5,          // BIP339: tx announced/requested by wtxid
	Witness_Tx     = 0x40000001, // getdata-only: request witness-serialized tx by txid
	Witness_Block  = 0x40000002,
}

Inv_Vector :: struct {
	type:  Inv_Type,
	hash:  Hash256,
}

// --- Network address types ---

Net_Address :: struct {
	services: u64,
	ip:       [16]byte, // IPv6-mapped IPv4 (::ffff:a.b.c.d)
	port:     u16,      // big-endian on wire
}

Net_Address_Timestamp :: struct {
	timestamp: u32,
	address:   Net_Address,
}

// --- BIP 155: addrv2 types ---

Addr_V2_Net :: enum u8 {
	IPv4  = 1,   // 4 bytes
	IPv6  = 2,   // 16 bytes
	TorV3 = 4,   // 32 bytes
	I2P   = 5,   // 32 bytes
	CJDNS = 6,   // 16 bytes
}

Addr_V2_Address :: struct {
	timestamp: u32,
	services:  u64,
	net:       Addr_V2_Net,
	addr:      []byte,   // variable length per net type
	port:      u16,
}

// Returns expected addr length for known BIP155 network types, 0 for unknown.
addr_v2_expected_len :: proc(net: Addr_V2_Net) -> int {
	switch net {
	case .IPv4:  return 4
	case .IPv6:  return 16
	case .TorV3: return 32
	case .I2P:   return 32
	case .CJDNS: return 16
	}
	return 0
}

// --- Helpers ---

tx_has_witness :: proc(tx: ^Tx) -> bool {
	if tx.witness == nil {
		return false
	}
	for stack in tx.witness {
		if len(stack) > 0 {
			return true
		}
	}
	return false
}
