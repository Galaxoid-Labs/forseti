package chain

import crypto "../crypto"
import "../storage"
import "../wire"

Hash256 :: crypto.Hash256
HASH_ZERO :: crypto.HASH_ZERO

Chain_Error :: enum {
	None,
	Block_Not_Found,
	Block_Already_Known,
	Invalid_Prev_Block,
	Duplicate_Tx,
	Bad_Coinbase_Value,
	Bad_Script,
	Inputs_Unavailable,
	Coinbase_Not_Mature,
	Bip30_Violation,
	Undo_Data_Missing,
	Undo_Data_Corrupt,
	Storage_Error,
	Bad_Difficulty,
	Non_Final_Tx,
	Consensus_Error,
	Drivechain_Violation,
	Supply_Invariant_Violation,
	Bad_Txns_In_Below_Out,  // a tx spends less than it creates
	Bad_Txns_Input_Value,   // spent value / fee outside MoneyRange
	Bad_Coinbase_Height,
	Bad_Block_Sigops, // total sigop cost (legacy + P2SH + witness) exceeds 80,000
	Time_Too_Old,   // header timestamp <= median time past of its parent
	Time_Too_New,   // header timestamp more than 2 hours in the future (may become valid later)
	Time_Warp,      // BIP94: first block of a retarget period too far before its parent
	Bad_Version,    // header version below the floor for its height (BIP34/66/65)
	Bad_Prev_Block, // parent is known to be invalid    // BIP34: coinbase scriptSig does not start with the block height
}

Undo_Coin :: struct {
	outpoint: wire.Outpoint,
	coin:     storage.UTXO_Coin,
}

Block_Undo :: struct {
	spent_coins: []Undo_Coin,
}
