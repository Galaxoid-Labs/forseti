package script

import crypto "../crypto"
import "../wire"
import "core:encoding/hex"
import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:testing"

// Bitcoin Core's own interpreter vectors (src/test/data/script_tests.json,
// v30.2), flattened by contrib/core_script_vectors.py into
//   witness,witness ("-" = none)|amount|scriptSig|scriptPubKey|FLAGS|EXPECTED
// Each is run the way Core's script_tests does: a crediting transaction with
// the scriptPubKey, a spending transaction with the scriptSig and witness.
// The check is pass/fail agreement with Core (EXPECTED == "OK" or not).
@(test)
test_core_script_vectors :: proc(t: ^testing.T) {
	crypto.init_secp256k1()
	defer crypto.destroy_secp256k1()

	src_dir := #file
	base_dir := src_dir[:strings.last_index(src_dir, "/")]
	raw, rerr := os.read_entire_file(fmt.tprintf("%s/testdata/core_script_tests.txt", base_dir), context.allocator)
	if rerr != nil {
		testing.expect(t, false, "failed to read core_script_tests.txt")
		return
	}
	defer delete(raw)

	lines := strings.split(strings.trim_space(string(raw)), "\n", context.allocator)
	defer delete(lines)

	ran, bad := 0, 0
	for line, line_no in lines {
		defer free_all(context.temp_allocator)
		f := strings.split(line, "|", context.temp_allocator)
		if len(f) != 6 { continue }

		witness: [][]byte
		if f[0] != "-" {
			items := strings.split(f[0], ",", context.temp_allocator)
			witness = make([][]byte, len(items), context.temp_allocator)
			for it, i in items {
				witness[i], _ = hex.decode(transmute([]u8)it, context.temp_allocator)
			}
		}
		amount, _ := strconv.parse_i64(f[1])
		script_sig, _ := hex.decode(transmute([]u8)f[2], context.temp_allocator)
		script_pubkey, _ := hex.decode(transmute([]u8)f[3], context.temp_allocator)

		flags: Verify_Flags
		known := true
		for name in strings.split(f[4], ",", context.temp_allocator) {
			switch name {
			case "", "NONE":
			case "P2SH":                flags += {.P2SH}
			case "STRICTENC":           flags += {.Strict_Enc}
			case "DERSIG":              flags += {.DER_Sig}
			case "LOW_S":               flags += {.Low_S}
			case "SIGPUSHONLY":         flags += {.Sig_Push_Only}
			case "MINIMALDATA":         flags += {.Minimal_Data}
			case "NULLDUMMY":           flags += {.Null_Dummy}
			case "DISCOURAGE_UPGRADABLE_NOPS": flags += {.Discourage_Upgradable_Nops}
			case "CLEANSTACK":          flags += {.Clean_Stack}
			case "MINIMALIF":           flags += {.Minimal_If}
			case "NULLFAIL":            flags += {.Null_Fail}
			case "CHECKLOCKTIMEVERIFY": flags += {.Check_Locktime}
			case "CHECKSEQUENCEVERIFY": flags += {.Check_Sequence}
			case "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM": flags += {.Discourage_Upgradable_Witness}
			case "WITNESS":             flags += {.Witness}
			case "WITNESS_PUBKEYTYPE":  flags += {.Witness_Pub_Key_Compressed}
			case "TAPROOT":             flags += {.Taproot}
			case:                       known = false
			}
		}
		if !known { continue }

		// Crediting transaction
		credit_in := [1]wire.Tx_In{{
			previous_output = {index = 0xffffffff},
			script_sig      = {0x00, 0x00},
			sequence        = 0xffffffff,
		}}
		credit_out := [1]wire.Tx_Out{{value = amount, script_pubkey = script_pubkey}}
		credit := wire.Tx{version = 1, inputs = credit_in[:], outputs = credit_out[:]}

		// Spending transaction
		spend_in := [1]wire.Tx_In{{
			previous_output = {hash = wire.tx_id(&credit), index = 0},
			script_sig      = script_sig,
			sequence        = 0xffffffff,
		}}
		spend_out := [1]wire.Tx_Out{{value = amount}}
		wit := [1][][]byte{witness}
		spend := wire.Tx{version = 1, inputs = spend_in[:], outputs = spend_out[:], witness = wit[:]}

		cache: Sighash_Cache
		verifier := Script_Verifier {
			tx            = &spend,
			input_idx     = 0,
			amount        = amount,
			flags         = flags,
			spent_outputs = credit_out[:],
			sighash_cache = &cache,
		}
		err := verify_script(&verifier, script_sig, script_pubkey, witness)
		ran += 1
		want_ok := f[5] == "OK"
		if (err == .None) != want_ok {
			bad += 1
			if bad <= 40 {
				fmt.eprintfln("core vector line %d: Core %s, Forseti %v  [%s] sig=%s spk=%s", line_no + 1, f[5], err, f[4], f[2], f[3])
			}
		}
	}
	testing.expect_value(t, bad, 0)
	testing.expect(t, ran > 1100, "too few Core script vectors ran")
}
