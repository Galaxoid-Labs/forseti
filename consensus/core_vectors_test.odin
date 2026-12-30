package consensus

import crypto "../crypto"
import "../script"
import "../wire"
import "core:encoding/hex"
import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:testing"

// Bitcoin Core's transaction vectors (src/test/data/tx_valid.json and
// tx_invalid.json, v30.2), flattened by contrib/core_tx_vectors.py into
//   KIND|txhex|prevhash:index:scriptPubKey:amount;...|FLAGS
// V = every input verifies, I = some input fails, B = CheckTransaction fails.
@(test)
test_core_tx_vectors :: proc(t: ^testing.T) {
	crypto.init_secp256k1()
	defer crypto.destroy_secp256k1()

	src_dir := #file
	base_dir := src_dir[:strings.last_index(src_dir, "/")]
	raw, rerr := os.read_entire_file(fmt.tprintf("%s/testdata/core_tx_tests.txt", base_dir), context.allocator)
	if rerr != nil {
		testing.expect(t, false, "failed to read core_tx_tests.txt")
		return
	}
	defer delete(raw)
	lines := strings.split(strings.trim_space(string(raw)), "\n", context.allocator)
	defer delete(lines)

	Prev :: struct { hash: wire.Hash256, index: u32, out: wire.Tx_Out }

	ran, bad := 0, 0
	line_loop: for line, line_no in lines {
		defer free_all(context.temp_allocator)
		f := strings.split(line, "|", context.temp_allocator)
		if len(f) != 4 { continue }

		tx_bytes, _ := hex.decode(transmute([]u8)f[1], context.temp_allocator)
		r := wire.reader_init(tx_bytes)
		tx, derr := wire.deserialize_tx(&r, context.temp_allocator)
		if derr != nil {
			bad += 1
			fmt.eprintfln("core tx line %d: does not deserialize (%v)", line_no + 1, derr)
			continue
		}
		ran += 1

		sane := check_tx_sanity(&tx) == .None
		if f[0] == "B" {
			if sane {
				bad += 1
				fmt.eprintfln("core tx line %d: Core BADTX, Forseti accepts", line_no + 1)
			}
			continue
		}
		if !sane {
			bad += 1
			fmt.eprintfln("core tx line %d: fails check_tx_sanity (%v)", line_no + 1, check_tx_sanity(&tx))
			continue
		}

		prevs := make([dynamic]Prev, context.temp_allocator)
		for p in strings.split(f[2], ";", context.temp_allocator) {
			q := strings.split(p, ":", context.temp_allocator)
			if len(q) != 4 { continue }
			h, _ := hex.decode(transmute([]u8)q[0], context.temp_allocator)
			pv: Prev
			for i in 0 ..< 32 { pv.hash[i] = h[31 - i] }
			idx, _ := strconv.parse_u64(q[1])
			pv.index = u32(idx)
			pv.out.script_pubkey, _ = hex.decode(transmute([]u8)q[2], context.temp_allocator)
			pv.out.value, _ = strconv.parse_i64(q[3])
			append(&prevs, pv)
		}

		flags: script.Verify_Flags
		for name in strings.split(f[3], ",", context.temp_allocator) {
			switch name {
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
			case "CONST_SCRIPTCODE":    flags += {.Const_Script_Code}
			case "TAPROOT":             flags += {.Taproot}
			}
		}

		spent := make([]wire.Tx_Out, len(tx.inputs), context.temp_allocator)
		for inp, i in tx.inputs {
			found := false
			for pv in prevs {
				if pv.hash == inp.previous_output.hash && pv.index == inp.previous_output.index {
					spent[i] = pv.out
					found = true
					break
				}
			}
			if !found {
				bad += 1
				fmt.eprintfln("core tx line %d: prevout of input %d missing from the vector", line_no + 1, i)
				continue line_loop
			}
		}

		cache: script.Sighash_Cache
		all_ok := true
		first_err: script.Script_Error
		for inp, i in tx.inputs {
			verifier := script.Script_Verifier {
				tx            = &tx,
				input_idx     = i,
				amount        = spent[i].value,
				flags         = flags,
				spent_outputs = spent,
				sighash_cache = &cache,
			}
			witness: [][]byte
			if i < len(tx.witness) { witness = tx.witness[i] }
			if e := script.verify_script(&verifier, inp.script_sig, spent[i].script_pubkey, witness); e != .None {
				all_ok = false
				first_err = e
				break
			}
		}
		if all_ok != (f[0] == "V") {
			bad += 1
			if bad <= 40 {
				fmt.eprintfln("core tx line %d: Core %s, Forseti %v  [%s] tx=%s", line_no + 1, "valid" if f[0] == "V" else "invalid", first_err, f[3], f[1][:min(len(f[1]), 80)])
			}
		}
	}
	testing.expect_value(t, bad, 0)
	testing.expect(t, ran > 300, "too few Core tx vectors ran")
}
