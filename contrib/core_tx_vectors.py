#!/usr/bin/env python3
"""Convert Bitcoin Core's src/test/data/tx_valid.json / tx_invalid.json into a
flat text file, one check per line:
   KIND|txhex|prevhash:index:scriptPubKey_hex:amount;...|FLAGS
KIND: V = every input must verify with FLAGS
      I = at least one input must fail with FLAGS
      B = the transaction must fail the context-free checks (CheckTransaction)
For a valid vector, Core also requires that adding any one excluded flag makes
it fail; those become extra I lines.
Usage: core_tx_vectors.py tx_valid.json tx_invalid.json out.txt"""
import json, sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from core_script_vectors import parse

ALL = ["P2SH", "STRICTENC", "DERSIG", "LOW_S", "SIGPUSHONLY", "MINIMALDATA", "NULLDUMMY",
       "DISCOURAGE_UPGRADABLE_NOPS", "CLEANSTACK", "MINIMALIF", "NULLFAIL", "CHECKLOCKTIMEVERIFY",
       "CHECKSEQUENCEVERIFY", "DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM", "WITNESS",
       "WITNESS_PUBKEYTYPE", "CONST_SCRIPTCODE", "TAPROOT"]

def fill(fl):
    fl = set(fl)
    if "CLEANSTACK" in fl: fl.add("WITNESS")
    if "WITNESS" in fl: fl.add("P2SH")
    return fl

def trim(fl):
    fl = set(fl)
    if "P2SH" not in fl: fl.discard("WITNESS")
    if "WITNESS" not in fl: fl.discard("CLEANSTACK")
    return fl

def prevouts(p):
    out = []
    for e in p:
        idx = e[1] & 0xffffffff
        amt = e[3] if len(e) > 3 else 0
        out.append("%s:%d:%s:%d" % (e[0], idx, parse(e[2]).hex(), amt))
    return ";".join(out)

def flags_of(s):
    return set(x for x in s.split(",") if x and x != "NONE")

def line(kind, tx, po, fl):
    return "%s|%s|%s|%s" % (kind, tx, po, ",".join(x for x in ALL if x in fl))

lines = []; skipped = 0
for t in json.load(open(sys.argv[1])):
    if len(t) != 3 or not isinstance(t[0], list): continue
    excl = flags_of(t[2])
    if not excl <= set(ALL): skipped += 1; continue
    po = prevouts(t[0])
    main = trim(set(ALL) - excl)
    lines.append(line("V", t[1], po, main))
    for f in excl:
        lines.append(line("I", t[1], po, fill(main | {f})))
for t in json.load(open(sys.argv[2])):
    if len(t) != 3 or not isinstance(t[0], list): continue
    if t[2] == "BADTX":
        lines.append(line("B", t[1], prevouts(t[0]), set())); continue
    fl = flags_of(t[2])
    if not fl <= set(ALL): skipped += 1; continue
    lines.append(line("I", t[1], prevouts(t[0]), fl))
open(sys.argv[3], "w").write("\n".join(lines) + "\n")
print(len(lines), "checks,", skipped, "vectors skipped")
