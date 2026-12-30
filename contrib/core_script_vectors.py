#!/usr/bin/env python3
"""Convert Bitcoin Core's src/test/data/script_tests.json into a flat text file:
   witness_hex,witness_hex ("-" = no witness)|amount_sats|scriptSig_hex|scriptPubKey_hex|FLAGS|EXPECTED
Usage: script_vectors.py script_tests.json out.txt"""
import json, sys, re
from decimal import Decimal

OPS = {}
names = """0x4f 1NEGATE;0x50 RESERVED;0x61 NOP;0x62 VER;0x63 IF;0x64 NOTIF;0x65 VERIF;0x66 VERNOTIF;0x67 ELSE;0x68 ENDIF;0x69 VERIFY;0x6a RETURN;
0x6b TOALTSTACK;0x6c FROMALTSTACK;0x6d 2DROP;0x6e 2DUP;0x6f 3DUP;0x70 2OVER;0x71 2ROT;0x72 2SWAP;0x73 IFDUP;0x74 DEPTH;0x75 DROP;0x76 DUP;0x77 NIP;0x78 OVER;0x79 PICK;0x7a ROLL;0x7b ROT;0x7c SWAP;0x7d TUCK;
0x7e CAT;0x7f SUBSTR;0x80 LEFT;0x81 RIGHT;0x82 SIZE;0x83 INVERT;0x84 AND;0x85 OR;0x86 XOR;0x87 EQUAL;0x88 EQUALVERIFY;0x89 RESERVED1;0x8a RESERVED2;
0x8b 1ADD;0x8c 1SUB;0x8d 2MUL;0x8e 2DIV;0x8f NEGATE;0x90 ABS;0x91 NOT;0x92 0NOTEQUAL;0x93 ADD;0x94 SUB;0x95 MUL;0x96 DIV;0x97 MOD;0x98 LSHIFT;0x99 RSHIFT;
0x9a BOOLAND;0x9b BOOLOR;0x9c NUMEQUAL;0x9d NUMEQUALVERIFY;0x9e NUMNOTEQUAL;0x9f LESSTHAN;0xa0 GREATERTHAN;0xa1 LESSTHANOREQUAL;0xa2 GREATERTHANOREQUAL;0xa3 MIN;0xa4 MAX;0xa5 WITHIN;
0xa6 RIPEMD160;0xa7 SHA1;0xa8 SHA256;0xa9 HASH160;0xaa HASH256;0xab CODESEPARATOR;0xac CHECKSIG;0xad CHECKSIGVERIFY;0xae CHECKMULTISIG;0xaf CHECKMULTISIGVERIFY;
0xb0 NOP1;0xb1 CHECKLOCKTIMEVERIFY;0xb2 CHECKSEQUENCEVERIFY;0xb3 NOP4;0xb4 NOP5;0xb5 NOP6;0xb6 NOP7;0xb7 NOP8;0xb8 NOP9;0xb9 NOP10;0xba CHECKSIGADD;0xff INVALIDOPCODE"""
for part in names.replace("\n", "").split(";"):
    if not part.strip(): continue
    v, n = part.split()
    OPS[n] = int(v, 16); OPS["OP_" + n] = int(v, 16)
# Core's ParseScript does not accept the small-number opcode names without digits handling
def scriptnum(n):
    if n == 0: return b""
    neg = n < 0; a = abs(n); out = bytearray()
    while a: out.append(a & 0xff); a >>= 8
    if out[-1] & 0x80: out.append(0x80 if neg else 0)
    elif neg: out[-1] |= 0x80
    return bytes(out)
def push(b):
    n = len(b)
    if n < 0x4c: return bytes([n]) + b
    if n <= 0xff: return bytes([0x4c, n]) + b
    if n <= 0xffff: return bytes([0x4d]) + n.to_bytes(2, "little") + b
    return bytes([0x4e]) + n.to_bytes(4, "little") + b
def parse(s):
    out = b""
    for w in s.replace("\t", " ").replace("\n", " ").split(" "):
        if w == "": continue
        if re.fullmatch(r"-?[0-9]+", w):
            n = int(w)
            if n == -1 or 1 <= n <= 16: out += bytes([n + 0x50])
            elif n == 0: out += b"\x00"
            else: out += push(scriptnum(n))
        elif w.startswith("0x") and re.fullmatch(r"[0-9a-fA-F]*", w[2:]) and len(w) % 2 == 0:
            out += bytes.fromhex(w[2:])
        elif len(w) >= 2 and w[0] == "'" and w[-1] == "'":
            out += push(w[1:-1].encode())
        elif w in OPS:
            out += bytes([OPS[w]])
        else:
            raise ValueError("bad token " + w)
    return out

if __name__ == "__main__":
    tests = json.load(open(sys.argv[1]), parse_float=Decimal)
    lines = []; skipped = 0
    for t in tests:
        if len(t) < 4: continue
        wit = None; amount = 0
        if isinstance(t[0], list):
            wit = t[0][:-1]; amount = int(Decimal(str(t[0][-1])) * 100000000); t = t[1:]
        sig, spk, flags, exp = t[0], t[1], t[2], t[3]
        if any("#" in x for x in (wit or [])) or "#" in sig or "#" in spk:
            skipped += 1; continue
        lines.append("%s|%d|%s|%s|%s|%s" % ("-" if wit is None else ",".join(wit), amount, parse(sig).hex(), parse(spk).hex(), flags, exp))
    open(sys.argv[2], "w").write("\n".join(lines) + "\n")
    print(len(lines), "vectors,", skipped, "skipped (taproot placeholders)")
