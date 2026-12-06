"""Known-answer tests against NIST ACVP vectors (usnistgov/ACVP-Server, FIPS 205).

usage: python3 -I test_kat.py [filter-substring ...]   e.g.  128f   or   SHAKE-128s
"""
import json
import os
import sys
import time

import slhdsa as S

filters = sys.argv[1:]


def want(name):
    return not filters or any(f in name for f in filters)


def load(t):
    base_dir = os.path.dirname(os.path.abspath(__file__))
    path = os.path.join(base_dir, "vectors", f"{t}.json")
    if not os.path.exists(path):
        print(f"ERROR: missing NIST vector file: {path}", file=sys.stderr)
        sys.exit(1)
    with open(path) as f:
        return json.load(f)["testGroups"]


fails = 0
total = 0


def check(label, ok):
    global fails, total
    total += 1
    if not ok:
        fails += 1
        print("  FAIL", label)


t0 = time.time()
# ---- keyGen ----
for g in load("keyGen"):
    if not want(g["parameterSet"]):
        continue
    p = S.Params(g["parameterSet"])
    for tc in g["tests"]:
        sk, pk = S.slh_keygen_internal(p, bytes.fromhex(tc["skSeed"]), bytes.fromhex(tc["skPrf"]),
                                       bytes.fromhex(tc["pkSeed"]))
        check(f"keyGen {g['parameterSet']} tc{tc['tcId']}",
              sk.hex().upper() == tc["sk"] and pk.hex().upper() == tc["pk"])
    print("keyGen", g["parameterSet"], "done", f"{time.time()-t0:.0f}s", flush=True)

# ---- sigGen ----
for g in load("sigGen"):
    if not want(g["parameterSet"]):
        continue
    p = S.Params(g["parameterSet"])
    for tc in g["tests"]:
        sk = bytes.fromhex(tc["sk"])
        M = bytes.fromhex(tc["message"])
        addrnd = None if g["deterministic"] else bytes.fromhex(tc["additionalRandomness"])
        if g["signatureInterface"] == "internal":
            sig = S.slh_sign_internal(p, M, sk, addrnd)
        else:
            ctx = bytes.fromhex(tc["context"])
            if g["preHash"] == "pure":
                Mp = b"\x00" + bytes([len(ctx)]) + ctx + M
            else:
                Mp = S._prehash_msg(M, ctx, tc["hashAlg"])
            sig = S.slh_sign_internal(p, Mp, sk, addrnd)
        check(f"sigGen {g['parameterSet']} {g['signatureInterface']}/{g['preHash']} det={g['deterministic']} tc{tc['tcId']}",
              sig.hex().upper() == tc["signature"])
    print("sigGen", g["parameterSet"], g["signatureInterface"], g["preHash"], g["deterministic"],
          f"{time.time()-t0:.0f}s", flush=True)

# ---- sigVer (includes deliberately invalid signatures) ----
for g in load("sigVer"):
    if not want(g["parameterSet"]):
        continue
    p = S.Params(g["parameterSet"])
    for tc in g["tests"]:
        pk = bytes.fromhex(tc["pk"])
        M = bytes.fromhex(tc["message"])
        sig = bytes.fromhex(tc["signature"])
        if g["signatureInterface"] == "internal":
            res = S.slh_verify_internal(p, M, sig, pk)
        else:
            ctx = bytes.fromhex(tc["context"])
            if g["preHash"] == "pure":
                Mp = b"\x00" + bytes([len(ctx)]) + ctx + M
            else:
                Mp = S._prehash_msg(M, ctx, tc["hashAlg"])
            res = S.slh_verify_internal(p, Mp, sig, pk)
        check(f"sigVer {g['parameterSet']} {g['signatureInterface']}/{g['preHash']} tc{tc['tcId']} ({tc.get('reason')})",
              res == tc["testPassed"])
    print("sigVer", g["parameterSet"], g["signatureInterface"], g["preHash"], f"{time.time()-t0:.0f}s", flush=True)

print(f"\n{total - fails}/{total} checks passed" + ("" if not fails else f"  ({fails} FAILED)"))
sys.exit(1 if fails else 0)
