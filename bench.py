"""Benchmark SLH-DSA (this repo, pure Python) against RSA-2048 (OpenSSL via `cryptography`).

Outputs results.json and prints a Markdown table.
Caveat that goes in the report: SLH-DSA here is pure Python, RSA is C (OpenSSL), so raw
times are NOT a like-for-like speed comparison. Sizes and hash-call counts ARE
implementation-independent.
"""
import json
import os
import platform
import statistics as st
import sys
import time

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives import serialization

import slhdsa as S

MSG = b"post-quantum benchmark message " * 4


def timeit(fn, reps):
    ts = []
    for _ in range(reps):
        t = time.perf_counter()
        fn()
        ts.append(time.perf_counter() - t)
    return {"median_s": st.median(ts), "stdev_s": st.pstdev(ts), "min_s": min(ts), "reps": reps}


def count_hashes(p, fn):
    """Count calls to the six hash functions while running fn()."""
    suite = p.suite
    counts = {"F": 0, "H": 0, "T": 0, "PRF": 0, "PRF_msg": 0, "H_msg": 0}
    originals = {k: getattr(suite, k) for k in counts}

    def wrap(name):
        orig = originals[name]

        def f(*a, **k):
            counts[name] += 1
            return orig(*a, **k)
        return f

    for k in counts:
        setattr(suite, k, wrap(k))
    try:
        fn()
    finally:
        for k, v in originals.items():
            setattr(suite, k, v)
    return counts


def bench_slh(name, reps):
    p = S.Params(name)
    res = {"scheme": name, "pk_bytes": p.pk_bytes, "sk_bytes": p.sk_bytes, "sig_bytes": p.sig_bytes}
    res["keygen"] = timeit(lambda: S.slh_keygen(p), reps["keygen"])
    sk, pk = S.slh_keygen(p)
    sig = S.slh_sign(p, MSG, b"", sk)
    assert len(sig) == p.sig_bytes
    res["sign"] = timeit(lambda: S.slh_sign(p, MSG, b"", sk), reps["sign"])
    res["verify"] = timeit(lambda: S.slh_verify(p, MSG, sig, b"", pk), reps["verify"])
    assert S.slh_verify(p, MSG, sig, b"", pk)
    res["hash_calls"] = {
        "keygen": count_hashes(p, lambda: S.slh_keygen(p)),
        "sign": count_hashes(p, lambda: S.slh_sign(p, MSG, b"", sk)),
        "verify": count_hashes(p, lambda: S.slh_verify(p, MSG, sig, b"", pk)),
    }
    for op in res["hash_calls"]:
        res["hash_calls"][op]["total"] = sum(res["hash_calls"][op].values())
    return res


def bench_rsa(bits=2048):
    res = {"scheme": f"RSA-{bits} (PSS, SHA-256)"}
    res["keygen"] = timeit(lambda: rsa.generate_private_key(65537, bits), 20)
    key = rsa.generate_private_key(65537, bits)
    pub = key.public_key()
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    sig = key.sign(MSG, pss, hashes.SHA256())
    res["pk_bytes"] = len(pub.public_bytes(serialization.Encoding.DER,
                                           serialization.PublicFormat.SubjectPublicKeyInfo))
    res["sk_bytes"] = len(key.private_bytes(serialization.Encoding.DER,
                                            serialization.PrivateFormat.PKCS8,
                                            serialization.NoEncryption()))
    res["sig_bytes"] = len(sig)
    res["sign"] = timeit(lambda: key.sign(MSG, pss, hashes.SHA256()), 200)
    res["verify"] = timeit(lambda: pub.verify(sig, MSG, pss, hashes.SHA256()), 1000)
    return res


if __name__ == "__main__":
    quick = "--quick" in sys.argv
    sets = ["SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-128s", "SLH-DSA-SHA2-128f", "SLH-DSA-SHA2-128s"]
    if "--all" in sys.argv:
        sets = [f"SLH-DSA-{f}-{s}" for s in ["128f", "128s", "192f", "192s", "256f", "256s"]
                for f in ["SHAKE", "SHA2"]]
    results = {"env": {"python": platform.python_version(), "machine": platform.machine(),
                       "platform": platform.platform(), "cpu_count": os.cpu_count()},
               "rsa": bench_rsa(), "slhdsa": []}
    for name in sets:
        slow = name.endswith("s") or "256" in name or "192" in name
        reps = {"keygen": 2 if slow else 5, "sign": 3 if slow else 8, "verify": 10 if slow else 30}
        if quick:
            reps = {k: 1 for k in reps}
        print("benchmarking", name, flush=True)
        results["slhdsa"].append(bench_slh(name, reps))
    with open("results.json", "w") as f:
        json.dump(results, f, indent=2)

    def ms(x):
        d = 3 if x["median_s"] < 0.01 else 1
        return f"{x['median_s']*1000:,.{d}f} (±{x['stdev_s']*1000:,.{d}f})"

    print("\n| Scheme | pk (B) | sk (B) | sig (B) | keygen ms | sign ms | verify ms |")
    print("|---|---|---|---|---|---|---|")
    for r in [results["rsa"]] + results["slhdsa"]:
        print(f"| {r['scheme']} | {r['pk_bytes']} | {r['sk_bytes']} | {r['sig_bytes']:,} | "
              f"{ms(r['keygen'])} | {ms(r['sign'])} | {ms(r['verify'])} |")
    print("\nHash-function calls per operation (implementation-independent):")
    for r in results["slhdsa"]:
        hc = r["hash_calls"]
        print(f"  {r['scheme']}: keygen {hc['keygen']['total']:,}  sign {hc['sign']['total']:,}  verify {hc['verify']['total']:,}")
