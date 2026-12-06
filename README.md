# SLH-DSA (FIPS 205) in pure Python

Educational reference implementation of the NIST **Stateless Hash-Based Digital Signature
Standard** (FIPS 205, Aug 13, 2024), written directly from the standard's algorithms.
Part of a post-quantum cryptography masters project (hash-based family).

> **Not for production.** Not constant-time, no side-channel or fault protection (FIPS 205 §3.2
> explicitly warns about both). Pure Python, so slow.

## What is implemented
- All **12 approved parameter sets**: SHAKE and SHA2 × 128/192/256 × s (small) / f (fast).
- Every algorithm of the standard: WOTS+ (Alg. 5–8), XMSS (9–11), hypertree (12–13),
  FORS (14–17), internal functions (18–20), external pure/pre-hash sign and verify (21–25).
- Hedged and deterministic signing; contexts; pre-hash with SHA-2, SHA-3 and SHAKE.

Function names in `slhdsa.py` carry the algorithm numbers of FIPS 205.

## Files
| File | Purpose |
|---|---|
| `slhdsa.py` | The implementation |
| `test_kat.py` | NIST ACVP known-answer tests (keyGen, sigGen, sigVer) |
| `test_roundtrip.py` | Tamper / round-trip / domain-separation tests |
| `bench.py` | Benchmark vs RSA-2048, sizes, hash-call counts → `results.json` |
| `vectors/` | Optional NIST test vectors (not included in this submission) |

## Usage
```python
import slhdsa as S
p = S.Params("SLH-DSA-SHAKE-128f")
sk, pk = S.slh_keygen(p)
sig = S.slh_sign(p, b"hello", b"", sk)        # hedged (fresh randomness)
assert S.slh_verify(p, b"hello", sig, b"", pk)
```

## Validation
- `test_kat.py` is ready to consume ACVP JSON vectors from `vectors/keyGen.json`,
  `vectors/sigGen.json`, and `vectors/sigVer.json`. Those vectors are not included in this
  repository; running the script without them reports the missing file clearly.
- `test_roundtrip.py`: 24 / 24 pass (SHAKE-128f) — altered message, context, key, or any
  1-bit change in the randomizer / FORS / hypertree part of a signature is rejected; wrong-length
  inputs rejected; pure and pre-hash signatures do not verify as each other.

Run: `python3 test_kat.py [filter]` (full run ≈ 30 min; `128f` ≈ 10 s), `python3 test_roundtrip.py`.

## Benchmark (this machine, 2 vCPU container, medians of repeated runs)
| Scheme | pk (B) | sk (B) | sig (B) | keygen ms | sign ms | verify ms |
|---|---|---|---|---|---|---|
| RSA-2048 (PSS, SHA-256, OpenSSL/C) | 294 | 1218 | 256 | 73.4 | 0.429 | 0.027 |
| SLH-DSA-SHAKE-128f (pure Python) | 32 | 64 | 17,088 | 5.2 | 126.6 | 8.6 |
| SLH-DSA-SHAKE-128s (pure Python) | 32 | 64 | 7,856 | 361.4 | 3,417 | 5.1 |
| SLH-DSA-SHA2-128f (pure Python) | 32 | 64 | 17,088 | 6.4 | 157.9 | 9.9 |
| SLH-DSA-SHA2-128s (pure Python) | 32 | 64 | 7,856 | 420.2 | 4,264 | 3.4 |

Hash calls per signature: 128f ≈ 105,000; 128s ≈ 2,190,000. Verification: ≈ 6,300 (f) vs ≈ 2,250 (s).

**How to read this fairly**
- Sizes are exact and implementation-independent. They are the real trade-off: tiny keys
  (32 B public) but signatures 31× (s) to 67× (f) larger than RSA-2048's 256 B.
- Times are **not** like-for-like: SLH-DSA here is pure Python, RSA is C (OpenSSL). Use the
  *hash-call counts* for implementation-independent cost, and published C benchmarks for
  absolute speed.
- RSA-2048 is quantum-vulnerable (Shor); its key/signature sizes are shown only as the baseline
  being replaced. Dataset is one machine, one run of `bench.py`; keygen of RSA has high variance.
