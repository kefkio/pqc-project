"""Round-trip and tamper tests (complement to the NIST known-answer tests).

These test the properties a signature scheme must have even if the KATs pass:
valid signatures verify; anything altered (message, context, signature, key) is rejected.
"""
import os
import sys

import slhdsa as S

name = sys.argv[1] if len(sys.argv) > 1 and sys.argv[1].startswith("SLH-DSA-") else "SLH-DSA-SHAKE-128f"
p = S.Params(name)
fails = 0


def check(label, cond):
    global fails
    print(("PASS  " if cond else "FAIL  ") + label)
    fails += 0 if cond else 1


sk, pk = S.slh_keygen(p)
check("key sizes are 4n / 2n bytes", len(sk) == p.sk_bytes and len(pk) == p.pk_bytes)

M = b"transfer 100 to alice"
sig = S.slh_sign(p, M, b"ctx", sk)
check(f"signature is {p.sig_bytes} bytes (Table 2)", len(sig) == p.sig_bytes)
check("valid signature verifies", S.slh_verify(p, M, sig, b"ctx", pk))

# --- the bug class found in the earlier PoC: verify must bind to the message ---
check("altered message is rejected", not S.slh_verify(p, b"transfer 900 to alice", sig, b"ctx", pk))
check("wrong context is rejected", not S.slh_verify(p, M, sig, b"other", pk))
check("empty-vs-nonempty context rejected", not S.slh_verify(p, M, sig, b"", pk))

# --- flip one bit in each region of the signature: R | FORS | hypertree ---
n = p.n
fors_len = p.k * (1 + p.a) * n
regions = {"R (randomizer)": 0, "FORS part": n + fors_len // 2, "hypertree part (WOTS+)": n + fors_len + 5,
           "hypertree part (last byte)": len(sig) - 1}
for label, pos in regions.items():
    bad = bytearray(sig)
    bad[pos] ^= 0x01
    check(f"1-bit flip in {label} is rejected", not S.slh_verify(p, M, bytes(bad), b"ctx", pk))

check("truncated signature rejected", not S.slh_verify(p, M, sig[:-1], b"ctx", pk))
check("extended signature rejected", not S.slh_verify(p, M, sig + b"\x00", b"ctx", pk))
check("empty signature rejected", not S.slh_verify(p, M, b"", b"ctx", pk))

sk2, pk2 = S.slh_keygen(p)
check("different public key rejected", not S.slh_verify(p, M, sig, b"ctx", pk2))
bad_pk = bytearray(pk)
bad_pk[-1] ^= 1
check("altered public-key root rejected", not S.slh_verify(p, M, sig, b"ctx", bytes(bad_pk)))
check("wrong-length public key rejected", not S.slh_verify(p, M, sig, b"ctx", pk[:-1]))

# --- randomness: hedged signatures differ, deterministic ones repeat ---
s_a, s_b = S.slh_sign(p, M, b"", sk), S.slh_sign(p, M, b"", sk)
check("hedged signing gives different signatures each time", s_a != s_b)
check("both hedged signatures verify", S.slh_verify(p, M, s_a, b"", pk) and S.slh_verify(p, M, s_b, b"", pk))
d_a = S.slh_sign(p, M, b"", sk, deterministic=True)
d_b = S.slh_sign(p, M, b"", sk, deterministic=True)
check("deterministic variant repeats exactly", d_a == d_b and S.slh_verify(p, M, d_a, b"", pk))

# --- statelessness: the same key signs many messages with no state kept ---
msgs = [os.urandom(40) for _ in range(5)]
sigs = [S.slh_sign(p, m, b"", sk) for m in msgs]
check("5 different messages, same key, all verify (no state needed)",
      all(S.slh_verify(p, m, s, b"", pk) for m, s in zip(msgs, sigs)))
check("signature on message i does not verify message j",
      not S.slh_verify(p, msgs[0], sigs[1], b"", pk))

# --- domain separation: pure vs pre-hash ---
ph_sig = S.hash_slh_sign(p, M, b"", "SHA2-256", sk)
check("pre-hash signature verifies as pre-hash", S.hash_slh_verify(p, M, ph_sig, b"", "SHA2-256", pk))
check("pre-hash signature does NOT verify as pure", not S.slh_verify(p, M, ph_sig, b"", pk))
check("pure signature does NOT verify as pre-hash",
      not S.hash_slh_verify(p, M, S.slh_sign(p, M, b"", sk), b"", "SHA2-256", pk))

print(f"\n{'ALL PASSED' if not fails else str(fails) + ' FAILED'}  ({name})")
sys.exit(1 if fails else 0)
