"""Lab 1: sign a message, verify it, then try to cheat. Run: python3 lab1_demo.py"""
import time

import slhdsa as S

p = S.Params("SLH-DSA-SHAKE-128f")   # level 1 security, "fast" variant

print("STEP 1: make a key pair")
t = time.time()
sk, pk = S.slh_keygen(p)
print(f"  keygen took {time.time() - t:.3f}s")
print(f"  public key : {len(pk)} bytes   (this is what you share)")
print(f"  secret key : {len(sk)} bytes   (this never leaves you)")

print("\nSTEP 2: sign a message")
message = b"I owe Joshua one coffee"
t = time.time()
sig = S.slh_sign(p, message, b"", sk)
print(f"  signing took {time.time() - t:.3f}s")
print(f"  signature  : {len(sig):,} bytes   (RSA-2048 would be 256)")

print("\nSTEP 3: verify")
print("  original message          ->", S.slh_verify(p, message, sig, b"", pk))

print("\nSTEP 4: try to cheat")
print("  altered message           ->", S.slh_verify(p, b"I owe Joshua two coffees", sig, b"", pk))
bad = bytearray(sig)
bad[100] ^= 1                          # flip a single bit
print("  signature with 1 bit flipped ->", S.slh_verify(p, message, bytes(bad), b"", pk))
