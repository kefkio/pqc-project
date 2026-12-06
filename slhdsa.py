"""
SLH-DSA (FIPS 205, Stateless Hash-Based Digital Signature Standard) in pure Python.

EDUCATIONAL reference implementation written directly from the algorithms in
NIST FIPS 205 (Aug 13, 2024). Algorithm numbers in comments refer to that
document. It is NOT constant-time and NOT hardened; do not use in production.

All 12 approved parameter sets are supported (SHAKE and SHA2; 128/192/256; s/f).
"""
import hashlib
import hmac
import os

# --- Address types (Section 4.2) -------------------------------------------
WOTS_HASH, WOTS_PK, TREE, FORS_TREE, FORS_ROOTS, WOTS_PRF, FORS_PRF = range(7)

# --- Parameter sets (Table 2): n, h, d, h', a, k, m ------------------------
_BASE = {
    "128s": (16, 63, 7, 9, 12, 14, 30),
    "128f": (16, 66, 22, 3, 6, 33, 34),
    "192s": (24, 63, 7, 9, 14, 17, 39),
    "192f": (24, 66, 22, 3, 8, 33, 42),
    "256s": (32, 64, 8, 8, 14, 22, 47),
    "256f": (32, 68, 17, 4, 9, 35, 49),
}
LG_W = 4
W = 16


class Params:
    def __init__(self, name):
        # name like "SLH-DSA-SHAKE-128s" or "SLH-DSA-SHA2-192f"
        self.name = name
        parts = name.split("-")
        if len(parts) != 4 or parts[0] != "SLH" or parts[1] != "DSA":
            raise ValueError("invalid parameter-set name")
        if parts[2] not in ("SHAKE", "SHA2"):
            raise ValueError("hash family must be SHAKE or SHA2")
        size = parts[3]
        if size not in _BASE:
            raise ValueError("invalid security level or variant")
        self.family = parts[2]
        self.n, self.h, self.d, self.hp, self.a, self.k, self.m = _BASE[size]
        self.len1 = (8 * self.n + LG_W - 1) // LG_W       # eq. 5.2 (= 2n)
        self.len2 = 3                                     # eq. 5.3 for all sets
        self.len = self.len1 + self.len2
        self.pk_bytes = 2 * self.n
        self.sk_bytes = 4 * self.n
        self.sig_bytes = (1 + self.k * (1 + self.a) + self.h + self.d * self.len) * self.n
        self.suite = _Shake(self) if self.family == "SHAKE" else _Sha2(self)


# --- Hash function suites (Section 11) -------------------------------------
class _Shake:
    def __init__(self, p):
        self.n, self.m = p.n, p.m

    def H_msg(self, R, pkseed, pkroot, M):
        return hashlib.shake_256(R + pkseed + pkroot + M).digest(self.m)

    def PRF(self, pkseed, skseed, adrs):
        return hashlib.shake_256(pkseed + bytes(adrs) + skseed).digest(self.n)

    def PRF_msg(self, skprf, opt_rand, M):
        return hashlib.shake_256(skprf + opt_rand + M).digest(self.n)

    def F(self, pkseed, adrs, m1):
        return hashlib.shake_256(pkseed + bytes(adrs) + m1).digest(self.n)

    H = F
    T = F


def _mgf1(seed, length, hashfn):
    out = b""
    counter = 0
    while len(out) < length:
        out += hashfn(seed + counter.to_bytes(4, "big")).digest()
        counter += 1
    return out[:length]


def _adrs_c(adrs):
    # compressed address (Fig. 18): layer(1) tree(8) type(1) + last 12 bytes
    return bytes(adrs[3:4]) + bytes(adrs[8:16]) + bytes(adrs[19:20]) + bytes(adrs[20:32])


class _Sha2:
    def __init__(self, p):
        self.n, self.m = p.n, p.m
        self.cat1 = (p.n == 16)

    def H_msg(self, R, pkseed, pkroot, M):
        if self.cat1:
            return _mgf1(R + pkseed + hashlib.sha256(R + pkseed + pkroot + M).digest(),
                         self.m, hashlib.sha256)
        return _mgf1(R + pkseed + hashlib.sha512(R + pkseed + pkroot + M).digest(),
                     self.m, hashlib.sha512)

    def PRF(self, pkseed, skseed, adrs):
        pad = bytes(64 - self.n)
        return hashlib.sha256(pkseed + pad + _adrs_c(adrs) + skseed).digest()[: self.n]

    def PRF_msg(self, skprf, opt_rand, M):
        dig = hashlib.sha256 if self.cat1 else hashlib.sha512
        return hmac.new(skprf, opt_rand + M, dig).digest()[: self.n]

    def F(self, pkseed, adrs, m1):
        return hashlib.sha256(pkseed + bytes(64 - self.n) + _adrs_c(adrs) + m1).digest()[: self.n]

    def H(self, pkseed, adrs, m2):
        if self.cat1:
            return self.F(pkseed, adrs, m2)
        return hashlib.sha512(pkseed + bytes(128 - self.n) + _adrs_c(adrs) + m2).digest()[: self.n]

    T = H


# --- Address helpers (Section 4.3, Table 1) --------------------------------
def _new_adrs():
    return bytearray(32)


def _set_layer(a, l):
    a[0:4] = l.to_bytes(4, "big")


def _set_tree(a, t):
    a[4:16] = t.to_bytes(12, "big")


def _set_type_clear(a, y):
    a[16:20] = y.to_bytes(4, "big")
    a[20:32] = bytes(12)


def _set_keypair(a, i):
    a[20:24] = i.to_bytes(4, "big")


def _get_keypair(a):
    return int.from_bytes(a[20:24], "big")


def _set_chain(a, i):          # also tree height
    a[24:28] = i.to_bytes(4, "big")


_set_height = _set_chain


def _set_hash(a, i):           # also tree index
    a[28:32] = i.to_bytes(4, "big")


_set_index = _set_hash


def _get_index(a):
    return int.from_bytes(a[28:32], "big")


# --- Algorithm 4: base_2^b -------------------------------------------------
def base_2b(X, b, out_len):
    inn = bits = total = 0
    out = []
    mask = (1 << b) - 1
    for _ in range(out_len):
        while bits < b:
            total = (total << 8) + X[inn]
            inn += 1
            bits += 8
        bits -= b
        out.append((total >> bits) & mask)
        total &= (1 << bits) - 1  # keep integers small; same result as the mod in the spec
    return out


# --- WOTS+ (Section 5) -----------------------------------------------------
def chain(p, X, i, s, pkseed, adrs):                      # Algorithm 5
    tmp = X
    F = p.suite.F
    for j in range(i, i + s):
        _set_hash(adrs, j)
        tmp = F(pkseed, adrs, tmp)
    return tmp


def wots_pkgen(p, skseed, pkseed, adrs):                  # Algorithm 6
    sk_adrs = bytearray(adrs)
    _set_type_clear(sk_adrs, WOTS_PRF)
    _set_keypair(sk_adrs, _get_keypair(adrs))
    tmp = []
    for i in range(p.len):
        _set_chain(sk_adrs, i)
        sk = p.suite.PRF(pkseed, skseed, sk_adrs)
        _set_chain(adrs, i)
        tmp.append(chain(p, sk, 0, W - 1, pkseed, adrs))
    wotspk = bytearray(adrs)
    _set_type_clear(wotspk, WOTS_PK)
    _set_keypair(wotspk, _get_keypair(adrs))
    return p.suite.T(pkseed, wotspk, b"".join(tmp))


def _wots_msg_digits(p, M):
    msg = base_2b(M, LG_W, p.len1)
    csum = sum(W - 1 - x for x in msg)
    csum <<= (8 - ((p.len2 * LG_W) % 8)) % 8
    nbytes = (p.len2 * LG_W + 7) // 8
    return msg + base_2b(csum.to_bytes(nbytes, "big"), LG_W, p.len2)


def wots_sign(p, M, skseed, pkseed, adrs):                # Algorithm 7
    msg = _wots_msg_digits(p, M)
    sk_adrs = bytearray(adrs)
    _set_type_clear(sk_adrs, WOTS_PRF)
    _set_keypair(sk_adrs, _get_keypair(adrs))
    sig = []
    for i in range(p.len):
        _set_chain(sk_adrs, i)
        sk = p.suite.PRF(pkseed, skseed, sk_adrs)
        _set_chain(adrs, i)
        sig.append(chain(p, sk, 0, msg[i], pkseed, adrs))
    return b"".join(sig)


def wots_pk_from_sig(p, sig, M, pkseed, adrs):            # Algorithm 8
    msg = _wots_msg_digits(p, M)
    n = p.n
    tmp = []
    for i in range(p.len):
        _set_chain(adrs, i)
        tmp.append(chain(p, sig[i * n:(i + 1) * n], msg[i], W - 1 - msg[i], pkseed, adrs))
    wotspk = bytearray(adrs)
    _set_type_clear(wotspk, WOTS_PK)
    _set_keypair(wotspk, _get_keypair(adrs))
    return p.suite.T(pkseed, wotspk, b"".join(tmp))


# --- XMSS (Section 6) ------------------------------------------------------
def xmss_node(p, skseed, i, z, pkseed, adrs):             # Algorithm 9
    if z == 0:
        _set_type_clear(adrs, WOTS_HASH)
        _set_keypair(adrs, i)
        return wots_pkgen(p, skseed, pkseed, adrs)
    lnode = xmss_node(p, skseed, 2 * i, z - 1, pkseed, adrs)
    rnode = xmss_node(p, skseed, 2 * i + 1, z - 1, pkseed, adrs)
    _set_type_clear(adrs, TREE)
    _set_height(adrs, z)
    _set_index(adrs, i)
    return p.suite.H(pkseed, adrs, lnode + rnode)


def xmss_sign(p, M, skseed, idx, pkseed, adrs):           # Algorithm 10
    auth = []
    for j in range(p.hp):
        k = (idx >> j) ^ 1
        auth.append(xmss_node(p, skseed, k, j, pkseed, adrs))
    _set_type_clear(adrs, WOTS_HASH)
    _set_keypair(adrs, idx)
    sig = wots_sign(p, M, skseed, pkseed, adrs)
    return sig + b"".join(auth)


def xmss_pk_from_sig(p, idx, sig_xmss, M, pkseed, adrs):  # Algorithm 11
    n = p.n
    _set_type_clear(adrs, WOTS_HASH)
    _set_keypair(adrs, idx)
    sig = sig_xmss[: p.len * n]
    auth = sig_xmss[p.len * n:(p.len + p.hp) * n]
    node = wots_pk_from_sig(p, sig, M, pkseed, adrs)
    _set_type_clear(adrs, TREE)
    _set_index(adrs, idx)
    for k in range(p.hp):
        _set_height(adrs, k + 1)
        a_k = auth[k * n:(k + 1) * n]
        if (idx >> k) % 2 == 0:
            _set_index(adrs, _get_index(adrs) // 2)
            node = p.suite.H(pkseed, adrs, node + a_k)
        else:
            _set_index(adrs, (_get_index(adrs) - 1) // 2)
            node = p.suite.H(pkseed, adrs, a_k + node)
    return node


# --- Hypertree (Section 7) -------------------------------------------------
def ht_sign(p, M, skseed, pkseed, idx_tree, idx_leaf):    # Algorithm 12
    adrs = _new_adrs()
    _set_tree(adrs, idx_tree)
    sig_tmp = xmss_sign(p, M, skseed, idx_leaf, pkseed, adrs)
    sig_ht = [sig_tmp]
    root = xmss_pk_from_sig(p, idx_leaf, sig_tmp, M, pkseed, adrs)
    for j in range(1, p.d):
        idx_leaf = idx_tree % (1 << p.hp)
        idx_tree >>= p.hp
        _set_layer(adrs, j)
        _set_tree(adrs, idx_tree)
        sig_tmp = xmss_sign(p, root, skseed, idx_leaf, pkseed, adrs)
        sig_ht.append(sig_tmp)
        if j < p.d - 1:
            root = xmss_pk_from_sig(p, idx_leaf, sig_tmp, root, pkseed, adrs)
    return b"".join(sig_ht)


def ht_verify(p, M, sig_ht, pkseed, idx_tree, idx_leaf, pkroot):   # Algorithm 13
    adrs = _new_adrs()
    _set_tree(adrs, idx_tree)
    L = (p.hp + p.len) * p.n
    node = xmss_pk_from_sig(p, idx_leaf, sig_ht[0:L], M, pkseed, adrs)
    for j in range(1, p.d):
        idx_leaf = idx_tree % (1 << p.hp)
        idx_tree >>= p.hp
        _set_layer(adrs, j)
        _set_tree(adrs, idx_tree)
        node = xmss_pk_from_sig(p, idx_leaf, sig_ht[j * L:(j + 1) * L], node, pkseed, adrs)
    return node == pkroot


# --- FORS (Section 8) ------------------------------------------------------
def fors_sk_gen(p, skseed, pkseed, adrs, idx):            # Algorithm 14
    sk_adrs = bytearray(adrs)
    _set_type_clear(sk_adrs, FORS_PRF)
    _set_keypair(sk_adrs, _get_keypair(adrs))
    _set_index(sk_adrs, idx)
    return p.suite.PRF(pkseed, skseed, sk_adrs)


def fors_node(p, skseed, i, z, pkseed, adrs):             # Algorithm 15
    if z == 0:
        sk = fors_sk_gen(p, skseed, pkseed, adrs, i)
        _set_height(adrs, 0)
        _set_index(adrs, i)
        return p.suite.F(pkseed, adrs, sk)
    lnode = fors_node(p, skseed, 2 * i, z - 1, pkseed, adrs)
    rnode = fors_node(p, skseed, 2 * i + 1, z - 1, pkseed, adrs)
    _set_height(adrs, z)
    _set_index(adrs, i)
    return p.suite.H(pkseed, adrs, lnode + rnode)


def fors_sign(p, md, skseed, pkseed, adrs):               # Algorithm 16
    indices = base_2b(md, p.a, p.k)
    out = []
    for i in range(p.k):
        out.append(fors_sk_gen(p, skseed, pkseed, adrs, (i << p.a) + indices[i]))
        for j in range(p.a):
            s = (indices[i] >> j) ^ 1
            out.append(fors_node(p, skseed, (i << (p.a - j)) + s, j, pkseed, adrs))
    return b"".join(out)


def fors_pk_from_sig(p, sig_fors, md, pkseed, adrs):      # Algorithm 17
    n = p.n
    indices = base_2b(md, p.a, p.k)
    roots = []
    stride = (p.a + 1) * n
    for i in range(p.k):
        base = i * stride
        sk = sig_fors[base:base + n]
        _set_height(adrs, 0)
        _set_index(adrs, (i << p.a) + indices[i])
        node = p.suite.F(pkseed, adrs, sk)
        auth = sig_fors[base + n: base + stride]
        for j in range(p.a):
            _set_height(adrs, j + 1)
            a_j = auth[j * n:(j + 1) * n]
            if (indices[i] >> j) % 2 == 0:
                _set_index(adrs, _get_index(adrs) // 2)
                node = p.suite.H(pkseed, adrs, node + a_j)
            else:
                _set_index(adrs, (_get_index(adrs) - 1) // 2)
                node = p.suite.H(pkseed, adrs, a_j + node)
        roots.append(node)
    forspk = bytearray(adrs)
    _set_type_clear(forspk, FORS_ROOTS)
    _set_keypair(forspk, _get_keypair(adrs))
    return p.suite.T(pkseed, forspk, b"".join(roots))


# --- Internal functions (Section 9) ----------------------------------------
def slh_keygen_internal(p, skseed, skprf, pkseed):        # Algorithm 18
    if len(skseed) != p.n or len(skprf) != p.n or len(pkseed) != p.n:
        raise ValueError("key-generation seeds must each be n bytes")
    adrs = _new_adrs()
    _set_layer(adrs, p.d - 1)
    pkroot = xmss_node(p, skseed, 0, p.hp, pkseed, adrs)
    return skseed + skprf + pkseed + pkroot, pkseed + pkroot


def _split_digest(p, digest):
    ka = (p.k * p.a + 7) // 8
    t_bytes = (p.h - p.h // p.d + 7) // 8
    l_bytes = (p.h + 8 * p.d - 1) // (8 * p.d)
    md = digest[:ka]
    idx_tree = int.from_bytes(digest[ka:ka + t_bytes], "big") % (1 << (p.h - p.h // p.d))
    idx_leaf = int.from_bytes(digest[ka + t_bytes:ka + t_bytes + l_bytes], "big") % (1 << (p.h // p.d))
    return md, idx_tree, idx_leaf


def slh_sign_internal(p, M, sk, addrnd=None):             # Algorithm 19
    if len(sk) != p.sk_bytes:
        raise ValueError("secret key has the wrong length")
    if addrnd is not None and len(addrnd) != p.n:
        raise ValueError("additional randomness must be n bytes")
    n = p.n
    skseed, skprf, pkseed, pkroot = sk[:n], sk[n:2 * n], sk[2 * n:3 * n], sk[3 * n:4 * n]
    opt_rand = pkseed if addrnd is None else addrnd       # deterministic variant
    R = p.suite.PRF_msg(skprf, opt_rand, M)
    digest = p.suite.H_msg(R, pkseed, pkroot, M)
    md, idx_tree, idx_leaf = _split_digest(p, digest)
    adrs = _new_adrs()
    _set_tree(adrs, idx_tree)
    _set_type_clear(adrs, FORS_TREE)
    _set_keypair(adrs, idx_leaf)
    sig_fors = fors_sign(p, md, skseed, pkseed, adrs)
    pk_fors = fors_pk_from_sig(p, sig_fors, md, pkseed, adrs)
    sig_ht = ht_sign(p, pk_fors, skseed, pkseed, idx_tree, idx_leaf)
    return R + sig_fors + sig_ht


def slh_verify_internal(p, M, sig, pk):                   # Algorithm 20
    if len(sig) != p.sig_bytes or len(pk) != p.pk_bytes:
        return False
    n = p.n
    pkseed, pkroot = pk[:n], pk[n:]
    R = sig[:n]
    fors_len = p.k * (1 + p.a) * n
    sig_fors = sig[n:n + fors_len]
    sig_ht = sig[n + fors_len:]
    digest = p.suite.H_msg(R, pkseed, pkroot, M)
    md, idx_tree, idx_leaf = _split_digest(p, digest)
    adrs = _new_adrs()
    _set_tree(adrs, idx_tree)
    _set_type_clear(adrs, FORS_TREE)
    _set_keypair(adrs, idx_leaf)
    pk_fors = fors_pk_from_sig(p, sig_fors, md, pkseed, adrs)
    return ht_verify(p, pk_fors, sig_ht, pkseed, idx_tree, idx_leaf, pkroot)


# --- External functions (Section 10) ---------------------------------------
def slh_keygen(p):                                        # Algorithm 21
    n = p.n
    return slh_keygen_internal(p, os.urandom(n), os.urandom(n), os.urandom(n))


def slh_sign(p, M, ctx, sk, deterministic=False):         # Algorithm 22
    if len(ctx) > 255:
        raise ValueError("context string too long")
    addrnd = None if deterministic else os.urandom(p.n)
    Mp = b"\x00" + bytes([len(ctx)]) + ctx + M
    return slh_sign_internal(p, Mp, sk, addrnd)


def slh_verify(p, M, sig, ctx, pk):                       # Algorithm 24
    if len(ctx) > 255:
        return False
    Mp = b"\x00" + bytes([len(ctx)]) + ctx + M
    return slh_verify_internal(p, Mp, sig, pk)


def _fixed(name):
    return lambda m: hashlib.new(name, m).digest()


# name -> (DER-encoded OID incl. tag/length: 2.16.840.1.101.3.4.2.N, digest function).
# Algorithms 23/25 list SHA-256, SHA-512, SHAKE128, SHAKE256; other approved
# hashes are allowed ("case ...") and are included so NIST's test vectors can run.
_PH = {
    "SHA2-256": (bytes.fromhex("0609608648016503040201"), _fixed("sha256")),
    "SHA2-384": (bytes.fromhex("0609608648016503040202"), _fixed("sha384")),
    "SHA2-512": (bytes.fromhex("0609608648016503040203"), _fixed("sha512")),
    "SHA2-224": (bytes.fromhex("0609608648016503040204"), _fixed("sha224")),
    "SHA2-512/224": (bytes.fromhex("0609608648016503040205"), _fixed("sha512_224")),
    "SHA2-512/256": (bytes.fromhex("0609608648016503040206"), _fixed("sha512_256")),
    "SHA3-224": (bytes.fromhex("0609608648016503040207"), _fixed("sha3_224")),
    "SHA3-256": (bytes.fromhex("0609608648016503040208"), _fixed("sha3_256")),
    "SHA3-384": (bytes.fromhex("0609608648016503040209"), _fixed("sha3_384")),
    "SHA3-512": (bytes.fromhex("060960864801650304020A"), _fixed("sha3_512")),
    "SHAKE-128": (bytes.fromhex("060960864801650304020B"), lambda m: hashlib.shake_128(m).digest(32)),
    "SHAKE-256": (bytes.fromhex("060960864801650304020C"), lambda m: hashlib.shake_256(m).digest(64)),
}


def _prehash_msg(M, ctx, ph):
    oid, fn = _PH[ph]
    return b"\x01" + bytes([len(ctx)]) + ctx + oid + fn(M)


def hash_slh_sign(p, M, ctx, ph, sk, deterministic=False):   # Algorithm 23
    if len(ctx) > 255:
        raise ValueError("context string too long")
    if ph not in _PH:
        raise ValueError("unsupported pre-hash algorithm")
    addrnd = None if deterministic else os.urandom(p.n)
    return slh_sign_internal(p, _prehash_msg(M, ctx, ph), sk, addrnd)


def hash_slh_verify(p, M, sig, ctx, ph, pk):              # Algorithm 25
    if len(ctx) > 255:
        return False
    return slh_verify_internal(p, _prehash_msg(M, ctx, ph), sig, pk)
