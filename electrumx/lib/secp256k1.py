# Copyright (c) 2026, the xfer-electrumx developers
#
# All rights reserved.
#
# See the file "LICENCE" for information about the copyright
# and warranty status of this software.

'''Public key recovery from a 65-byte compact signature (secp256k1), in Python.

The node's CPubKey::RecoverCompact: a header byte 27 + recid (+ 4 when the key is compressed),
then r and s, 32 bytes each, big-endian. The message is the 32-byte digest as it is.

Only for checking a handful of signatures per request (the seed's block signature and stamps);
nothing here is constant-time, and nothing here signs.
'''

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

# Points in Jacobian coordinates (X, Y, Z); None is the point at infinity.


def _double(p):
    if p is None:
        return None
    x, y, z = p
    if y == 0:
        return None
    s = 4 * x * y * y % P
    m = 3 * x * x % P
    x2 = (m * m - 2 * s) % P
    y2 = (m * (s - x2) - 8 * pow(y, 4, P)) % P
    return (x2, y2, 2 * y * z % P)


def _add(p, q):
    if p is None:
        return q
    if q is None:
        return p
    x1, y1, z1 = p
    x2, y2, z2 = q
    z1s, z2s = z1 * z1 % P, z2 * z2 % P
    u1, u2 = x1 * z2s % P, x2 * z1s % P
    s1, s2 = y1 * z2s * z2 % P, y2 * z1s * z1 % P
    if u1 == u2:
        return _double(p) if s1 == s2 else None
    h, r = (u2 - u1) % P, (s2 - s1) % P
    h2 = h * h % P
    h3 = h2 * h % P
    x3 = (r * r - h3 - 2 * u1 * h2) % P
    y3 = (r * (u1 * h2 - x3) - s1 * h3) % P
    return (x3, y3, h * z1 * z2 % P)


def _mul(p, k):
    out = None
    while k:
        if k & 1:
            out = _add(out, p)
        p = _double(p)
        k >>= 1
    return out


def _affine(p):
    if p is None:
        return None
    x, y, z = p
    zi = pow(z, P - 2, P)
    zi2 = zi * zi % P
    return (x * zi2 % P, y * zi2 * zi % P)


def _jac(a):
    return (a[0], a[1], 1)


def point_from_pubkey(pub):
    '''The affine point of a 33- or 65-byte SEC public key, or None.'''
    pub = bytes(pub)
    if len(pub) == 33 and pub[0] in (2, 3):
        x = int.from_bytes(pub[1:], 'big')
        if x >= P:
            return None
        y = pow((pow(x, 3, P) + 7) % P, (P + 1) // 4, P)
        if y * y % P != (pow(x, 3, P) + 7) % P:
            return None
        if y & 1 != pub[0] & 1:
            y = P - y
        return (x, y)
    if len(pub) == 65 and pub[0] == 4:
        x, y = int.from_bytes(pub[1:33], 'big'), int.from_bytes(pub[33:], 'big')
        if x >= P or y >= P or (y * y - x * x * x - 7) % P:
            return None
        return (x, y)
    return None


def serialize_pubkey(point, compressed=True):
    x, y = point
    if compressed:
        return bytes([2 + (y & 1)]) + x.to_bytes(32, 'big')
    return b'\x04' + x.to_bytes(32, 'big') + y.to_bytes(32, 'big')


def recover_compact(digest, sig):
    '''The public key (33 bytes if the signature says compressed, else 65) that made the compact
    signature sig over the 32-byte digest, or None if there is none.'''
    digest, sig = bytes(digest), bytes(sig)
    if len(digest) != 32 or len(sig) != 65:
        return None
    header = sig[0]
    if not 27 <= header <= 34:
        return None
    recid = (header - 27) & 3
    compressed = header - 27 >= 4
    r = int.from_bytes(sig[1:33], 'big')
    s = int.from_bytes(sig[33:], 'big')
    if not (0 < r < N and 0 < s < N):
        return None
    x = r + (recid >> 1) * N
    if x >= P:
        return None
    rhs = (pow(x, 3, P) + 7) % P
    y = pow(rhs, (P + 1) // 4, P)
    if y * y % P != rhs:
        return None
    if y & 1 != recid & 1:
        y = P - y
    e = int.from_bytes(digest, 'big') % N
    ri = pow(r, N - 2, N)
    # Q = r^-1 (s R - e G)
    q = _add(_mul((x, y, 1), s * ri % N), _mul(_jac(G), (-e * ri) % N))
    q = _affine(q)
    if q is None:
        return None
    return serialize_pubkey(q, compressed)


def verify_compact(pub, digest, sig):
    '''Does the compact signature over digest recover to exactly pub (the node compares the
    serialized keys, so a compressed key needs the compressed flag)?'''
    rec = recover_compact(digest, sig)
    return rec is not None and rec == bytes(pub)
