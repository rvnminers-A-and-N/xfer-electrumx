#
# The seed's block signature (XSD1) and stamps (XVA1) of an Xfer coinbase,
# checked against the network's attestor key (lib/xfer_lottery.py,
# lib/secp256k1.py).
#
import ctypes
import ctypes.util
import struct
from types import SimpleNamespace

import pytest

from electrumx.lib import secp256k1 as ec
from electrumx.lib import xfer_lottery as xl
from electrumx.lib.coins import Xfer, XferTestnet, XferRegtest
from electrumx.lib.hash import sha256, ripemd160

SECRET = 0x1D2C3B4A59687786A5B4C3D2E1F00FEDCBA9876543210123456789ABCDEF0123
PUB = ec.serialize_pubkey(ec._affine(ec._mul(ec._jac(ec.G), SECRET)))


class Net(Xfer):
    '''An Xfer network whose attestor is the test key.'''
    XATTESTOR_PUB = PUB


def sign(digest, secret=SECRET, k=None, compressed=True):
    '''A compact signature as the node's CKey::SignCompact makes it (low s);
    k is fixed per digest here, which is fine for tests only.'''
    e = int.from_bytes(digest, 'big') % ec.N
    k = k or (int.from_bytes(sha256(digest + secret.to_bytes(32, 'big')), 'big') % ec.N)
    R = ec._affine(ec._mul(ec._jac(ec.G), k))
    r = R[0] % ec.N
    s = pow(k, ec.N - 2, ec.N) * (e + r * secret) % ec.N
    recid = (R[1] & 1) | (2 if R[0] >= ec.N else 0)
    if s > ec.N // 2:
        s, recid = ec.N - s, recid ^ 1
    return bytes([27 + recid + (4 if compressed else 0)]) + r.to_bytes(32, 'big') + s.to_bytes(32, 'big')


def push(b):
    if len(b) <= 0x4b:
        return bytes([len(b)]) + b
    if len(b) <= 0xff:
        return b'\x4c' + bytes([len(b)]) + b
    return b'\x4d' + struct.pack('<H', len(b)) + b


def op_return(*parts):
    return b'\x6a' + b''.join(push(p) for p in parts)


def p2pkh(b):
    return b'\x76\xa9\x14' + bytes([b]) * 20 + b'\x88\xac'


def h160(script):
    return ripemd160(sha256(script))


PREV = bytes(range(32))
HEIGHT = 140_001
PAY = [p2pkh(1), p2pkh(2)]
IDS = sorted(h160(s) for s in PAY)


def coinbase(*scripts, value=5000 * 10 ** 8):
    outs = [SimpleNamespace(value=value, pk_script=s) for s in PAY]
    outs += [SimpleNamespace(value=0, pk_script=s) for s in scripts]
    return SimpleNamespace(outputs=outs, witness=None)


def xhb1(ids=IDS):
    return op_return(b'XHB1' + struct.pack('<I', len(ids)) + b''.join(ids))


def xsd1(digest, **kw):
    return op_return(b'XSD1' + sign(digest, **kw))


def xva1(entries):
    body = b''
    for handle, ident, sig in entries:
        body += bytes([len(handle)]) + handle.encode() + ident + sig
    return op_return(b'XVA1' + struct.pack('<I', len(entries)) + body)


def test_recovery_returns_the_signing_key():
    for i in range(8):
        d = sha256(bytes([i]))
        assert ec.recover_compact(d, sign(d)) == PUB
        assert ec.recover_compact(d, sign(d, compressed=False)) == \
            ec.serialize_pubkey(ec.point_from_pubkey(PUB), compressed=False)
        assert ec.verify_compact(PUB, d, sign(d))
        assert not ec.verify_compact(PUB, d, sign(d, compressed=False))   # the node compares serialized keys


@pytest.mark.parametrize('sig', [
    b'', bytes(65), b'\x1f' + bytes(64),
    b'\x1f' + bytes(32) + (1).to_bytes(32, 'big'),                     # r = 0
    b'\x1f' + (1).to_bytes(32, 'big') + ec.N.to_bytes(32, 'big'),      # s = n
    b'\x23' + (1).to_bytes(32, 'big') * 2,                             # header out of range
])
def test_malformed_signatures_recover_nothing(sig):
    assert ec.recover_compact(sha256(b'x'), sig) is None


def test_attestor_key_of_every_network():
    assert ec.point_from_pubkey(Xfer.XATTESTOR_PUB) is not None
    assert XferTestnet.XATTESTOR_PUB == Xfer.XATTESTOR_PUB
    assert XferRegtest.XATTESTOR_PUB is None


def test_seed_signature_under_xhb1():
    d = xl.seed_digest(HEIGHT, PREV, IDS)
    assert d == sha256(b'xcoin-xsd-v1' + PREV + struct.pack('<I', HEIGHT) + b''.join(IDS))
    tx = coinbase(xhb1(), xsd1(d))
    res = xl.coinbase_lottery(Net, tx, HEIGHT, PREV)
    assert res['seed_signed'] and res['seed_signature'] == 'valid'
    # another height, parent, member set or key: refused
    assert xl.coinbase_lottery(Net, tx, HEIGHT + 1, PREV)['seed_signature'] == 'invalid'
    assert xl.coinbase_lottery(Net, tx, HEIGHT, PREV[::-1])['seed_signature'] == 'invalid'
    assert xl.coinbase_lottery(Net, coinbase(xhb1(IDS[:1]), xsd1(d)), HEIGHT, PREV)['seed_signature'] == 'invalid'
    assert xl.coinbase_lottery(Xfer, tx, HEIGHT, PREV)['seed_signature'] == 'invalid'
    # the ids in the order of the record, not as displayed
    rev = xl.seed_digest(HEIGHT, PREV, [i[::-1] for i in IDS])
    assert xl.coinbase_lottery(Net, coinbase(xhb1(), xsd1(rev)), HEIGHT, PREV)['seed_signature'] == 'invalid'


def test_seed_signature_under_xhb2():
    root, pot = sha256(b'seats'), 123_456_789
    d = xl.seed_digest_v2(HEIGHT, PREV, root, pot)
    assert d == sha256(b'xcoin-xsd-v2' + PREV + struct.pack('<I', HEIGHT) + root + struct.pack('<Q', pot))
    xhb2 = op_return(b'XHB2' + root + struct.pack('<Q', pot))
    res = xl.coinbase_lottery(Net, coinbase(xhb2, xsd1(d)), HEIGHT, PREV)
    assert res['open'] and res['seed_signature'] == 'valid'
    bad = op_return(b'XHB2' + root + struct.pack('<Q', pot + 1))
    assert xl.coinbase_lottery(Net, coinbase(bad, xsd1(d)), HEIGHT, PREV)['seed_signature'] == 'invalid'
    # a v1 digest under XHB2 is not the seed's word for it
    d1 = xl.seed_digest(HEIGHT, PREV, [])
    assert xl.coinbase_lottery(Net, coinbase(xhb2, xsd1(d1)), HEIGHT, PREV)['seed_signature'] == 'invalid'


def test_missing_none_and_unchecked():
    assert xl.coinbase_lottery(Net, coinbase(xhb1()), HEIGHT, PREV)['seed_signature'] == 'missing'
    assert xl.coinbase_lottery(Net, coinbase(), HEIGHT, PREV)['seed_signature'] == 'none'
    tx = coinbase(xhb1(), xsd1(xl.seed_digest(HEIGHT, PREV, IDS)))
    assert xl.coinbase_lottery(Net, tx)['seed_signature'] == 'unchecked'          # no height
    assert xl.coinbase_lottery(XferRegtest, tx, HEIGHT, PREV)['seed_signature'] == 'unchecked'
    assert 'stamps_valid' not in xl.coinbase_lottery(XferRegtest, tx, HEIGHT, PREV)


def test_stamps():
    a, b = IDS
    good = sign(xl.attest_digest(a, 'alice'))
    assert xl.attest_digest(a, 'alice') == sha256(b'xcoin-xva-v1' + a + b'alice')
    wrong_handle = sign(xl.attest_digest(b, 'mallory'))
    # the record keeps the handle as written; the digest uses it in lower case
    tx = coinbase(xhb1(), xva1([('Alice', a, good), ('bob', b, wrong_handle)]),
                  xsd1(xl.seed_digest(HEIGHT, PREV, IDS)))
    assert 'stamps_valid' not in xl.coinbase_lottery(Net, tx, HEIGHT, PREV)     # only on request
    res = xl.coinbase_lottery(Net, tx, HEIGHT, PREV, check_stamps=True)
    stamps = next(r for r in res['records'] if r['record'] == 'XVA1')['stamps']
    assert [(s['handle'], s['valid']) for s in stamps] == [('alice', True), ('bob', False)]
    assert res['stamps_valid'] == 1 and res['seed_signature'] == 'valid'
    assert {w['handle'] for w in res['winners'] if 'handle' in w} == {'alice', 'bob'}


def _libsecp256k1():
    name = ctypes.util.find_library('secp256k1')
    for cand in ([name] if name else []) + ['libsecp256k1.so', 'libsecp256k1.so.5', 'libsecp256k1.so.2',
                                             'libsecp256k1.so.0']:
        try:
            lib = ctypes.CDLL(cand)
            lib.secp256k1_ecdsa_sign_recoverable
            return lib
        except (OSError, AttributeError):
            continue
    return None


def test_against_libsecp256k1():
    '''RFC 6979 signatures from libsecp256k1 (the node's library) recover to the right key here.'''
    lib = _libsecp256k1()
    if lib is None:
        pytest.skip('libsecp256k1 with the recovery module is not installed')
    lib.secp256k1_context_create.restype = ctypes.c_void_p
    lib.secp256k1_context_create.argtypes = [ctypes.c_uint]
    ctx = lib.secp256k1_context_create(0x0201 | 0x0101)
    for i in range(16):
        digest = sha256(b'lib' + bytes([i]))
        sig = ctypes.create_string_buffer(65)
        assert lib.secp256k1_ecdsa_sign_recoverable(ctypes.c_void_p(ctx), sig, digest,
                                                    SECRET.to_bytes(32, 'big'), None, None) == 1
        out, recid = ctypes.create_string_buffer(64), ctypes.c_int()
        lib.secp256k1_ecdsa_recoverable_signature_serialize_compact(ctypes.c_void_p(ctx), out,
                                                                    ctypes.byref(recid), sig)
        compact = bytes([27 + 4 + recid.value]) + out.raw
        assert ec.recover_compact(digest, compact) == PUB
        bad = bytearray(compact)
        bad[40] ^= 1
        assert ec.recover_compact(digest, bytes(bad)) != PUB


def _ser_coinbase(tx):
    def var(n):
        return bytes([n]) if n < 0xfd else b'\xfd' + struct.pack('<H', n)
    out = struct.pack('<i', 1) + b'\x01' + bytes(32) + b'\xff' * 4 + var(4) + b'\x03\x01\x02\x03' + b'\xff' * 4
    out += var(len(tx.outputs))
    for o in tx.outputs:
        out += struct.pack('<q', o.value) + var(len(o.pk_script)) + o.pk_script
    return out + bytes(4)


def test_session_lottery_block_checks_the_seed():
    import asyncio
    from unittest.mock import AsyncMock, MagicMock
    from electrumx.server.session import ElectrumX

    a, b = IDS
    tx = coinbase(xhb1(), xva1([('alice', a, sign(xl.attest_digest(a, 'alice'))),
                                ('bob', b, sign(xl.attest_digest(a, 'bob')))]),
                  xsd1(xl.seed_digest(HEIGHT, PREV, IDS)))
    header = struct.pack('<i', 0x30000000) + PREV + bytes(32) + struct.pack('<III', 1_700_000_000, 0x1e00ffff, 7)
    raw = header + b'\x01' + _ser_coinbase(tx)
    s = object.__new__(ElectrumX)
    s.coin = Net
    s.session_mgr = MagicMock(raw_header=AsyncMock(return_value=header))
    s.session_mgr._lottery_cache = None
    s.daemon_request = AsyncMock(return_value=raw.hex())
    s.bump_cost = MagicMock()
    run = asyncio.new_event_loop().run_until_complete
    res = run(s.lottery_block(HEIGHT))
    assert res['seed_signature'] == 'valid' and res['height'] == HEIGHT and 'stamps_valid' not in res
    assert all('valid' not in st for r in res['records'] if r['record'] == 'XVA1' for st in r['stamps'])
    res = run(s.lottery_block(HEIGHT, True))
    assert res['seed_signature'] == 'valid' and res['stamps_valid'] == 1
    assert s.daemon_request.await_count == 2      # cached per block and check_stamps
    run(s.lottery_block(HEIGHT, True))
    assert s.daemon_request.await_count == 2
    # another parent: the signature fails
    s.session_mgr = MagicMock(raw_header=AsyncMock(return_value=header[:4] + bytes(32) + header[36:]))
    s.session_mgr._lottery_cache = None
    assert run(s.lottery_block(HEIGHT))['seed_signature'] == 'invalid'
    with pytest.raises(Exception):
        run(s.lottery_block(HEIGHT, 'yes'))
