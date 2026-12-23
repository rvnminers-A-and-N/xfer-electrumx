# Copyright (c) 2026, the xfer-electrumx developers
#
# All rights reserved.
#
# See the file "LICENCE" for information about the copyright
# and warranty status of this software.

'''Xfer's lottery records, as x-coin 1.0.35 writes them.

Each record is the first push of an OP_RETURN output (src/lottery.h,
src/lottery.cpp and src/assets/xaccount.h of x-coin):

  XHB1 | n u32 LE | n x 20-byte id        the draw's members (a coinbase)
  XHB2 | 32-byte root | pot u64 LE         the open lottery's seats (a coinbase)
  XVA1 | n u32 LE | n x {u8 len, handle, 20-byte id, 65-byte stamp}
                                          the seed's stamps, one per X handle
  XSD1 | 65-byte signature                 the seed's signature of the block
  XID1 | handle [, XPF1 proof as a second push]
                                          an X account's claim of its root asset

An id is Hash160 of a payout script, shown as the node prints a uint160
(byte-reversed hex).  Under the open lottery (XHB2) the seats and the line
are kept in the coinbase's witness: a 32-byte item, then the state body cut
into 520-byte items.

The seed signs each block's draw with the attestor key the node has in
its chain parameters (main and test net; regtest has none):

  XSD1 under XHB1: SHA256("xcoin-xsd-v1" || prev block hash || height u32 LE
                   || the XHB1 ids, as written)
  XSD1 under XHB2: SHA256("xcoin-xsd-v2" || prev block hash || height u32 LE
                   || the XHB2 root || the pot u64 LE)
  an XVA1 stamp:   SHA256("xcoin-xva-v1" || the id || the handle, lower case)

(src/lottery.cpp: SeedBlockDigest, SeedDigestV2, AttestDigest.)  With the
block's height and previous hash, coinbase_lottery recovers the key from
each signature and compares it with the coin's XATTESTOR_PUB.  The node
already refused any block where these fail, so on a server's own chain
they hold; a wallet that wants the seed's word, not the server's, checks
the same with the coinbase and its merkle branch (the same digests).
'''

import struct

from electrumx.lib.hash import sha256, hash_to_hex_str, Base58
from electrumx.lib import hash as lib_hash
from electrumx.lib.ripemd160 import ripemd160 as _py_ripemd160
from electrumx.lib import secp256k1


def ripemd160(x):
    '''RIPEMD-160 from OpenSSL, or in Python where OpenSSL 3 left it out.'''
    try:
        return lib_hash.ripemd160(x)
    except ValueError:
        return _py_ripemd160(bytes(x))

SEED_DIGEST_MAGIC = b'xcoin-xsd-v1'
SEED_DIGEST_MAGIC_V2 = b'xcoin-xsd-v2'
ATTEST_DIGEST_MAGIC = b'xcoin-xva-v1'

RECORD_MEMBERS = b'XHB1'
RECORD_OPEN = b'XHB2'
RECORD_STAMPS = b'XVA1'
RECORD_SEED_SIG = b'XSD1'
RECORD_IDENTITY = b'XID1'
CLAIM_PROOF_MAGIC = b'XPF1'

# The bounds the node holds the records to.
MAX_LOTTERY_IDS = 1024
MAX_X_HANDLE = 32
COMPACT_SIG_SIZE = 65
CLAIM_PROOF_SIZE = 4 + 1 + 1 + 8 + 4 + COMPACT_SIG_SIZE
MAX_MONEY = 21_000_000_000 * 100_000_000
SEAT_STACK_ITEM_SIZE = 520

# An identity claim spends a dummy outpoint that is never in the UTXO set:
# hash SHA256d("xcoin-xid-vin-v1" || handle), index 'XID1' as a u32.
XID_DUMMY_INDEX = 0x58494431

OP_RETURN = 0x6a
_ZERO_HASH = bytes(32)


def is_identity_claim_input(prev_hash, prev_idx):
    '''True for the dummy input of an X account's identity claim.

    No transaction can have 0x58494431 outputs, so on any chain this index
    never names a real coin.
    '''
    return prev_idx == XID_DUMMY_INDEX and bytes(prev_hash) != _ZERO_HASH


def op_return_pushes(script):
    '''The pushes of an OP_RETURN script, or None for any other script or
    one with an opcode that is not a push.'''
    script = bytes(script)
    if not script or script[0] != OP_RETURN:
        return None
    out = []
    i, end = 1, len(script)
    while i < end:
        op = script[i]
        i += 1
        if op <= 0x4b:
            n = op
        elif op == 0x4c and i + 1 <= end:
            n, i = script[i], i + 1
        elif op == 0x4d and i + 2 <= end:
            n, i = struct.unpack_from('<H', script, i)[0], i + 2
        elif op == 0x4e and i + 4 <= end:
            n, i = struct.unpack_from('<I', script, i)[0], i + 4
        else:
            return None
        if i + n > end:
            return None
        out.append(script[i:i + n])
        i += n
    return out


def reversed_hex(b):
    return bytes(reversed(b)).hex()


def x_handle(b):
    '''An X handle as shown: 1 to 32 letters, digits or underscores, lower
    case, without a leading @; None for anything else.'''
    if len(b) > MAX_X_HANDLE:
        return None
    try:
        s = b.decode('ascii')
    except UnicodeDecodeError:
        return None
    s = s[1:] if s.startswith('@') else s
    s = s.lower()
    if not s or not all(c.isascii() and (c.isalnum() or c == '_') for c in s):
        return None
    return s


def lottery_id(script):
    '''The id of a payout script: its Hash160, as the node prints it.'''
    return reversed_hex(ripemd160(sha256(bytes(script))))


def _count(d):
    if len(d) < 8:
        return None
    n = struct.unpack_from('<I', d, 4)[0]
    return n if n <= MAX_LOTTERY_IDS else None


def decode_record(script):
    '''Decode one lottery record from an output script; None if the script
    is not one the node would write.'''
    pushes = op_return_pushes(script)
    if not pushes or len(pushes[0]) < 4:
        return None
    d = pushes[0]
    magic = bytes(d[:4])
    if magic not in (RECORD_MEMBERS, RECORD_OPEN, RECORD_STAMPS, RECORD_SEED_SIG,
                     RECORD_IDENTITY):
        return None
    rec = {'record': magic.decode()}
    if magic == RECORD_MEMBERS:
        n = _count(d)
        if n is None or len(d) != 8 + 20 * n:
            return None
        rec['members'] = [reversed_hex(d[8 + 20 * i:28 + 20 * i]) for i in range(n)]
    elif magic == RECORD_OPEN:
        if len(d) != 4 + 32 + 8:
            return None
        pot = struct.unpack_from('<Q', d, 36)[0]
        if pot > MAX_MONEY:
            return None
        rec['root'] = reversed_hex(d[4:36])
        rec['pot'] = pot
    elif magic == RECORD_STAMPS:
        n = _count(d)
        if n is None:
            return None
        stamps = []
        off = 8
        for _ in range(n):
            if off >= len(d):
                return None
            hlen = d[off]
            off += 1
            if not 1 <= hlen <= MAX_X_HANDLE or off + hlen + 20 + COMPACT_SIG_SIZE > len(d):
                return None
            handle = x_handle(d[off:off + hlen])
            if handle is None:
                return None
            off += hlen
            stamps.append({
                'handle': handle,
                'id': reversed_hex(d[off:off + 20]),
                'stamp': d[off + 20:off + 20 + COMPACT_SIG_SIZE].hex(),
            })
            off += 20 + COMPACT_SIG_SIZE
        if off != len(d):
            return None
        rec['stamps'] = stamps
    elif magic == RECORD_SEED_SIG:
        if len(d) != 4 + COMPACT_SIG_SIZE:
            return None
        rec['signature'] = d[4:].hex()
    else:  # RECORD_IDENTITY
        handle = x_handle(d[4:])
        if handle is None:
            return None
        rec['handle'] = handle
        rec['proof'] = (len(pushes) > 1 and len(pushes[1]) == CLAIM_PROOF_SIZE
                        and bytes(pushes[1][:4]) == CLAIM_PROOF_MAGIC)
    return rec


def read_seats(witness):
    '''Read the open lottery's seats and line from a coinbase input's
    witness stack (a list of bytes).

    Returns (seats, line, error): error is None or says what is wrong.'''
    seats, line = [], []
    if not witness:
        return seats, line, None
    if len(witness[0]) != 32:
        return [], [], "the coinbase's witness does not start with its 32-byte item"
    items = witness[1:]
    for i, item in enumerate(items):
        if not item or len(item) > SEAT_STACK_ITEM_SIZE or (
                i + 1 < len(items) and len(item) != SEAT_STACK_ITEM_SIZE):
            return [], [], 'the seats are not cut into 520-byte items'
    body = b''.join(bytes(item) for item in items)
    off = 0
    while off < len(body):
        tag = body[off]
        off += 1
        fixed = 20 + 4
        if tag == 1:
            fixed += 5
        elif tag != 2:
            return [], [], f'a seat of unknown kind {tag}'
        if off + fixed + 1 > len(body):
            return [], [], 'the seats end early'
        seat = {'id': reversed_hex(body[off:off + 20])}
        off += 20
        if tag == 1:
            if body[off] > 1:
                return [], [], "a seat's verified flag is neither 0 nor 1"
            seat['verified'] = body[off] == 1
            seat['seated_at'] = struct.unpack_from('<I', body, off + 1)[0]
            off += 5
        else:
            seat['verified'] = False
        seat['last_heard'] = struct.unpack_from('<I', body, off)[0]
        off += 4
        hlen = body[off]
        off += 1
        if not 1 <= hlen <= MAX_X_HANDLE or off + hlen + 2 > len(body):
            return [], [], "a seat's handle is out of bounds"
        handle = x_handle(body[off:off + hlen])
        if handle is None:
            return [], [], "a seat's handle is not an X handle"
        seat['handle'] = handle
        off += hlen
        slen = struct.unpack_from('<H', body, off)[0]
        off += 2
        if not 1 <= slen <= SEAT_STACK_ITEM_SIZE or off + slen > len(body):
            return [], [], "a seat's script is out of bounds"
        script = body[off:off + slen]
        if lottery_id(script) != seat['id']:
            return [], [], "a seat's id is not its script's"
        seat['script'] = script.hex()
        off += slen
        (seats if tag == 1 else line).append(seat)
    return seats, line, None


def seed_digest(height, prev_hash, ids):
    '''What the seed signs under XHB1 (SeedBlockDigest).  prev_hash and the
    20-byte ids in their internal byte order, as in the header and record.'''
    return sha256(SEED_DIGEST_MAGIC + bytes(prev_hash) + struct.pack('<I', height & 0xffffffff)
                  + b''.join(bytes(i) for i in ids))


def seed_digest_v2(height, prev_hash, root, pot):
    '''What the seed signs under XHB2 (SeedDigestV2).'''
    return sha256(SEED_DIGEST_MAGIC_V2 + bytes(prev_hash) + struct.pack('<I', height & 0xffffffff)
                  + bytes(root) + struct.pack('<Q', pot))


def attest_digest(ident, handle):
    '''What the seed signs for an X handle's stamp (AttestDigest).'''
    return sha256(ATTEST_DIGEST_MAGIC + bytes(ident) + handle.encode('ascii'))


def _raw(rev_hex):
    return bytes.fromhex(rev_hex)[::-1]


def check_signatures(coin, records, height, prev_hash, check_stamps=False):
    '''Check the seed's block signature, and with check_stamps its stamps,
    among a coinbase's decoded records.  Returns (seed_signature,
    stamps_checked) where seed_signature is 'valid', 'invalid', 'missing'
    (a draw without XSD1), 'none' (no draw in this coinbase) or 'unchecked'
    (no attestor key for this network, or no height and previous hash).
    Each stamp gets 'valid' when they are checked.  A key recovery takes
    some milliseconds in Python, and a block can carry up to 1024 stamps,
    so stamps are checked only on request.'''
    pub = getattr(coin, 'XATTESTOR_PUB', None)
    by_kind = {}
    for rec in records:
        by_kind.setdefault(rec['record'], rec)
    draw = by_kind.get(RECORD_OPEN.decode()) or by_kind.get(RECORD_MEMBERS.decode())
    if not pub or height is None or prev_hash is None or len(prev_hash) != 32:
        return 'unchecked', False
    for rec in records:
        if check_stamps and rec['record'] == RECORD_STAMPS.decode():
            for stamp in rec['stamps']:
                stamp['valid'] = secp256k1.verify_compact(
                    pub, attest_digest(_raw(stamp['id']), stamp['handle']), bytes.fromhex(stamp['stamp']))
    if draw is None:
        return 'none', check_stamps
    sig = by_kind.get(RECORD_SEED_SIG.decode())
    if sig is None:
        return 'missing', check_stamps
    if draw['record'] == RECORD_OPEN.decode():
        digest = seed_digest_v2(height, prev_hash, _raw(draw['root']), draw['pot'])
    else:
        digest = seed_digest(height, prev_hash, [_raw(m) for m in draw['members']])
    ok = secp256k1.verify_compact(pub, digest, bytes.fromhex(sig['signature']))
    return ('valid' if ok else 'invalid'), check_stamps


def script_address(coin, script):
    '''The address of a P2PKH or P2SH script (an asset suffix allowed after
    a P2PKH), or None.'''
    script = bytes(script)
    if (len(script) >= 25 and script[:3] == b'\x76\xa9\x14' and script[23:25] == b'\x88\xac'
            and (len(script) == 25 or script[25] == 0xc0)):
        return Base58.encode_check(coin.P2PKH_VERBYTE + script[3:23])
    if len(script) == 23 and script[:2] == b'\xa9\x14' and script[22] == 0x87:
        return Base58.encode_check(coin.P2SH_VERBYTES[0] + script[2:22])
    return None


def coinbase_lottery(coin, tx, height=None, prev_hash=None, check_stamps=False):
    '''What an Xfer coinbase says of its draw.

    tx is a deserialized transaction (electrumx.lib.tx.Tx).  Values are in
    base units (satoshis).  With the block's height and previous block hash
    (internal byte order, as in the header) the seed's signature and stamps
    is checked, and with check_stamps the stamps (check_signatures).'''
    records = []
    handles = {}
    result = {
        'records': records,
        'winners': [],
        'members': 0,
        'stamped': 0,
        'seed_signed': False,
        'open': False,
    }
    for n, txout in enumerate(tx.outputs):
        rec = decode_record(txout.pk_script)
        if rec is None:
            continue
        rec['n'] = n
        records.append(rec)
        kind = rec['record'].encode()
        if kind == RECORD_MEMBERS:
            result['members'] = len(rec['members'])
        elif kind == RECORD_STAMPS:
            result['stamped'] = len(rec['stamps'])
            for stamp in rec['stamps']:
                handles[stamp['id']] = stamp['handle']
        elif kind == RECORD_SEED_SIG:
            result['seed_signed'] = True
        elif kind == RECORD_OPEN:
            result['open'] = True
            result['pot'] = rec['pot']
            result['root'] = rec['root']
    result['seed_signature'], checked = check_signatures(coin, records, height, prev_hash, check_stamps)
    if checked:
        result['stamps_valid'] = sum(1 for rec in records if rec['record'] == RECORD_STAMPS.decode()
                                     for stamp in rec['stamps'] if stamp.get('valid'))
    if result['open']:
        witness = tx.witness[0] if tx.witness else []
        seats, line, error = read_seats([bytes.fromhex(item) if isinstance(item, str) else bytes(item)
                                         for item in witness])
        result['seats'], result['line'] = seats, line
        if error:
            result['seats_error'] = error
        for seat in seats + line:
            handles[seat['id']] = seat['handle']
    for n, txout in enumerate(tx.outputs):
        script = bytes(txout.pk_script)
        if txout.value <= 0 or not script or script[0] == OP_RETURN:
            continue
        ident = lottery_id(script)
        winner = {'n': n, 'value': txout.value, 'id': ident}
        address = script_address(coin, script)
        if address:
            winner['address'] = address
        if ident in handles:
            winner['handle'] = handles[ident]
        result['winners'].append(winner)
    return result


def block_lottery(coin, txs, tx_hashes, height=None, prev_hash=None, check_stamps=False):
    '''The lottery records of a block: its coinbase's draw, and the X
    account claims (XID1) among its other transactions.'''
    result = coinbase_lottery(coin, txs[0], height, prev_hash, check_stamps)
    result['coinbase_txid'] = hash_to_hex_str(tx_hashes[0])
    claims = []
    for tx, tx_hash in zip(txs[1:], tx_hashes[1:]):
        for n, txout in enumerate(tx.outputs):
            rec = decode_record(txout.pk_script)
            if rec and rec['record'] == RECORD_IDENTITY.decode():
                claims.append({'txid': hash_to_hex_str(tx_hash), 'n': n,
                               'handle': rec['handle'], 'proof': rec['proof']})
    result['claims'] = claims
    return result
