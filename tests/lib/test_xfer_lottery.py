#
# Tests of Xfer's lottery records (lib/xfer_lottery.py) and of the identity
# claim's dummy input (lib/tx.py)
#
import json
import os
import struct

import pytest

from electrumx.lib import xfer_lottery as xl
from electrumx.lib.coins import XferRegtest, Xfer
from electrumx.lib.hash import hash_to_hex_str, sha256, ripemd160
from electrumx.lib.tx import Deserializer

HERE = os.path.dirname(__file__)
with open(os.path.join(HERE, 'xfer_regtest.json')) as f:
    REC = json.load(f)

# The mocked account's payout id, as the node prints it.
NFTRVN_ID = '24ac0ea681db67b466a8f2d54d032501cd1c54b8'


def tx_of(hex_str):
    tx, tx_hash = Deserializer(bytes.fromhex(hex_str)).read_tx_and_hash()
    return tx, tx_hash


def push(b):
    if len(b) <= 0x4b:
        return bytes([len(b)]) + b
    if len(b) <= 0xff:
        return b'\x4c' + bytes([len(b)]) + b
    return b'\x4d' + struct.pack('<H', len(b)) + b


def op_return(*parts):
    return b'\x6a' + b''.join(push(p) for p in parts)


def u32(n):
    return struct.pack('<I', n)


def p2pkh(b):
    return b'\x76\xa9\x14' + bytes([b]) * 20 + b'\x88\xac'


def h160(script):
    return ripemd160(sha256(script))


def test_coinbase_before_the_open_lottery():
    tx, tx_hash = tx_of(REC['coinbase_6'])
    res = xl.coinbase_lottery(XferRegtest, tx)
    assert res['members'] == 1
    assert res['records'][0] == {'record': 'XHB1', 'members': [NFTRVN_ID], 'n': 1}
    assert res['open'] is False and res['seed_signed'] is False
    assert res['winners'] == [{'n': 0, 'value': 5000 * 100_000_000, 'id': NFTRVN_ID,
                               'address': 'yWJA2FWase1wxyeKx4uGw9SQaZ4gnH3X6x'}]


def test_coinbase_under_the_open_lottery_reads_its_seats():
    tx, tx_hash = tx_of(REC['coinbase_126'])
    assert hash_to_hex_str(tx_hash) == REC['coinbase_126_txid']
    res = xl.coinbase_lottery(XferRegtest, tx)
    assert res['open'] is True and res['pot'] == 0
    assert 'seats_error' not in res
    seat, = res['seats']
    assert seat['id'] == NFTRVN_ID and seat['handle'] == 'nftrvn'
    assert seat['verified'] is True and seat['seated_at'] == 120 and seat['last_heard'] == 126
    assert seat['script'].startswith('76a914')
    assert res['line'] == []
    assert res['winners'][0]['handle'] == 'nftrvn'


def test_identity_claim_and_its_dummy_input():
    tx, tx_hash = tx_of(REC['claim'])
    assert hash_to_hex_str(tx_hash) == REC['claim_txid']
    txin, = tx.inputs
    assert not txin.is_generation()
    assert txin.spends_no_coin()
    assert xl.is_identity_claim_input(txin.prev_hash, txin.prev_idx)
    rec = xl.decode_record(tx.outputs[0].pk_script)
    assert rec == {'record': 'XID1', 'handle': 'nftrvn', 'proof': False}
    # A block with the claim lists it.
    cb, cb_hash = tx_of(REC['coinbase_6'])
    res = xl.block_lottery(XferRegtest, [cb, tx], [cb_hash, tx_hash])
    assert res['claims'] == [{'txid': REC['claim_txid'], 'n': 0, 'handle': 'nftrvn', 'proof': False}]
    assert res['coinbase_txid'] == hash_to_hex_str(cb_hash)


def test_ordinary_inputs_spend_coins():
    tx, _ = tx_of(REC['claim'])
    txin = tx.inputs[0]
    real = txin._replace(prev_idx=1)
    assert not real.spends_no_coin()
    null = txin._replace(prev_hash=bytes(32))
    assert not null.spends_no_coin()
    cb, _ = tx_of(REC['coinbase_6'])
    assert cb.inputs[0].spends_no_coin()


def test_seed_stamps_signature_and_a_claim_proof():
    alice, bob = p2pkh(0x11), p2pkh(0x22)
    sig = b'\xab' * 65
    members = b'XHB1' + u32(2) + h160(alice) + h160(bob)
    stamps = (b'XVA1' + u32(2) + bytes([5]) + b'Alice' + h160(alice) + sig
              + bytes([4]) + b'@bob' + h160(bob) + sig)
    rec = xl.decode_record(op_return(members))
    assert rec['members'] == [h160(alice)[::-1].hex(), h160(bob)[::-1].hex()]
    rec = xl.decode_record(op_return(stamps))
    assert [s['handle'] for s in rec['stamps']] == ['alice', 'bob']
    assert rec['stamps'][0]['id'] == h160(alice)[::-1].hex()
    assert rec['stamps'][0]['stamp'] == sig.hex()
    rec = xl.decode_record(op_return(b'XSD1' + sig))
    assert rec == {'record': 'XSD1', 'signature': sig.hex()}
    proof = b'XPF1' + bytes([1, 0]) + bytes(12) + sig
    rec = xl.decode_record(op_return(b'XID1NFTRVN', proof))
    assert rec == {'record': 'XID1', 'handle': 'nftrvn', 'proof': True}
    assert xl.script_address(Xfer, alice).startswith('X')


@pytest.mark.parametrize('script', [
    b'\x51' + op_return(b'XSD1' + bytes(65))[1:],
    b'\x6a',
    b'\x6a\x03XHB',
    b'\x6a\x51',
    b'\x6a\x05X',
    b'\x6a\x4c',
    b'\x6a\x4d\x01',
    b'\x6a\x4e\x01\x00',
    op_return(b'XHB9' + u32(0)),
    op_return(b'XHB1\x01'),
    op_return(b'XHB1' + u32(1025)),
    op_return(b'XHB1' + u32(2) + bytes(20)),
    op_return(b'XHB2' + bytes(39)),
    op_return(b'XHB2' + bytes(32) + struct.pack('<Q', xl.MAX_MONEY + 1)),
    op_return(b'XVA1' + u32(1025)),
    op_return(b'XVA1' + u32(1)),
    op_return(b'XVA1' + u32(1) + b'\x00' + bytes(20) + bytes(65)),
    op_return(b'XVA1' + u32(1) + bytes([33]) + b'a' * 33 + bytes(20) + bytes(65)),
    op_return(b'XVA1' + u32(1) + b'\x01a' + bytes(20) + bytes(64)),
    op_return(b'XVA1' + u32(1) + b'\x02a ' + bytes(20) + bytes(65)),
    op_return(b'XVA1' + u32(1) + b'\x01a' + bytes(20) + bytes(65) + b'\x00'),
    op_return(b'XSD1' + bytes(64)),
    op_return(b'XID1'),
    op_return(b'XID1' + b'a' * 33),
    op_return(b'XID1@'),
])
def test_malformed_records_are_not_decoded(script):
    assert xl.decode_record(script) is None


def test_no_stamps_is_a_record():
    assert xl.decode_record(op_return(b'XVA1' + u32(0))) == {'record': 'XVA1', 'stamps': []}


def seat_bytes(tag, script, verified, seated_at, last_heard, handle):
    out = bytes([tag]) + h160(script)
    if tag == 1:
        out += bytes([1 if verified else 0]) + u32(seated_at)
    out += u32(last_heard) + bytes([len(handle)]) + handle + struct.pack('<H', len(script)) + script
    return out


def test_seats_across_witness_items():
    seats = b''.join(seat_bytes(1, p2pkh(i), True, 120, 130, b'user%d' % i) for i in range(20))
    line = seat_bytes(2, p2pkh(99), False, 0, 131, b'@Waiting')
    body = seats + line
    items = [bytes(32)] + [body[i:i + 520] for i in range(0, len(body), 520)]
    got_seats, got_line, err = xl.read_seats(items)
    assert err is None
    assert len(got_seats) == 20 and got_seats[3]['handle'] == 'user3'
    assert got_line == [{'id': h160(p2pkh(99))[::-1].hex(), 'verified': False, 'last_heard': 131,
                         'handle': 'waiting', 'script': p2pkh(99).hex()}]


@pytest.mark.parametrize('items,err', [
    ([bytes(31)], "the coinbase's witness does not start with its 32-byte item"),
    ([bytes(32), b'\x01' * 10, b'\x01'], 'the seats are not cut into 520-byte items'),
    ([bytes(32), b'\x03' + bytes(40)], 'a seat of unknown kind 3'),
    ([bytes(32), b'\x01' + bytes(10)], 'the seats end early'),
    ([bytes(32), seat_bytes(1, p2pkh(1), True, 1, 2, b'a')[:21] + b'\x02'
      + seat_bytes(1, p2pkh(1), True, 1, 2, b'a')[22:]], "a seat's verified flag is neither 0 nor 1"),
    ([bytes(32), seat_bytes(1, p2pkh(1), True, 1, 2, b'a b')], "a seat's handle is not an X handle"),
    ([bytes(32), seat_bytes(1, p2pkh(1), True, 1, 2, b'a').replace(h160(p2pkh(1)), bytes(20))],
     "a seat's id is not its script's"),
])
def test_bad_seats_say_why(items, err):
    assert xl.read_seats(items) == ([], [], err)


def test_no_witness_means_no_seats():
    assert xl.read_seats([]) == ([], [], None)


def test_python_ripemd160_matches_the_vectors():
    from electrumx.lib.ripemd160 import ripemd160 as py
    assert py(b'').hex() == '9c1185a5c5e9fc54612808977ee8f548b2258d31'
    assert py(b'abc').hex() == '8eb208f7e05d987a9b044a8e98c6b087f15a0bfc'
    assert py(b'message digest').hex() == '5d0689ef49d2fae572b881b123a85ffa21595f36'
    assert py(b'a' * 1000) == xl.ripemd160(b'a' * 1000)


def test_lottery_ids_without_openssl_ripemd160(monkeypatch):
    from electrumx.lib import hash as lib_hash

    def refuse(x):
        raise ValueError('unsupported hash type ripemd160')
    monkeypatch.setattr(lib_hash, 'ripemd160', refuse)
    tx, _ = tx_of(REC['coinbase_6'])
    assert xl.coinbase_lottery(XferRegtest, tx)['winners'][0]['id'] == NFTRVN_ID
