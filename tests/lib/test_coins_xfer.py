#
# Tests of the Xfer coin classes in lib/coins.py
#
import struct

import pytest
import x16r_hash
import x16rv2_hash

from electrumx.lib.coins import (Coin, CoinError, Ravencoin, Xfer, XferRegtest,
                                 XferTestnet)
from electrumx.lib.hash import hash_to_hex_str, hex_str_to_hash

MERKLE = 'bacf268e26e66e3c7c3ac634652bc7765c5f6d97c796fe1b288d16b9f0e4b0b5'

# (class, nVersion, nTime) of each network's genesis, from the node's
# chainparams; nonce 1 and bits 0x207fffff on all three.
GENESIS = [
    (Xfer, 4, 1789197360),
    (XferTestnet, 2, 1537466400),
    (XferRegtest, 4, 1524179366),
]


def header(version, prev, merkle, ntime, bits=0x207fffff, nonce=1):
    return (struct.pack('<i', version) + prev + merkle +
            struct.pack('<III', ntime, bits, nonce))


def genesis_header(version, ntime):
    return header(version, bytes(32), hex_str_to_hash(MERKLE), ntime)


@pytest.mark.parametrize('coin,version,ntime', GENESIS)
def test_genesis_hash(coin, version, ntime):
    raw = genesis_header(version, ntime)
    assert len(raw) == 80
    assert hash_to_hex_str(coin.header_hash(raw)) == coin.GENESIS_HASH


@pytest.mark.parametrize('coin,version,ntime', GENESIS)
def test_genesis_same_under_x16r_and_x16rv2(coin, version, ntime):
    # The node hashes its genesis with X16R; main net's genesis time is
    # past the X16RV2 switch. A zero previous hash picks BLAKE for every
    # round, so both algorithms agree and height 0 needs no special case.
    raw = genesis_header(version, ntime)
    assert x16r_hash.getPoWHash(raw) == x16rv2_hash.getPoWHash(raw)
    assert hash_to_hex_str(x16r_hash.getPoWHash(raw)) == coin.GENESIS_HASH


def test_main_genesis_time_is_past_switch():
    assert GENESIS[0][2] >= Xfer.X16RV2_ACTIVATION_TIME
    assert GENESIS[1][2] < XferTestnet.X16RV2_ACTIVATION_TIME
    assert GENESIS[2][2] < XferRegtest.X16RV2_ACTIVATION_TIME


@pytest.mark.parametrize('coin', [Xfer, XferTestnet, XferRegtest])
def test_algorithm_by_time(coin):
    # A previous hash whose order selects Keccak, Luffa and SHA-512, where
    # X16RV2 runs Tiger first, so the two algorithms differ.
    prev = bytes(range(32))
    before = header(0x30000000, prev, bytes(32), coin.X16RV2_ACTIVATION_TIME - 1)
    after = header(0x30000000, prev, bytes(32), coin.X16RV2_ACTIVATION_TIME)
    assert x16r_hash.getPoWHash(after) != x16rv2_hash.getPoWHash(after)
    assert coin.header_hash(before) == x16r_hash.getPoWHash(before)
    assert coin.header_hash(after) == x16rv2_hash.getPoWHash(after)


@pytest.mark.parametrize('coin', [Xfer, XferTestnet, XferRegtest])
def test_no_kawpow_past_its_time(coin):
    # Past Ravencoin's KAWPOW time (and Xfer's own, 2100) the header is
    # still 80 bytes and still X16RV2.
    for ntime in (Ravencoin.KAWPOW_ACTIVATION_TIME, coin.KAWPOW_ACTIVATION_TIME):
        raw = header(0x30000000, bytes(range(32)), bytes(32), ntime)
        assert coin.header_hash(raw) == x16rv2_hash.getPoWHash(raw)


@pytest.mark.parametrize('coin', [Xfer, XferTestnet, XferRegtest])
@pytest.mark.parametrize('size', [0, 79, 81, 120])
def test_header_must_be_80_bytes(coin, size):
    with pytest.raises(CoinError):
        coin.header_hash(bytes(size))


@pytest.mark.parametrize('coin', [Xfer, XferTestnet, XferRegtest])
def test_80_byte_headers_at_every_height(coin):
    for height in (0, 1, 1219736, 10_000_000):
        assert coin.static_header_offset(height) == height * 80
        assert coin.static_header_len(height) == 80


@pytest.mark.parametrize('name,net,cls,port', [
    ('xfer', 'mainnet', Xfer, 38442),
    ('Xfer', 'testnet', XferTestnet, 48442),
    ('XFER', 'regtest', XferRegtest, 28442),
])
def test_lookup_and_ports(name, net, cls, port):
    assert Coin.lookup_coin_class(name, net) is cls
    assert cls.RPC_PORT == port
    assert cls.sanitize_url('u:p@127.0.0.1') == f'http://u:p@127.0.0.1:{port}/'


def test_ravencoin_unchanged():
    assert Coin.lookup_coin_class('Ravencoin', 'mainnet') is Ravencoin
    assert Ravencoin.static_header_offset(1219737) == 1219736 * 80 + 120


# hash160 = 20 bytes of 0x11; addresses made with each network's prefixes.
H160 = bytes([0x11]) * 20


@pytest.mark.parametrize('coin,p2pkh,p2sh', [
    (Xfer, 76, 139),
    (XferTestnet, 140, 200),
    (XferRegtest, 140, 200),
])
def test_addresses(coin, p2pkh, p2sh):
    from electrumx.lib.hash import Base58
    from electrumx.lib.script import ScriptPubKey
    a = Base58.encode_check(bytes([p2pkh]) + H160)
    s = Base58.encode_check(bytes([p2sh]) + H160)
    assert coin.pay_to_address_script(a) == ScriptPubKey.P2PKH_script(H160)
    assert coin.pay_to_address_script(s) == ScriptPubKey.P2SH_script(H160)
    if coin is Xfer:
        assert a.startswith('X') and s.startswith('x')
    else:
        assert a.startswith('y')
    # A Ravencoin address is not an Xfer one.
    with pytest.raises(CoinError):
        coin.pay_to_address_script(Base58.encode_check(bytes([60]) + H160))


def test_wif_and_extended_keys():
    assert Xfer.WIF_BYTE == bytes([204])
    assert XferTestnet.WIF_BYTE == XferRegtest.WIF_BYTE == bytes([247])
    assert Xfer.XPUB_VERBYTES == bytes.fromhex('0488B21E')
    assert XferRegtest.XPUB_VERBYTES == bytes.fromhex('043587CF')
