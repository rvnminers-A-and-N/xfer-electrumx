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


# Genesis and 8 blocks from an Xfer 1.0.35 regtest node (-xoauthmock, no
# peers): (block hash, header). Blocks 1-8 carry 2026 times, so X16RV2.
REGTEST_HEADERS = [
    ('1dc800dace1cc1222e03ba3c7852f60d379539074bba923599d0458aeba2b2e4', '040000000000000000000000000000000000000000000000000000000000000000000000b5b0e4f0b9168d281bfe96c7976d5f5c76c72b6534c63a7c3c6ee6268e26cfbaa621d95affff7f2001000000'),
    ('21831d942a7d1cc639cffe6f2c952492f89d6ca90c4bf984c144980bdca8ccb2', '00000030e4b2a2eb8a45d0993592ba4b073995370df652783cba032e22c11cceda00c81dc3d7c12fb7931c754fa095304176a2b918725c1a4424883ec945d85047f1ba5cb4c4296bffff7f2000000000'),
    ('cf11548a190f185183923f08dd8cc918b2034aee70265282454672bcb1f44d2a', '00000030b2cca8dc0b9844c184f94b0ca96c9df89224952c6ffecf39c61c7d2a941d8321c666790c9b126fbb949d6e9440a289e5f66d075dd65b0a226b943432697c7ceeb5c4296bffff7f2000000000'),
    ('ae618e5989be763ca26732b115c6a4ccbc7251a6fe28e9ef14ccb9ae04facf98', '000000302a4df4b1bc72464582522670ee4a03b218c98cdd083f928351180f198a5411cff848a078a1fdc5325bd2c3b5a9670cd79a9c4987f106c0431087b923fef7cf86b5c4296bffff7f2000000000'),
    ('581d7a60f4546da2fa53c6b20a4254823aa5c7c7698d3092bec813f87a29bb79', '0000003098cffa04aeb9cc14efe928fea65172bccca4c615b13267a23c76be89598e61ae7a3d4c9cbcb3087292f14809f09b4772dc3aada89b2fd3ef68ff51603fca3d00b6c4296bffff7f2000000000'),
    ('7dec5aaf4fecd65c9c25ddac9f8bc1d0c3e9a7972dde8ff85817841ddd4d27cd', '0000003079bb297af813c8be92308d69c7c7a53a8254420ab2c653faa26d54f4607a1d580a12818b1b4a1ceea9e49a56b3b4235696e6b66c1f12e58a8626dc4729ea322cb6c4296bffff7f2000000000'),
    ('740170e2c83df184c9edf0a68f4cd66d08e04eba8dbd5e204118af4f2bdeb38f', '00000030cd274ddd1d841758f88fde2d97a7e9c3d0c18b9facdd259c5cd6ec4faf5aec7de156db78ea44295cf93315703336c944193caabc98dc156c4126cc1fde1e4acfb6c4296bffff7f2000000000'),
    ('3d2a22b5371c998a21421543c59c3ef7d0109ef8b629550d58a2b62958c92488', '000000308fb3de2b4faf1841205ebd8dba4ee0086dd64c8fa6f0edc984f13dc8e27001747c27724879647a18911acc0058160ce7c79c09ce4b795e891e7f48d777f0bb9bb6c4296bffff7f2000000000'),
    ('eef65b760a1fd29a9b8056c988095bf825e48960a163b8b9570d479bba55f916', '000000308824c95829b6a2580d5529b6f89e10d0f73e9cc5431542218a991c37b5222a3d5028ec8c87584d4d5304a14693c6b6120a7d7fe2552ad9d1ad603aebd81e3ffcb7c4296bffff7f2000000000'),
]


def test_regtest_node_headers():
    prev = bytes(32)
    for i, (block_hash, raw_hex) in enumerate(REGTEST_HEADERS):
        raw = bytes.fromhex(raw_hex)
        assert XferRegtest.header_prevhash(raw) == prev
        assert hash_to_hex_str(XferRegtest.header_hash(raw)) == block_hash
        prev = hex_str_to_hash(block_hash)
    assert REGTEST_HEADERS[0][0] == XferRegtest.GENESIS_HASH
