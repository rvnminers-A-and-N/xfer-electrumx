#!/usr/bin/env python3
"""The asset side of the server against an xcoind on regtest, on loopback only.

    XCOIND=/path/to/xcoind python3 contrib/xfer/regtest_assets.py

xcoind (-regtest -listen=0 -connect=0, RPC on 127.0.0.1) and this server start
and stop inside this script; nothing is left running. The chain: an identity
root claimed with a mock X sign-in, a sub-asset with an IPFS hash, a unique
token, transfers, a reissue. The checks compare the server's answers with the
node's own RPCs:

  - get_meta of the root, its owner token, the sub-asset and the unique token;
    get_meta_history after the reissue; get_assets_with_prefix;
    list_addresses_by_asset;
  - scripthash.get_balance / listunspent / get_history with and without assets;
  - an asset transfer in the mempool (get_mempool, get_balance unconfirmed,
    asset.subscribe notification), broadcast through the server;
  - transaction.get and get_merkle against the block's merkle root;
  - a reorg that drops the reissue: the supply goes back, and comes back again.
Exit status 0 when every check passes.
"""
import base64
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..'))
sys.path.insert(0, ROOT)
from electrumx.lib.coins import XferRegtest  # noqa: E402
from electrumx.lib.hash import hash_to_hex_str  # noqa: E402

XCOIND = os.environ.get('XCOIND') or sys.exit('set XCOIND to an xcoind binary')
RP, EP = int(os.environ.get('RPC_PORT', 28972)), int(os.environ.get('EX_PORT', 50971))
COIN = 10 ** 8
fails, checks = [], 0


def check(cond, what):
    global checks
    checks += 1
    print('ok  ' if cond else 'FAIL', what, flush=True)
    if not cond:
        fails.append(what)


def rpc(method, *params):
    req = urllib.request.Request(f'http://127.0.0.1:{RP}/', json.dumps({'id': 1, 'method': method, 'params': list(params)}).encode(),
                                 {'Authorization': 'Basic ' + base64.b64encode(b'u:p').decode()})
    try:
        r = json.load(urllib.request.urlopen(req, timeout=120))
    except urllib.error.HTTPError as e:
        r = json.load(e)
    if r.get('error'):
        raise RuntimeError(f'{method}{params}: {r["error"]}')
    return r['result']


def wait(fn, what, timeout=120):
    t0, last = time.time(), None
    while time.time() - t0 < timeout:
        try:
            last = fn()
            if last:
                return last
        except Exception as e:  # noqa: BLE001
            last = e
        time.sleep(0.5)
    raise RuntimeError(f'timed out: {what} ({last!r})')


class Server:
    def __init__(self, port):
        self.s = socket.create_connection(('127.0.0.1', port), timeout=120)
        self.f = self.s.makefile('rwb')
        self.n = 0
        self.notes = []

    def call(self, method, *params):
        self.n += 1
        self.f.write((json.dumps({'jsonrpc': '2.0', 'id': self.n, 'method': method, 'params': list(params)}) + '\n').encode())
        self.f.flush()
        while True:
            r = json.loads(self.f.readline())
            if r.get('id') == self.n:
                if 'error' in r:
                    raise RuntimeError(f'{method}{params}: {r["error"]}')
                return r['result']
            self.notes.append(r)

    def notified(self, method, timeout=30):
        t0 = time.time()
        self.s.settimeout(timeout)
        while time.time() - t0 < timeout:
            for r in self.notes:
                if r.get('method') == method:
                    self.notes.remove(r)
                    return r
            try:
                line = self.f.readline()
            except socket.timeout:
                break
            if line:
                self.notes.append(json.loads(line))
        return None


def sh(addr):
    script = rpc('validateaddress', addr)['scriptPubKey']
    return hash_to_hex_str(hashlib.sha256(bytes.fromhex(script)).digest())


def node_assets(addr):
    return {b['assetName']: b['balance'] for b in rpc('getaddressbalance', {'addresses': [addr]}, True)
            if b['assetName'] not in ('XFER', 'RVN') and b['balance']}


def mine(n=1):
    return rpc('generatetoaddress', n, MINER)


W = tempfile.mkdtemp(prefix='xfer-ex-assets-')
D, X = os.path.join(W, 'node'), os.path.join(W, 'exdb')
os.makedirs(D)
os.makedirs(X)
node = subprocess.Popen(['nice', '-n', '19', XCOIND, '-regtest', f'-datadir={D}', '-conf=/dev/null', '-listen=0', '-connect=0',
                         '-dnsseed=0', '-discover=0', '-upnp=0', '-rpcbind=127.0.0.1', '-rpcallowip=127.0.0.1', f'-rpcport={RP}',
                         '-rpcuser=u', '-rpcpassword=p', '-server=1', '-rest=1', '-txindex=1', '-assetindex=1', '-addressindex=1',
                         '-xoauthmock=NFTRVN:verified', '-printtoconsole=0'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
server = c = None
try:
    wait(lambda: rpc('getblockcount') >= 0, 'node')
    MINER = rpc('getnewaddress')
    mine(130)  # past the open lottery (120) and coinbase maturity
    rpc('linkxaccount', 'nftrvn')
    mine(1)
    ipfs = 'QmTqu3Lk3gmTsQVtjU7rYYM37EAW4xNmbuEAp2Mjr4AV7E'
    rpc('issue', 'NFTRVN/GOLD', 1000, '', '', 2, True, True, ipfs)
    rpc('issueunique', 'NFTRVN', ['t1'])
    mine(1)
    A1, A2 = rpc('getnewaddress'), rpc('getnewaddress')
    rpc('transfer', 'NFTRVN/GOLD', 25, A1)
    rpc('transfer', 'NFTRVN#t1', 1, A1)
    rpc('sendtoaddress', A1, 10)
    mine(1)
    height = rpc('getblockcount')
    print('node height', height, flush=True)

    env = dict(os.environ, COIN='Xfer', NET='regtest', DB_DIRECTORY=X, DAEMON_URL=f'http://u:p@127.0.0.1:{RP}/',
               SERVICES=f'tcp://127.0.0.1:{EP}', PEER_DISCOVERY='off', PEER_ANNOUNCE='', ALLOW_ROOT='1', LOG_LEVEL='info')
    exlog = open(os.path.join(W, 'electrumx.log'), 'w')
    server = subprocess.Popen(['nice', '-n', '19', sys.executable, os.path.join(ROOT, 'electrumx_server')], env=env, cwd=ROOT,
                              stdout=exlog, stderr=subprocess.STDOUT)
    wait(lambda: 'TCP server listening' in open(exlog.name).read() or server.poll() is not None, 'server listening', 300)
    if server.poll() is not None:
        raise RuntimeError('the server exited: ' + open(exlog.name).read()[-1500:])
    c = Server(EP)
    c.call('server.version', 'xfer-assets-check', '1.11')
    wait(lambda: c.call('blockchain.headers.subscribe')['height'] == height, 'server at the node tip')

    # Metadata of every asset kind X Coin has
    for name in ('NFTRVN!', 'NFTRVN/GOLD!'):
        # the node keeps no asset data for owner tokens: one whole unit, no decimals, not reissuable
        m = c.call('blockchain.asset.get_meta', name)
        check(m['sats_in_circulation'] == COIN and m['divisions'] == 0 and not m['reissuable'], f'{name}: owner token, 1 unit')
    for name in ('NFTRVN', 'NFTRVN/GOLD', 'NFTRVN#t1'):
        m, nd = c.call('blockchain.asset.get_meta', name), rpc('getassetdata', name)
        check(m['sats_in_circulation'] == round(nd['amount'] * COIN), f'{name}: supply {m["sats_in_circulation"]}')
        check(m['divisions'] == nd['units'] and bool(m['reissuable']) == bool(nd['reissuable']), f'{name}: units and reissuable')
        check(bool(m['has_ipfs']) == bool(nd['has_ipfs']), f'{name}: has_ipfs')
    gold = c.call('blockchain.asset.get_meta', 'NFTRVN/GOLD')
    check(gold.get('ipfs') == ipfs, 'NFTRVN/GOLD: IPFS hash')
    prefix = sorted(c.call('blockchain.asset.get_assets_with_prefix', 'NFTRVN'))
    nprefix = sorted(rpc('listassets', 'NFTRVN*'))
    # the node lists the assets; the server also names their owner tokens
    check(prefix == sorted(set(nprefix) | {n + '!' for n in nprefix if '#' not in n}), f'get_assets_with_prefix NFTRVN: {prefix} (node {nprefix})')
    holders = c.call('blockchain.asset.list_addresses_by_asset', 'NFTRVN/GOLD')
    nh = rpc('listaddressesbyasset', 'NFTRVN/GOLD')
    check({a: round(v * COIN) for a, v in nh.items()} == {a: round(v * COIN) for a, v in holders.items()}, f'list_addresses_by_asset NFTRVN/GOLD: {holders}')

    # Balances, UTXOs and history of the holder, with and without assets
    # with assets, the coin is listed under 'rvn' (the upstream label; the Xfer wallet reads it so)
    b = c.call('blockchain.scripthash.get_balance', sh(A1), True)
    want = node_assets(A1)
    got = {k: v['confirmed'] for k, v in b.items() if k != 'rvn' and v['confirmed']}
    check(b.get('rvn', {}).get('confirmed') == rpc('getaddressbalance', {'addresses': [A1]})['balance'], "coin under 'rvn' with assets")
    check(got == want, f'asset balances of the holder: {got}')
    coin = c.call('blockchain.scripthash.get_balance', sh(A1))
    check(coin['confirmed'] == rpc('getaddressbalance', {'addresses': [A1]})['balance'], f'coin balance {coin["confirmed"]}')
    lu = c.call('blockchain.scripthash.listunspent', sh(A1), True)
    check(sorted((u['tx_hash'], u['tx_pos']) for u in lu) ==
          sorted((u['txid'], u['outputIndex']) for name in [None, 'NFTRVN/GOLD', 'NFTRVN#t1']
                 for u in rpc('getaddressutxos', {'addresses': [A1]} if name is None else {'addresses': [A1], 'assetName': name})),
          f'listunspent with assets: {len(lu)} outputs')
    hist = c.call('blockchain.scripthash.get_history', sh(A1))
    ntx = rpc('getaddresstxids', {'addresses': [A1]}, True)  # True: asset transactions too
    check(sorted(h['tx_hash'] for h in hist) == sorted(set(ntx)), f'history: {len(hist)} transactions (node {len(set(ntx))})')

    # A transfer in the mempool, broadcast through the server
    c.call('blockchain.asset.subscribe', 'NFTRVN/GOLD')
    c.call('blockchain.scripthash.subscribe', sh(A2))
    txid = rpc('transfer', 'NFTRVN/GOLD', 7, A2)[0]
    rawtx = rpc('getrawtransaction', txid)
    check(c.call('blockchain.transaction.get', txid) == rawtx, 'transaction.get equals the node')
    mp = wait(lambda: c.call('blockchain.scripthash.get_mempool', sh(A2)), 'mempool entry', 60)
    check(any(e['tx_hash'] == txid for e in mp), 'get_mempool shows the transfer')
    ub = c.call('blockchain.scripthash.get_balance', sh(A2), True)
    check(ub.get('NFTRVN/GOLD', {}).get('unconfirmed') == 7 * COIN, f'unconfirmed asset balance {ub}')
    check(c.notified('blockchain.scripthash.subscribe') is not None, 'scripthash notification for the receiver')
    # broadcast: a node-signed spend, sent by the server
    raw2 = rpc('createrawtransaction', [], {rpc('getnewaddress'): 1})
    signed = rpc('signrawtransaction', rpc('fundrawtransaction', raw2)['hex'])['hex']
    btxid = c.call('blockchain.transaction.broadcast', signed)
    check(btxid in rpc('getrawmempool'), 'transaction.broadcast reached the node mempool')
    blk = mine(1)[0]
    bh = rpc('getblock', blk)
    wait(lambda: c.call('blockchain.headers.subscribe')['height'] == bh['height'], 'server at the new tip')
    br = c.call('blockchain.transaction.get_merkle', txid, bh['height'])
    h = bytes.fromhex(txid)[::-1]
    pos = br['pos']
    for s in br['merkle']:
        s = bytes.fromhex(s)[::-1]
        h = hashlib.sha256(hashlib.sha256((s + h) if pos & 1 else (h + s)).digest()).digest()
        pos >>= 1
    check(h[::-1].hex() == bh['merkleroot'], 'get_merkle proves the transfer against the block merkle root')
    check(c.call('blockchain.scripthash.get_balance', sh(A2), True).get('NFTRVN/GOLD', {}).get('confirmed') == 7 * COIN, 'confirmed 7 NFTRVN/GOLD at the receiver')

    # A reissue, its notification and history, then a reorg that drops it
    c.notes.clear()
    rtx = rpc('reissue', 'NFTRVN/GOLD', 500, rpc('getnewaddress'))[0]
    rblk = mine(1)[0]
    wait(lambda: c.call('blockchain.headers.subscribe')['height'] == rpc('getblockcount'), 'server at the reissue block')
    check(c.call('blockchain.asset.get_meta', 'NFTRVN/GOLD')['sats_in_circulation'] == 1500 * COIN, 'supply 1500 after the reissue')
    check(c.notified('blockchain.asset.subscribe') is not None, 'asset notification for the reissue')
    mh = c.call('blockchain.asset.get_meta_history', 'NFTRVN/GOLD')
    check(len(mh) >= 2, f'get_meta_history has the issue and the reissue ({len(mh)})')
    rpc('invalidateblock', rblk)
    # the reissue goes back to the mempool; keep it out of the replacement blocks
    rpc('prioritisetransaction', rtx, 0, -10 * COIN)
    rpc('generatetoaddress', 2, rpc('getnewaddress'))
    newtip = rpc('getblockcount')
    check(rtx in rpc('getrawmempool') and rpc('getassetdata', 'NFTRVN/GOLD')['amount'] == 1000, 'node: the reissue is out of the chain')
    wait(lambda: c.call('blockchain.headers.subscribe')['height'] == newtip and
         c.call('blockchain.block.header', newtip) == rpc('getblockheader', rpc('getbestblockhash'), False), 'server followed the reorg')
    supply = rpc('getassetdata', 'NFTRVN/GOLD')['amount']
    # get_meta counts the mempool by default, and the reissue is back there
    conf = c.call('blockchain.asset.get_meta', 'NFTRVN/GOLD', False)['sats_in_circulation']
    check(conf == round(supply * COIN) == 1000 * COIN, f'after the reorg the confirmed supply is the node\'s ({conf / COIN})')
    # the server refreshes its mempool on its own timer, so the returned reissue can take a moment to show
    try:
        pend = wait(lambda: c.call('blockchain.asset.get_meta', 'NFTRVN/GOLD')['sats_in_circulation'] == 1500 * COIN and 1500 * COIN, 'mempool view', 60)
    except RuntimeError:
        pend = c.call('blockchain.asset.get_meta', 'NFTRVN/GOLD')['sats_in_circulation']
    check(pend == 1500 * COIN, f'with the mempool the reissue shows again ({pend / COIN})')
    rpc('prioritisetransaction', rtx, 0, 10 * COIN)
    mine(1)
    wait(lambda: c.call('blockchain.headers.subscribe')['height'] == rpc('getblockcount'), 'server at the tip with the reissue mined again')
    check(c.call('blockchain.asset.get_meta', 'NFTRVN/GOLD')['sats_in_circulation'] == round(rpc('getassetdata', 'NFTRVN/GOLD')['amount'] * COIN),
          'supply equals the node again')
    check(c.call('blockchain.relayfee') > 0 and c.call('blockchain.estimatefee', 2) != 0, 'relayfee and estimatefee answer')
    log = open(exlog.name).read()
    check('Traceback' not in log, 'no traceback in the server log')
    t0 = time.time()
except Exception as e:  # noqa: BLE001
    print('ERROR', repr(e)[:1500], flush=True)
    fails.append('exception')
finally:
    try:
        c.f.close()
        c.s.close()
    except Exception:  # noqa: BLE001
        pass
    if server:
        server.terminate()  # ElectrumX shuts down cleanly on SIGTERM
        t1 = time.time()
        try:
            server.wait(300)
            print(f'server stopped in {time.time() - t1:.0f} s', flush=True)
        except subprocess.TimeoutExpired:
            fails.append('server did not stop')
    try:
        rpc('stop')
    except Exception:  # noqa: BLE001
        pass
    try:
        node.wait(120)
    except subprocess.TimeoutExpired:
        fails.append('node did not stop')
    if os.environ.get('KEEP'):
        print('kept', W)
    else:
        shutil.rmtree(W, ignore_errors=True)
print(f'{checks} checks, {len(fails)} failures {fails}', flush=True)
sys.exit(1 if fails else 0)
