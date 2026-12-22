"""Xfer regtest node -> xfer-electrumx: sync, lottery records, claims, balances, live tip."""
import urllib.error, base64, hashlib, json, socket, sys, time, urllib.request
sys.path.insert(0, sys.argv[1])
rpc_port, ex_port = int(sys.argv[2]), int(sys.argv[3])
from electrumx.lib.coins import XferRegtest
from electrumx.lib.hash import hash_to_hex_str

def rpc(method, *params):
    req = urllib.request.Request(f'http://127.0.0.1:{rpc_port}/', json.dumps({'id': 1, 'method': method, 'params': list(params)}).encode(),
                                 {'Authorization': 'Basic ' + base64.b64encode(b'u:p').decode()})
    try:
        return json.load(urllib.request.urlopen(req, timeout=60))['result']
    except urllib.error.HTTPError as e:
        raise RuntimeError(f'{method}: {e.read()[:300]!r}') from None

fails = []
def check(cond, what):
    print('ok  ' if cond else 'FAIL', what, flush=True)
    if not cond:
        fails.append(what)

s = socket.create_connection(('127.0.0.1', ex_port), timeout=60); f = s.makefile('rwb')
ids = iter(range(1, 10**6))
def call(m, *p):
    i = next(ids)
    f.write((json.dumps({'jsonrpc': '2.0', 'id': i, 'method': m, 'params': list(p)}) + '\n').encode()); f.flush()
    while True:
        r = json.loads(f.readline())
        if r.get('id') == i:
            return r
        notes.append(r)
notes = []

height = rpc('getblockcount')
print(call('server.version', 'check', '1.11'))
check(call('server.features')['result']['genesis_hash'] == XferRegtest.GENESIS_HASH, 'server genesis is Xfer regtest')
tip = call('blockchain.headers.subscribe')['result']
check(tip['height'] == height, f"server tip {tip['height']} == node {height}")
blob = bytes.fromhex(call('blockchain.block.headers', 0, height + 1)['result']['hex'])
node = b''.join(bytes.fromhex(rpc('getblockheader', rpc('getblockhash', h), False)) for h in range(height + 1))
check(blob == node, f'all {height + 1} headers equal the node\'s')

# Lottery records, every height, against the node's own view.
claims, opened, winners_ok = [], [], True
for h in range(1, height + 1):
    r = call('blockchain.lottery.block', h)
    if 'error' in r:
        check(False, f'lottery.block {h}: {r["error"]}'); break
    r = r['result']
    blk = rpc('getblock', rpc('getblockhash', h), 2)
    cb = blk['tx'][0]
    paid = [(v['n'], round(v['value'] * 1e8)) for v in cb['vout'] if v['value'] > 0]
    winners_ok &= paid == [(w['n'], w['value']) for w in r['winners']]
    if r['open']:
        opened.append(h)
        winners_ok &= 'seats_error' not in r
    claims += [(h, c) for c in r['claims']]
    node_claims = [t['txid'] for t in blk['tx'][1:] if any(v['scriptPubKey']['hex'].startswith('6a') and '58494431' in v['scriptPubKey']['hex'][:16] for v in t['vout'])]
    winners_ok &= node_claims == [c['txid'] for c in r['claims']]
check(winners_ok, 'every coinbase: winners and claims match the node')
li = rpc('getlotteryinfo')
print('getlotteryinfo keys', sorted(li)[:12])
check(opened and opened[0] == 120, f'open lottery from height {opened[:1]} (regtest activation 120)')
r = call('blockchain.lottery.block', opened[-1])['result'] if opened else {}
print('open block', json.dumps({k: r.get(k) for k in ('height', 'pot', 'seats', 'winners')})[:600])
check(bool(r.get('seats')) and r['seats'][0]['handle'] == 'nftrvn' and r['winners'][0].get('handle') == 'nftrvn', 'seat and winner named @nftrvn')
r = call('blockchain.lottery.block', 5)['result']
check(r['members'] >= 1 and r['records'][0]['record'] == 'XHB1', 'pre-open block has XHB1')
print('claims', claims)
check(len(claims) >= 1 and claims[0][1]['handle'] == 'nftrvn', 'identity claim XID1 found in a block')

# The winner's balance and the root asset the claim gave.
def sh(addr):
    spk = bytes.fromhex(rpc('validateaddress', addr)['scriptPubKey'])
    return hashlib.sha256(spk).digest()[::-1].hex()
addr = rpc('getblock', rpc('getblockhash', opened[-1]), 2)['tx'][0]['vout'][0]['scriptPubKey']['addresses'][0]
bal = call('blockchain.scripthash.get_balance', sh(addr))['result']

utxo = call('blockchain.scripthash.listunspent', sh(addr))['result']
print('winner', addr, 'balance', bal, 'utxos', len(utxo))
check(bal['confirmed'] > 0, 'winner address has a confirmed balance on the server')
caddr = None
if claims:
    t = rpc('getrawtransaction', claims[0][1]['txid'], 1)
    caddr = [v['scriptPubKey']['addresses'][0] for v in t['vout'] if v['scriptPubKey'].get('addresses')][0]
    cb = call('blockchain.scripthash.get_balance', sh(caddr))['result']
    print('claim address', caddr, cb)
    meta = call('blockchain.asset.get_meta', 'NFTRVN')
    print('NFTRVN meta', meta.get('result'), meta.get('error'))
    check(meta.get('result') and meta['result']['sats_in_circulation'] == 100000000, 'root asset NFTRVN known to the server')
    check(isinstance(cb, dict) and any(k for k in cb if k), 'claim address balance answered')

# Live: subscribe, mine, see the tip move.
call('blockchain.scripthash.subscribe', sh(addr))
rpc('generatetoaddress', 3, addr)
deadline, seen = time.time() + 90, None
s.settimeout(90)
while time.time() < deadline:
    line = f.readline()
    if not line:
        break
    m = json.loads(line)
    if m.get('method') == 'blockchain.headers.subscribe':
        seen = m['params'][0]['height']
        if seen == height + 3:
            break
check(seen == height + 3, f'tip notification reached {height + 3} (last {seen})')
# Reorg: the node drops its last two blocks and makes three others.
old_tip = rpc('getbestblockhash')
rpc('invalidateblock', rpc('getblockhash', height + 2))
# Blocks are deterministic per slot: pay another address so they differ.
rpc('generatetoaddress', 3, rpc('getnewaddress'))
new_tip_h = rpc('getblockcount')
for _ in range(60):
    t = call('blockchain.headers.subscribe')['result']
    if t['height'] == new_tip_h and call('blockchain.block.header', new_tip_h)['result'] == rpc('getblockheader', rpc('getbestblockhash'), False):
        break
    time.sleep(1)
check(t['height'] == new_tip_h and call('blockchain.block.header', new_tip_h)['result'] == rpc('getblockheader', rpc('getbestblockhash'), False), f'server followed a 2-block reorg to {new_tip_h}')
r = call('blockchain.lottery.block', new_tip_h)['result']
check(r['block_hash'] == rpc('getbestblockhash'), 'lottery.block answers for the new tip after the reorg')
sub = call('blockchain.asset.get_meta', 'NFTRVN/SUB')
print('NFTRVN/SUB meta', sub.get('result'), sub.get('error'))
print('RESULT', len(fails), 'failures', fails)
sys.exit(1 if fails else 0)
