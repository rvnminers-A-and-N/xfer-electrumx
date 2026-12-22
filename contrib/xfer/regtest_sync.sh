#!/bin/bash
# A loopback sync test: an xcoind on regtest (no peers, no network) and
# this server start and stop inside this script.
#
#   XCOIN_DIR=/path/to/xcoin-1.0.35-linux-x86_64 contrib/xfer/regtest_sync.sh
#
# XCOIN_DIR holds bin/xcoind and bin/xcoin-cli (and lib/ for a release
# bundle); PYTHON is the interpreter with this server's requirements.
set -u
R=$(cd "$(dirname "$0")/../.." && pwd)
B=${XCOIN_DIR:?set XCOIN_DIR}/bin; NL=$XCOIN_DIR/lib
W=$(mktemp -d); D=$W/node; X=$W/exdb
PY=${PYTHON:-python3}
RP=28962; EP=50961; N=${N:-130}
mkdir -p $D $X
CLI="env LD_LIBRARY_PATH=$NL $B/xcoin-cli -regtest -datadir=$D -rpcport=$RP -rpcuser=u -rpcpassword=p"
cleanup() { $CLI stop >/dev/null 2>&1; for i in $(seq 30); do pgrep -f "datadir=$D" >/dev/null || break; sleep 1; done; pkill -f "datadir=$D" 2>/dev/null; true; }
trap 'cleanup; rm -rf $W' EXIT
LD_LIBRARY_PATH=$NL nice -n 19 $B/xcoind -regtest -datadir=$D -conf=/dev/null -listen=0 -connect=0 -dnsseed=0 -discover=0 -upnp=0 -rpcbind=127.0.0.1 -rpcallowip=127.0.0.1 -rpcport=$RP -rpcuser=u -rpcpassword=p -server=1 -rest=1 -daemon=1 -txindex=1 -assetindex=1 -addressindex=1 -xoauthmock=NFTRVN -printtoconsole=0 || exit 2
for i in $(seq 60); do $CLI getblockcount >/dev/null 2>&1 && break; sleep 1; done
A=$($CLI getnewaddress); echo addr $A
# A block at a time, the way the seed makes them.
for i in $(seq $N); do
  $CLI generatetoaddress 1 $A >/dev/null || { echo generate failed at $i; $CLI generatetoaddress 1 $A; exit 3; }
  [ $i = 5 ] && { echo link: $($CLI linkxaccount nftrvn | tr -d '\n '); }
  [ $i = 112 ] && { echo sub: $($CLI issue 'NFTRVN/SUB' 1000 2>&1 | tr -d '\n ' | cut -c1-200); }
  [ $i = 114 ] && { echo transfer: $($CLI transfer 'NFTRVN/SUB' 10 $($CLI getnewaddress) 2>&1 | tr -d '\n ' | cut -c1-200); }
done
echo height $($CLI getblockcount)
cd $R
nice -n 19 $PY - "$W" "$RP" "$EP" "$X" <<'PY'
import os, subprocess, sys, time
W, RP, EP, X = sys.argv[1:]
env = dict(os.environ, COIN='Xfer', NET='regtest', DB_DIRECTORY=X, DAEMON_URL=f'http://u:p@127.0.0.1:{RP}/',
           SERVICES=f'tcp://127.0.0.1:{EP}', PEER_DISCOVERY='off', PEER_ANNOUNCE='', ALLOW_ROOT='1')
log = open(f'{W}/electrumx.log', 'w')
p = subprocess.Popen([sys.executable, 'electrumx_server'], env=env, stdout=log, stderr=subprocess.STDOUT)
rc = 1
try:
    for _ in range(300):
        time.sleep(1)
        if p.poll() is not None: break
        if 'TCP server listening' in open(f'{W}/electrumx.log').read(): break
    time.sleep(3)
    rc = subprocess.call([sys.executable, 'contrib/xfer/regtest_check.py', '.', RP, EP], timeout=600)
finally:
    p.terminate()
    try: p.wait(60)
    except subprocess.TimeoutExpired: p.kill(); p.wait()
sys.exit(rc)
PY
RC=$?
grep -iE "error|exception|traceback" $W/electrumx.log | head -5; tail -3 $W/electrumx.log
exit $RC
