.. image:: assets/brand/icon.png
   :width: 128px
   :align: center
   :alt: Xfer ElectrumX

==============
Xfer ElectrumX
==============

This server indexes `X Coin (XFER) <https://github.com/NiftyRaven/x-coin>`_
for Electrum wallets. Xfer is a Ravencoin 4.8.0 fork. Its seed node
produces blocks and pays X-account lottery winners without mining.

See Running_ for node requirements and the launch command, or read the
`protocol methods <docs/protocol-methods.rst>`_ for the lottery API.

:Licence: MIT
:Language: Python (>= 3.8)
:Author: Neil Booth
:Ravencoin conversion: kralverde (Electrum-RVN-SIG)

This is `electrumx-ravencoin <https://github.com/Electrum-RVN-SIG/electrumx-ravencoin>`_
with Xfer's coin classes and a few additions. The full history of ElectrumX
and of the Ravencoin conversion is kept.

What is different from electrumx-ravencoin
==========================================

* ``COIN=Xfer`` with ``NET=mainnet``, ``testnet`` or ``regtest`` (daemon RPC
  ports 38442, 48442 and 28442). Headers are always 80 bytes, X16R/X16RV2
  hashed; proof of work is not checked, as the node does not check it.
* Assets work as on Ravencoin (same scripts). Restricted assets, qualifiers
  and tags are off on Xfer, so their indexes stay empty.
* An X account's root-asset claim (``XID1``) spends a dummy input that is
  never a coin; the server skips it.
* ``blockchain.lottery.block(height)`` decodes a block's lottery records
  (``XHB1``, ``XHB2`` with the open lottery's seats, ``XVA1``, ``XSD1``,
  ``XID1``/``XPF1``): who was in the draw, who was paid and their X handles.
  It checks the seed's block signature (``XSD1``) against the network's
  attestor key, and on request each stamp. See ``docs/protocol-methods.rst``.
* Header notifications no longer stall while blocks arrive faster than the
  mempool refreshes, and history compaction finishes again.

Running
=======

Requires Python 3, ``libleveldb-dev`` and an ``xcoind`` with ``-txindex=1``
(``-assetindex=1`` and ``-addressindex=1`` recommended)::

  pip install -r requirements.txt
  COIN=Xfer NET=mainnet DB_DIRECTORY=/path/to/db \
  DAEMON_URL=http://user:pass@127.0.0.1:38442/ \
  SERVICES=tcp://0.0.0.0:50001 ./electrumx_server

The general ElectrumX documentation (``docs/``) applies; ``docs/environment.rst``
lists every setting.

Tests::

  python -m pytest tests

Credits
=======

ElectrumX by Neil Booth (kyuupichan). Ravencoin conversion by kralverde and
the Electrum-RVN-SIG contributors. Xfer support by rvnminers-A-and-N. Xfer
itself is by Nifty Raven.
