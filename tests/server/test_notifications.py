import asyncio
import pytest

from electrumx.server.controller import Notifications


def _sets():
    return [set() for _ in range(7)]


@pytest.mark.asyncio
async def test_simple_mempool():
    n = Notifications()
    notified = []
    async def notify(height, touched, *rest):
        notified.append((height, touched))
    await n.start(5, notify)

    mtouched = {'a', 'b'}
    btouched = {'b', 'c'}
    await n.on_mempool(mtouched, 6, *_sets())
    assert notified == [(5, set())]
    await n.on_block(btouched, 6, *_sets())
    assert notified == [(5, set()), (6, set.union(mtouched, btouched))]


@pytest.mark.asyncio
async def test_enter_mempool_quick_blocks_2():
    n = Notifications()
    notified = []
    async def notify(height, touched, *rest):
        notified.append((height, touched))
    await n.start(5, notify)

    # Suppose a gets in block 6 and blocks 7,8 found right after and
    # the block processer processes them together.
    await n.on_mempool({'a'}, 5, *_sets())
    assert notified == [(5, set()), (5, {'a'})]
    # Mempool refreshes with daemon on block 6
    await n.on_mempool({'a'}, 6, *_sets())
    assert notified == [(5, set()), (5, {'a'})]
    # Blocks 6, 7 processed together
    await n.on_block({'a', 'b'}, 7, *_sets())
    assert notified == [(5, set()), (5, {'a'})]
    # Then block 8 processed
    await n.on_block({'c'}, 8, *_sets())
    assert notified == [(5, set()), (5, {'a'})]
    # Now mempool refreshes
    await n.on_mempool(set(), 8, *_sets())
    assert notified == [(5, set()), (5, {'a'}), (8, {'a', 'b', 'c'})]


@pytest.mark.asyncio
async def test_headers_not_held_back_by_mempool():
    '''Blocks that keep coming faster than the mempool refresh can match their height: the touched addresses
    wait for the mempool (no double notification), but the header notification goes out after a grace period
    (a wallet that follows only the tip saw no header for minutes on a regtest mining every 2 seconds).'''
    n = Notifications(header_grace=0.05)
    notified, headers = [], []

    async def notify(height, touched, *rest):
        notified.append((height, touched))

    async def notify_headers(height):
        headers.append(height)

    await n.start(5, notify, notify_headers)
    assert notified == [(5, set())]
    await n.on_block({'a'}, 6, *_sets())
    await n.on_block({'b'}, 7, *_sets())
    # no mempool refresh at 6 or 7 yet: nothing goes out inside the grace period
    assert notified == [(5, set())]
    assert headers == []
    await asyncio.sleep(0.2)
    # past it the tip goes out once, the addresses still wait
    assert notified == [(5, set())]
    assert headers == [7]
    await n.on_mempool({'c'}, 7, *_sets())
    assert notified == [(5, set()), (7, {'a', 'b', 'c'})]
    # a block whose mempool refresh is already in: one full notification, no separate header
    await n.on_mempool(set(), 8, *_sets())
    await n.on_block({'d'}, 8, *_sets())
    assert notified[-1] == (8, {'d'})
    await asyncio.sleep(0.2)
    assert headers == [7]


@pytest.mark.asyncio
async def test_header_waits_for_a_prompt_mempool():
    '''A mempool refresh that reaches the block height inside the grace period: the header goes out with the
    address notifications, never ahead of them (a wallet that saw the tip first counted itself synced before
    the status of the address paid in that block arrived, and found no funds).'''
    n = Notifications(header_grace=0.1)
    notified, headers = [], []

    async def notify(height, touched, *rest):
        notified.append((height, touched))

    async def notify_headers(height):
        headers.append(height)

    await n.start(5, notify, notify_headers)
    await n.on_block({'a'}, 6, *_sets())
    await asyncio.sleep(0.02)
    await n.on_mempool(set(), 6, *_sets())
    assert notified[-1] == (6, {'a'})
    await asyncio.sleep(0.3)
    assert headers == []


@pytest.mark.asyncio
async def test_header_follows_the_tip_once_the_mempool_lags():
    '''Once the oldest block waiting for the mempool has waited out the grace period, each further block's
    header goes out at once (a regtest mining every 2 seconds kept the wallet a grace period behind the node).'''
    n = Notifications(header_grace=0.1)
    notified, headers = [], []

    async def notify(height, touched, *rest):
        notified.append((height, touched))

    async def notify_headers(height):
        headers.append(height)

    await n.start(5, notify, notify_headers)
    await n.on_block({'a'}, 6, *_sets())
    await asyncio.sleep(0.25)
    assert headers == [6]
    await n.on_block({'b'}, 7, *_sets())
    await n.on_block({'c'}, 8, *_sets())
    assert headers == [6, 7, 8]
    await asyncio.sleep(0.25)
    assert headers == [6, 7, 8]
    await n.on_mempool(set(), 8, *_sets())
    assert notified[-1] == (8, {'a', 'b', 'c'})
    # caught up: the next block waits for the mempool again
    await n.on_block({'d'}, 9, *_sets())
    assert headers == [6, 7, 8]
    await n.on_mempool(set(), 9, *_sets())
    await asyncio.sleep(0.25)
    assert headers == [6, 7, 8]


@pytest.mark.asyncio
async def test_newer_block_gets_its_grace_after_a_partial_catch_up():
    n = Notifications(header_grace=0.1)
    notified, headers = [], []

    async def notify(height, touched, *rest):
        notified.append((height, touched))

    async def notify_headers(height):
        headers.append(height)

    await n.start(5, notify, notify_headers)
    await n.on_block({'a'}, 6, *_sets())
    await n.on_block({'b'}, 7, *_sets())
    await n.on_mempool(set(), 6, *_sets())
    assert notified[-1] == (6, {'a'})
    await asyncio.sleep(0.25)
    assert headers == [7]


@pytest.mark.asyncio
async def test_headers_callback_optional():
    n = Notifications()
    notified = []

    async def notify(height, touched, *rest):
        notified.append((height, touched))

    await n.start(5, notify)
    await n.on_block({'a'}, 6, *_sets())
    assert notified == [(5, set())]
