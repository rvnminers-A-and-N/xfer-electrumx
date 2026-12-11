import pytest

from electrumx.server.controller import Notifications


@pytest.mark.asyncio
async def test_simple_mempool():
    n = Notifications()
    notified = []
    async def notify(height, touched):
        notified.append((height, touched))
    await n.start(5, notify)

    mtouched = {'a', 'b'}
    btouched = {'b', 'c'}
    await n.on_mempool(mtouched, 6)
    assert notified == [(5, set())]
    await n.on_block(btouched, 6)
    assert notified == [(5, set()), (6, set.union(mtouched, btouched))]


@pytest.mark.asyncio
async def test_enter_mempool_quick_blocks_2():
    n = Notifications()
    notified = []
    async def notify(height, touched):
        notified.append((height, touched))
    await n.start(5, notify)

    # Suppose a gets in block 6 and blocks 7,8 found right after and
    # the block processer processes them together.
    await n.on_mempool({'a'}, 5)
    assert notified == [(5, set()), (5, {'a'})]
    # Mempool refreshes with daemon on block 6
    await n.on_mempool({'a'}, 6)
    assert notified == [(5, set()), (5, {'a'})]
    # Blocks 6, 7 processed together
    await n.on_block({'a', 'b'}, 7)
    assert notified == [(5, set()), (5, {'a'})]
    # Then block 8 processed
    await n.on_block({'c'}, 8)
    assert notified == [(5, set()), (5, {'a'})]
    # Now mempool refreshes
    await n.on_mempool(set(), 8)
    assert notified == [(5, set()), (5, {'a'}), (8, {'a', 'b', 'c'})]


def _sets():
    return [set() for _ in range(7)]


@pytest.mark.asyncio
async def test_headers_not_held_back_by_mempool():
    '''Blocks that keep coming faster than the mempool refresh can match their height: the touched addresses
    wait for the mempool (no double notification), but the header notification does not wait (a wallet that
    follows only the tip saw no header for minutes on a regtest mining every 2 seconds).'''
    n = Notifications()
    notified, headers = [], []

    async def notify(height, touched, *rest):
        notified.append((height, touched))

    async def notify_headers(height):
        headers.append(height)

    await n.start(5, notify, notify_headers)
    assert notified == [(5, set())]
    await n.on_block({'a'}, 6, *_sets())
    await n.on_block({'b'}, 7, *_sets())
    # no mempool refresh at 6 or 7 yet: the addresses wait, the headers go out
    assert notified == [(5, set())]
    assert headers == [6, 7]
    await n.on_mempool({'c'}, 7, *_sets())
    assert notified == [(5, set()), (7, {'a', 'b', 'c'})]
    # a block whose mempool refresh is already in: one full notification, no separate header
    await n.on_mempool(set(), 8, *_sets())
    await n.on_block({'d'}, 8, *_sets())
    assert notified[-1] == (8, {'d'})
    assert headers == [6, 7]


@pytest.mark.asyncio
async def test_headers_callback_optional():
    n = Notifications()
    notified = []

    async def notify(height, touched, *rest):
        notified.append((height, touched))

    await n.start(5, notify)
    await n.on_block({'a'}, 6, *_sets())
    assert notified == [(5, set())]
