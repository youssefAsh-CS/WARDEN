import asyncio
import runpy

import pytest


def test_relay_guard_has_one_fixed_destination():
    make_guard = runpy.run_path('config/ssh_relay.py')['make_guard']
    target = ('192.0.2.2', 2222)
    guard = make_guard(target)
    guard('socket.connect', (None, target))
    for destination in [('192.0.2.2', 80), ('127.0.0.1', 8000), ('1.1.1.1', 443)]:
        with pytest.raises(PermissionError):
            guard('socket.connect', (None, destination))
    for event in ['socket.sendto', 'subprocess.Popen', 'os.system', 'os.exec', 'os.posix_spawn', 'os.spawn']:
        with pytest.raises(PermissionError):
            guard(event, ())


def test_relay_resets_idle_timeout_on_activity_and_enforces_cap():
    mod = runpy.run_path('config/ssh_relay.py')
    assert mod['IDLE_TIMEOUT'] == 600
    assert mod['MAX_SESSION_SECONDS'] == 3600
    relay_streams = mod['relay_streams']

    class Sink:
        def __init__(self):
            self.received = bytearray()

        def write(self, data):
            self.received.extend(data)

        async def drain(self):
            pass

    async def exercise():
        # Idle stream closes promptly after idle_timeout.
        with pytest.raises(TimeoutError):
            await relay_streams(asyncio.StreamReader(), Sink(), asyncio.StreamReader(), Sink(),
                                idle_timeout=0.05, max_session=1.0)

        # Active stream survives past idle_timeout and stops at max_session.
        client_in, server_in = asyncio.StreamReader(), asyncio.StreamReader()
        client_out, server_out = Sink(), Sink()

        async def trickle():
            for _ in range(5):
                await asyncio.sleep(0.03)
                client_in.feed_data(b'x')

        feeder = asyncio.create_task(trickle())
        with pytest.raises(TimeoutError):
            await relay_streams(client_in, client_out, server_in, server_out,
                                idle_timeout=0.08, max_session=0.22)
        await feeder
        assert len(server_out.received) >= 3

    asyncio.run(exercise())
