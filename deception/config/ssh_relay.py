"""Fixed-target SSH byte relay. No protocol parsing or attacker-selected destinations."""
import asyncio
import errno
import socket
import sys

LIMIT = 32
IDLE_TIMEOUT = 600
MAX_SESSION_SECONDS = 3600
CONNECT_TIMEOUT = 15


def make_guard(target):
    def guard(event, args):
        if event == 'socket.connect' and args[1] == target:
            return
        if event in {'socket.connect', 'socket.sendto', 'subprocess.Popen', 'os.system',
                     'os.exec', 'os.posix_spawn', 'os.spawn'}:
            raise PermissionError(errno.EPERM, 'Relay permits only the fixed Cowrie SSH target')
    return guard


async def relay_streams(reader, writer, upstream, backend, idle_timeout=IDLE_TIMEOUT, max_session=MAX_SESSION_SECONDS):
    loop = asyncio.get_running_loop()
    hard_deadline = loop.time() + max_session
    async with asyncio.timeout(min(idle_timeout, max_session)) as timer:
        async def copy(source, destination):
            while data := await source.read(16384):
                timer.reschedule(min(hard_deadline, loop.time() + idle_timeout))
                destination.write(data)
                await destination.drain()

        tasks = [asyncio.create_task(copy(reader, backend)), asyncio.create_task(copy(upstream, writer))]
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)


async def main():
    loop = asyncio.get_running_loop()
    addresses = await loop.getaddrinfo('cowrie', 2222, family=socket.AF_INET, type=socket.SOCK_STREAM)
    target = addresses[0][4]

    sys.addaudithook(make_guard(target))
    active = 0

    async def handle(reader, writer):
        nonlocal active
        if active >= LIMIT:
            writer.close()
            return
        active += 1
        backend = None

        try:
            async with asyncio.timeout(CONNECT_TIMEOUT):
                upstream, backend = await asyncio.open_connection(*target)
                # Preserve the peer observed by Docker; client bytes cannot forge this header.
                peer = writer.get_extra_info('peername')
                backend.write(f'PROXY TCP4 {peer[0]} {target[0]} {peer[1]} {target[1]}\r\n'.encode('ascii'))
                await backend.drain()
            await relay_streams(reader, writer, upstream, backend)
        except (OSError, TimeoutError):
            pass
        finally:
            writer.close()
            if backend:
                backend.close()
            active -= 1

    server = await asyncio.start_server(handle, '0.0.0.0', 2222, limit=32768)
    print('WARDEN fixed-target SSH relay ready', flush=True)
    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    asyncio.run(main())
