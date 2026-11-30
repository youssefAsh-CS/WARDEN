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
