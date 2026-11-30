"""Inspect actual Compose runtime, including a no-packet outbound guard probe."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT))
from warden.settings import ssh_port


def main():
    report = {'status': 'blocked'}
    try:
        docker = shutil.which('docker') or str(Path(os.environ['LOCALAPPDATA']) / 'Programs/DockerDesktop/resources/bin/docker.exe')
        def run(*args):
            return subprocess.check_output([docker, *args], cwd=ROOT, text=True, timeout=30).strip()
        cid = run('compose', 'ps', '-q', 'cowrie')
        if not cid:
            raise RuntimeError('Cowrie not running')
        info = json.loads(run('inspect', cid))[0]
        host = info['HostConfig']
        nets = info['NetworkSettings']['Networks']
        network = json.loads(run('network', 'inspect', next(iter(nets))))[0]
        checks = {'running': info['State']['Running'], 'non_root': info['Config']['User'] == '999:999',
                  'no_privileged': not host['Privileged'], 'read_only_root': host['ReadonlyRootfs'],
                  'capabilities_dropped': 'ALL' in host['CapDrop'],
                  'no_new_privileges': 'no-new-privileges:true' in host['SecurityOpt'],
                  'internal_network': network['Internal'] and len(nets) == 1,
                  'cowrie_no_published_ports': not any(info['NetworkSettings']['Ports'].values()),
                  'no_docker_socket': not any('docker.sock' in m['Destination'] for m in info['Mounts']),
                  'memory_limit': 0 < host['Memory'] <= 512 * 1024 * 1024,
                  'pid_limit': host['PidsLimit'] == 128}
        checks['adaptive_adapter_enabled'] = 'WARDEN_ADAPTIVE=1' in info['Config']['Env']
        checks['runtime_control_read_only'] = any(m['Destination']=='/warden/runtime' and not m['RW'] for m in info['Mounts'])
        checks['adaptive_code_read_only'] = any(m['Destination']=='/warden/adaptive_hook.py' and not m['RW'] for m in info['Mounts'])
        program = '''import runpy,sys,socket,subprocess
sys.addaudithook(runpy.run_path('/warden/lab_runner.py')['lab_guard'])
blocked=0
for address in [('1.1.1.1',443),('127.0.0.1',8000),('172.17.0.1',80)]:
 try: socket.socket().connect(address)
 except PermissionError: blocked+=1
 else: raise AssertionError('outbound allowed')
try: socket.socket(socket.AF_INET,socket.SOCK_DGRAM).sendto(b'test',('1.1.1.1',53))
except PermissionError: blocked+=1
else: raise AssertionError('UDP allowed')
try: subprocess.run(['/bin/true'])
except PermissionError: blocked+=1
else: raise AssertionError('process allowed')
assert blocked==5
print('5 blocked before network/process operation')
'''
        probe = run('compose', 'exec', '-T', 'cowrie', '/cowrie/cowrie-env/bin/python3', '-c', program)
        checks['audit_guard_probe'] = probe.startswith('5 blocked')
        routes = run('compose', 'exec', '-T', 'cowrie', '/cowrie/cowrie-env/bin/python3', '-c', "print(open('/proc/net/route').read())")
        checks['cowrie_no_default_route'] = not any(line.split()[1] == '00000000' for line in routes.splitlines()[1:] if line.strip())
        relay = json.loads(run('inspect', run('compose', 'ps', '-q', 'ssh-relay')))[0]
        relay_host = relay['HostConfig']
        checks.update({
            'relay_healthy': relay['State']['Health']['Status'] == 'healthy',
            'localhost_only': relay['NetworkSettings']['Ports'].get('2222/tcp') == [{'HostIp': '127.0.0.1', 'HostPort': str(ssh_port())}],
            'relay_non_root': relay['Config']['User'] == '999:999',
            'relay_no_privileged': not relay_host['Privileged'],
            'relay_read_only': relay_host['ReadonlyRootfs'],
            'relay_capabilities_dropped': 'ALL' in relay_host['CapDrop'],
            'relay_no_new_privileges': 'no-new-privileges:true' in relay_host['SecurityOpt'],
            'relay_fixed_entrypoint': relay['Config']['Entrypoint'] == ['/cowrie/cowrie-env/bin/python3', '/warden/ssh_relay.py'],
        })
        cowrie_ip = next(iter(nets.values()))['IPAddress']
        relay_program = program.replace(
            "sys.addaudithook(runpy.run_path('/warden/lab_runner.py')['lab_guard'])",
            f"sys.addaudithook(runpy.run_path('/warden/ssh_relay.py')['make_guard'](({cowrie_ip!r},2222)))")
        relay_probe = run('compose', 'exec', '-T', 'ssh-relay', '/cowrie/cowrie-env/bin/python3', '-c', relay_program)
        checks['relay_guard_probe'] = relay_probe.startswith('5 blocked')
        report.update(status='passed' if all(checks.values()) else 'failed', checks=checks,
                      probe=probe, relay_probe=relay_probe, image=info['Image'],
                      limitation='Verifies configured controls and guard probes; not a container-escape penetration test.')
    except Exception as error:
        report.update(blocker=type(error).__name__, next_action='Start Docker/Cowrie, then rerun this check.')
    (ROOT / 'reports/security-check.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    print(json.dumps(report, indent=2))
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
