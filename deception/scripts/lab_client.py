"""Trusted localhost-only test client. Reads existing synthetic credentials without printing them."""
import hashlib
import json
import re
import socket
import sys
import time
import uuid
from pathlib import Path
from urllib.request import Request,urlopen

ROOT=Path(__file__).resolve().parent.parent
sys.path.insert(0,str(ROOT))
from warden.settings import api_url, ssh_port
API_URL=api_url()
SSH_PORT=ssh_port()
PINNED_KEY=None


def credentials():
    for line in (ROOT/'data/runtime/userdb.txt').read_text(encoding='utf-8').splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        fields=line.split(':',2)
        if len(fields)==3 and fields[0]!='*' and fields[2] and not fields[2].startswith('!') and fields[2]!='*':
            return fields[0],fields[2]
    raise ValueError('An explicit synthetic UserDB account is required for the local test')


def request(path,payload=None,method=None):
    headers={'X-Warden-Key':(ROOT/'data/api.key').read_text().strip()}
    data=None
    if payload is not None:
        data=json.dumps(payload).encode();headers['Content-Type']='application/json'
    req=Request(API_URL+path,data=data,headers=headers,method=method or ('POST' if payload is not None else 'GET'))
    with urlopen(req,timeout=20) as response:
        return json.load(response)


def connect(wrong=False):
    import paramiko
    global PINNED_KEY
    username,password=credentials()
    client=paramiko.SSHClient()
    # One-time key pin fetched from the isolated localhost service, never a public host.
    if PINNED_KEY is None:
        probe=paramiko.Transport(('127.0.0.1',SSH_PORT));probe.start_client(timeout=10)
        PINNED_KEY=probe.get_remote_server_key();probe.close()
    pinned=PINNED_KEY
    class Pin(paramiko.MissingHostKeyPolicy):
        def missing_host_key(self,client,hostname,key):
            if key!=pinned:
                raise paramiko.SSHException('Local SSH host key changed')
    client.set_missing_host_key_policy(Pin())
    try:
        client.connect('127.0.0.1',port=SSH_PORT,username=username,
                       password=('WARDEN-SYNTHETIC-WRONG-'+uuid.uuid4().hex) if wrong else password,
                       look_for_keys=False,allow_agent=False,timeout=10,auth_timeout=15)
    except Exception:
        client.close();raise
    return client


def execute(command):
    shell=Shell()
    try:
        return shell.run(command)
    finally:
        shell.close()


class Shell:
    def __init__(self):
        self.client=connect()
        self.channel=self.client.invoke_shell()
        self.channel.settimeout(15)

    def run(self,text):
        boundary='WARDEN_DONE_'+uuid.uuid4().hex
        self.channel.sendall((text+'\necho '+boundary+'\n').encode())
        data=bytearray()
        while bytes(data).count(boundary.encode())<2:
            chunk=self.channel.recv(8192)
            if not chunk:raise RuntimeError('SSH closed before command boundary')
            data.extend(chunk)
            if len(data)>131072:raise RuntimeError('SSH output exceeded test bound')
        text=bytes(data).decode('utf-8',errors='replace').replace('\r','')
        return re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]','',text)

    def marker(self):
        output=self.run('cat /opt/warden/profile.json')
        return next(json.loads(line) for line in output.splitlines() if line.startswith('{"') and 'warden_profile' in line)

    def close(self):
        self.channel.close();self.client.close()


def marker_and_proof():
    # Single connection/shell ensures all reads refer to the same immutable profile snapshot.
    shell=Shell()
    try:
        marker=shell.marker()
        from warden.behavior import profile_files
        hashes={}
        for path,expected in profile_files(marker['warden_profile'], marker['nonce']).items():
            output=shell.run('cat '+path)
            if expected not in output:raise AssertionError('Actual decoy bytes did not match the manifest')
            # Hash the exact bytes independently recovered from the SSH output.
            start=output.index(expected)
            hashes[path]=hashlib.sha256(output[start:start+len(expected)].encode()).hexdigest()
        from warden.normalize import pseudonym
        privacy=(ROOT/'data/privacy.key').read_text().strip().encode()
        sid=pseudonym(privacy,'live:'+marker['session'])
        deadline=time.monotonic()+10
        while time.monotonic()<deadline:
            detail=request('/sessions/'+sid)
            if detail['profile_snapshot']:break
            time.sleep(.2)
        proof=request('/profiles/verify',{'session_id':sid,'nonce':marker['nonce'],'hashes':hashes})
        return marker,proof
    finally:
        shell.close()
