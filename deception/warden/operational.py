"""Cached observations of Docker. No lifecycle mutations from the dashboard."""
import json
import os
import shutil
import subprocess
import threading
import time
from pathlib import Path
from .settings import ROOT


class Operational:
    def __init__(self):
        self.value={'observed_at':None,'status':'unknown','services':[]}

    def run(self, stop):
        docker=shutil.which('docker')
        if not docker:
            candidate=Path(os.environ.get('LOCALAPPDATA',''))/'Programs/DockerDesktop/resources/bin/docker.exe'
            docker=str(candidate) if candidate.is_file() else None
        while not stop.is_set():
            try:
                if docker is None:
                    raise FileNotFoundError()
                result=subprocess.run([docker,'compose','ps','--all','--format','json'],cwd=ROOT,
                                      capture_output=True,text=True,timeout=8)
                if result.returncode:
                    raise RuntimeError('Docker unavailable')
                rows=[json.loads(line) for line in result.stdout.splitlines() if line.strip()]
                services=[{'service':x['Service'],'state':x['State'],'health':x.get('Health','')} for x in rows]
                ok=len(services)==2 and all(x['state']=='running' and x['health']=='healthy' for x in services)
                self.value={'observed_at':time.time(),'status':'healthy' if ok else 'degraded','services':services}
            except Exception as error:
                self.value={'observed_at':time.time(),'status':'unavailable','services':[],'error':type(error).__name__}
            stop.wait(5)
