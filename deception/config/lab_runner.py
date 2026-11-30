"""Additional Python-level egress/process guard; Docker isolation remains primary."""
import errno
import runpy
import sys


def lab_guard(event, args):
    if event in {"socket.connect", "socket.sendto", "subprocess.Popen", "os.system",
                 "os.exec", "os.posix_spawn", "os.spawn"}:
        raise PermissionError(errno.EPERM, "WARDEN lab blocks outbound connections and native execution")


def main():
    sys.addaudithook(lab_guard)
    if __import__('os').environ.get('WARDEN_ADAPTIVE') == '1':
        sys.path.insert(0, '/warden')
        from adaptive_hook import install
        install()
    sys.argv = ["twistd", "-n", "--umask=0077", "--pidfile=", "--logger",
                "cowrie.python.logfile.stdoutLogger", "cowrie"]
    runpy.run_path("/cowrie/cowrie-env/bin/twistd", run_name="__main__")


if __name__ == "__main__":
    main()
