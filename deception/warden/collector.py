"""Bounded JSONL tailing with transactional offsets and replay-safe ingestion."""
import hashlib
import threading
from pathlib import Path

from pydantic import ValidationError

from .normalize import MAX_LINE, parse_line
from .storage import Store


class Collector:
    def __init__(self, store: Store, logs: Path, key: bytes):
        self.store, self.logs, self.key = store, logs, key
        self.lock = threading.Lock()
        self.last_error = None

    def poll(self):
        processed = 0
        with self.lock:
            # Rotated files first. Replaying renamed files is safe through persistent deduplication.
            paths = sorted(self.logs.glob("cowrie.json*"), key=lambda p: (p.name == "cowrie.json", p.name))
            for path in paths:
                if path.is_file() and not path.is_symlink():
                    processed += self.read_file(path)
        self.store.publish_control()  # Retry transient publication failures even without new lines.
        return processed

    @staticmethod
    def anchor(f, offset):
        f.seek(max(0, offset - 128))
        return hashlib.sha256(f.read(min(offset, 128))).hexdigest()

    def read_file(self, path: Path):
        total = 0
        with path.open("rb") as f:
            stat = path.stat()
            identity = f"{stat.st_dev}:{stat.st_ino}"
            with self.store.connect() as db:
                checkpoint = db.execute("SELECT * FROM checkpoints WHERE path=?", (str(path.resolve()),)).fetchone()
            offset = 0
            if checkpoint and checkpoint["identity"] == identity and stat.st_size >= checkpoint["offset"]:
                if self.anchor(f, checkpoint["offset"]) == checkpoint["anchor"]:
                    offset = checkpoint["offset"]
            f.seek(offset)
            # Bounded batch prevents a hot log from starving API requests.
            for _ in range(500):
                line = f.readline(MAX_LINE + 1)
                if not line:
                    break
                oversized = len(line) > MAX_LINE
                if oversized:
                    while not line.endswith(b"\n"):
                        line = f.readline(MAX_LINE + 1)
                        if not line:
                            # Retry this partial oversized record when its writer finishes.
                            return total
                elif not line.endswith(b"\n"):
                    break
                end = f.tell()
                event = None
                if not oversized:
                    try:
                        event = parse_line(line, self.key)
                    except (ValueError, TypeError, ValidationError, UnicodeError, RecursionError):
                        pass  # Never persist malformed content or exception values.
                anchor = self.anchor(f, end)
                f.seek(end)
                with self.store.connect() as db:
                    if event is None:
                        self.store.count(db, "rejected")
                    else:
                        self.store.insert(db, event)
                    db.execute("INSERT OR REPLACE INTO checkpoints VALUES (?,?,?,?)",
                               (str(path.resolve()), identity, end, anchor))
                total += 1
        return total

    def run(self, stop: threading.Event, interval: float):
        while not stop.is_set():
            try:
                self.poll()
                self.last_error = None
            except Exception as error:
                # Health exposes only the error class, never untrusted file content.
                self.last_error = type(error).__name__
            stop.wait(interval)
