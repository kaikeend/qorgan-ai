import hashlib
import json
import logging
import socket
import threading
from pathlib import Path
from time import sleep

from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer

from lab.generator.seed import location
from lab.safety import area, safe_resolve_lab_path
from monitoring.base import Collector, result, unavailable
from monitoring.detector import Detector
from monitoring.event_logs import enabled
from monitoring.normalizer import normalize


def file_hash(relative_path):
    if not relative_path or Path(relative_path).anchor:
        raise ValueError("Expected workspace-relative path")
    path = location("workspace", relative_path)
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def baseline(manifest_id):
    if manifest_id not in ("baseline_v1", "baseline_v2"):
        raise ValueError("Unknown manifest")
    if not enabled("manifest"):
        return unavailable("manifest disabled")
    try:
        hashes = json.loads(location("manifest", manifest_id + ".json").read_bytes())
        if not isinstance(hashes, dict) or not hashes:
            return unavailable("Invalid manifest")
        return result(hashes)
    except (OSError, ValueError):
        return unavailable("Manifest not readable")


class Integrity(Collector):
    def collect(self, manifest_id="baseline_v1"):
        ref = baseline(manifest_id)
        if ref["status"] != "collected":
            return ref
        rows = []
        for path, expected in ref["data"].items():
            try:
                digest = file_hash(path)
            except FileNotFoundError:
                digest = None
            except (OSError, ValueError):
                return unavailable("Workspace file inaccessible")
            rows.append(dict(file_path=path, expected=expected, sha256=digest, matches=digest == expected))
        return result(rows)


def temporary(path):
    return path.name.startswith(("~", ".#")) or path.name.lower().endswith(
        (".tmp", ".swp", ".part", ".crdownload", ".bak", ".temp", ".swx", ".ds_store", "thumbs.db"))


class FileMonitor(FileSystemEventHandler):
    def __init__(self, detector):
        super().__init__()
        self.detector = detector
        self.root = area("workspace")
        self.observer = Observer(timeout=0.1)
        self.stop_event = threading.Event()
        self.worker = threading.Thread(target=self._poll, daemon=True)
        self.errors = []

    def _poll(self):
        while not self.stop_event.wait(0.15):
            try:
                self.detector.poll_receipts()
            except Exception as exc:
                self.errors.append(type(exc).__name__)
                logging.exception("Receipt collection failed")
                return

    def __enter__(self):
        self.observer.schedule(self, str(self.root), recursive=True)
        self.observer.start()
        self.worker.start()
        return self

    def __exit__(self, *args):
        self.stop_event.set()
        self.worker.join()
        self.observer.event_queue.join()
        self.observer.stop()
        self.observer.join()
        self.detector.poll_receipts()

    def on_any_event(self, event):
        if event.is_directory or event.event_type not in ("created", "modified", "deleted", "moved"):
            return
        try:
            self._handle(event)
        except (OSError, ValueError) as exc:
            self.errors.append(type(exc).__name__)
        except Exception as exc:
            self.errors.append(type(exc).__name__)
            logging.exception("File collection failed")

    def _handle(self, event):
        action = event.event_type
        src = Path(event.src_path)
        path = Path(event.dest_path) if action == "moved" else src
        if temporary(path):
            if action != "moved" or temporary(src):
                return
            path, action = src, "deleted"
        rel = safe_resolve_lab_path(path, self.root).relative_to(self.root).as_posix()
        meta = {}
        if action == "moved" and not temporary(src):
            meta["old_path"] = safe_resolve_lab_path(src, self.root).relative_to(self.root).as_posix()
        digest = None
        status = "collected"
        if action != "deleted":
            for _ in range(4):
                try:
                    digest = file_hash(rel)
                    break
                except OSError:
                    sleep(.025)
            if not digest:
                status = "unavailable"
        ref = baseline("baseline_v1")
        meta["manifest_status"] = ref["status"]
        if ref["data"] and (status == "collected" or action == "deleted"):
            if rel in ref["data"]:
                meta["matches"] = ref["data"][rel] == digest
            if meta.get("old_path") in ref["data"]:
                meta["matches"] = False
        self.detector.ingest(normalize(self.detector.host_id, "watchdog", action,
            file_path=rel, file_hash=digest, metadata=meta, collection_status=status))


if __name__ == "__main__":
    from backend.app.database import db
    db.init_db()
    try:
        with FileMonitor(Detector(socket.gethostname())) as monitor:
            while monitor.observer.is_alive() and not monitor.errors:
                sleep(1)
            raise RuntimeError(f"Monitor stopped: {monitor.errors}")
    except KeyboardInterrupt:
        pass
