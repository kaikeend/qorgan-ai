import hashlib
import os
from functools import lru_cache
from pathlib import Path

import psutil

from monitoring.base import Collector, result, unavailable

MAX_EXE = 50 * 1024 * 1024


def sanitized_cmdline(argv):
    # No raw values, positional arguments, URLs or arbitrary option names.
    allowed = {"--verbose", "--debug", "--quiet", "--help", "--version", "-v", "-q"}
    return " ".join(arg if arg in allowed else "[redacted]" for arg in (argv or [])[:24])


@lru_cache(maxsize=256)
def _digest(path, size, mtime_ns, inode):
    with open(path, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (info.st_size, info.st_mtime_ns, info.st_ino) != (size, mtime_ns, inode):
            return None
        return hashlib.file_digest(stream, "sha256").hexdigest()


def exe_hash(exe):
    if not exe or exe.startswith(("\\\\", "//")):
        return None
    try:
        path = Path(exe)
        if not path.is_file():
            return None
        st = path.stat()
        if st.st_size <= MAX_EXE:
            return _digest(exe, st.st_size, st.st_mtime_ns, st.st_ino)
    except (OSError, ValueError):
        pass
    return None


class Processes(Collector):
    def collect(self, limit=None, *, tree=False):
        rows = []
        attrs = ["pid", "ppid", "name", "create_time"]
        if not tree:
            attrs += ["exe", "cmdline", "username", "cpu_percent", "memory_info"]
        try:
            for proc in psutil.process_iter():
                try:
                    row = proc.as_dict(attrs=attrs)
                except (psutil.Error, OSError):
                    continue
                created = row["create_time"]
                row["process_guid"] = f"{proc.pid}:{created}" if created is not None else None
                if not tree:
                    mem = row.pop("memory_info")
                    row["memory_mb"] = round(mem.rss / 2**20, 2) if mem else None
                    row["sanitized_cmdline"] = sanitized_cmdline(row.pop("cmdline"))
                    row["sha256"] = exe_hash(row["exe"])
                rows.append(row)
                if limit and len(rows) >= limit:
                    break
        except (OSError, psutil.Error, RuntimeError) as exc:
            return unavailable(type(exc).__name__)
        return result(rows)

    def tree(self, root_pid=None):
        snapshot = self.collect(tree=True)
        if snapshot["status"] != "collected":
            return snapshot
        nodes = {r["pid"]: dict(r, children=[]) for r in snapshot["data"]}
        roots = []
        for node in nodes.values():
            parent = nodes.get(node["ppid"])
            older = parent and parent["create_time"] is not None and node["create_time"] is not None
            if (parent and parent is not node and
                    (not older or parent["create_time"] <= node["create_time"])):
                parent["children"].append(node["pid"])
            else:
                roots.append(node["pid"])
        if root_pid is not None:
            if root_pid not in nodes:
                return result([])
            roots = [root_pid]
        # Adjacency list, bounded even for stale or cyclic parent references.
        pending, seen = roots.copy(), {}
        while pending:
            pid = pending.pop()
            if pid not in seen:
                seen[pid] = nodes[pid]
                pending.extend(nodes[pid]["children"])
        return result({"roots": roots, "nodes": list(seen.values())})
