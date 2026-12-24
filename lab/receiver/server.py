import gzip
import hashlib
import json
import socket
import tarfile
import zipfile
import zlib
from contextlib import ExitStack
from io import BytesIO
from pathlib import PureWindowsPath

import uvicorn
from fastapi import FastAPI, HTTPException, Request
from sqlalchemy.orm import Session

from backend.app.database import db
from backend.app.models.tables import TransferReceipt, now
from lab.generator.seed import CONTROL, HOST, PORTS
from lab.safety import safe_resolve_lab_path

LIMIT = 5 * 1024 * 1024
MARKER = PureWindowsPath(CONTROL).name
LOG_DIR = db.ROOT / "logs"
app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None)


def limited_read(stream):
    data = stream.read(LIMIT + 1)
    if len(data) > LIMIT:
        raise HTTPException(413, "Archive content too large")
    return data


def scan(archive):
    digest = None
    total = 0
    zipped = isinstance(archive, zipfile.ZipFile)
    entries = archive.infolist() if zipped else archive
    for index, entry in enumerate(entries):
        size = entry.file_size if zipped else entry.size
        total += size
        if index >= 256 or size < 0 or total > LIMIT:
            raise HTTPException(413, "Archive limits exceeded")
        name = entry.filename if zipped else entry.name
        if PureWindowsPath(name).name == MARKER:
            if digest or (entry.is_dir() if zipped else not entry.isfile()):
                raise HTTPException(400, "Invalid control document")
            if zipped and entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
                raise HTTPException(400, "Unsupported compression")
            with (archive.open(entry) if zipped else archive.extractfile(entry)) as stream:
                digest = hashlib.sha256(limited_read(stream)).hexdigest()
    return digest


def control_hash(filename, data):
    """Read members in memory only. No extraction to disk."""
    name = filename.lower()
    try:
        if name.endswith(".zip") or zipfile.is_zipfile(BytesIO(data)):
            with zipfile.ZipFile(BytesIO(data)) as archive:
                return scan(archive)
        if name.endswith((".tar", ".tar.gz", ".tgz")) or data[257:262] == b"ustar" or data.startswith(b"\x1f\x8b"):
            if data.startswith(b"\x1f\x8b"):
                with gzip.GzipFile(fileobj=BytesIO(data)) as stream:
                    data = limited_read(stream)
            with tarfile.open(fileobj=BytesIO(data), mode="r:") as archive:
                return scan(archive)
    except (zipfile.BadZipFile, tarfile.TarError, EOFError, OSError, ValueError,
            RuntimeError, zlib.error, OverflowError) as exc:
        raise HTTPException(400, "Invalid archive") from exc
    return hashlib.sha256(data).hexdigest() if filename == MARKER else None


def record(port, filename, data):
    control = control_hash(filename, data)
    fields = dict(timestamp=now(), destination_host=HOST, destination_port=port,
                  filename=filename, sha256=hashlib.sha256(data).hexdigest(),
                  size_bytes=len(data), client_ip=HOST, is_control_doc=control is not None,
                  control_sha256=control)
    # Internal routing information stays in the receipt stores only.
    row = TransferReceipt(**fields, receiver_kind=f"local_{PORTS.index(port) + 1}")
    log = safe_resolve_lab_path("receiver_receipts.jsonl", LOG_DIR)
    log.parent.mkdir(exist_ok=True)
    with Session(db.engine) as session, session.begin():
        session.add(row)
        session.flush()
        private = dict(fields, id=row.id, timestamp=row.timestamp.isoformat(),
                       receiver_kind=row.receiver_kind)
        with log.open("a", encoding="utf-8") as out:
            out.write(json.dumps(private, ensure_ascii=False) + "\n")
    return fields


@app.post("/upload")
async def upload(request: Request):
    """POST the raw file bytes with X-Filename."""
    host, port = request.scope["server"]
    if host != HOST or port not in PORTS or not request.client or request.client.host != HOST:
        raise HTTPException(403, "Local only")
    if request.headers.get("content-type", "").lower().startswith("multipart/"):
        raise HTTPException(415, "Send raw bytes and X-Filename")
    filename = request.headers.get("x-filename", "upload.bin")
    if (not filename.isprintable() or len(filename) > 255 or filename in ("", ".", "..")
            or PureWindowsPath(filename).name != filename or ":" in filename):
        raise HTTPException(400, "Invalid filename")
    if int(request.headers.get("content-length", 0)) > LIMIT:
        raise HTTPException(413, "Upload too large")
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > LIMIT:
            raise HTTPException(413, "Upload too large")
        data.extend(chunk)
    if not data:
        raise HTTPException(400, "Empty upload")
    return record(port, filename, data)


def main():
    db.init_db()
    config = uvicorn.Config(app, host=HOST, proxy_headers=False, access_log=False, ws="none")
    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.create_server((HOST, port))) for port in PORTS]
        uvicorn.Server(config).run(sockets=sockets)


if __name__ == "__main__":
    main()
