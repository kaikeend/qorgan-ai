import asyncio
import hashlib
import json
import os
import tarfile
from io import BytesIO

import httpx
import pytest
from sqlalchemy import inspect, select
from sqlalchemy.orm import Session

from backend.app.database import db
from backend.app.models.tables import ChangeRequest, TransferReceipt, now
from lab import safety
from lab.generator import scenarios as runs
from lab.generator.seed import CONFIG, CONTROL, DOCS, HOST, UPDATE, location, seed
from lab.receiver import server


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    lab = tmp_path / "lab"
    lab.mkdir()
    monkeypatch.setattr(safety, "LAB", lab)
    monkeypatch.setattr(server, "LOG_DIR", tmp_path / "logs")
    monkeypatch.setattr(db, "DB", tmp_path / "test.db")
    monkeypatch.setattr(db, "engine", db.make_engine(db.DB))
    seed()
    yield lab
    db.engine.dispose()


def active():
    with Session(db.engine) as session:
        rows = session.scalars(select(ChangeRequest).filter_by(status="active")).all()
        assert all(row.valid_from <= now() < row.valid_to for row in rows)
        return rows


def matches(version):
    hashes = json.loads(location("manifest", f"baseline_v{version}.json").read_bytes())
    return all(hashlib.sha256(location("workspace", name).read_bytes()).hexdigest() == digest
               for name, digest in hashes.items())


def test_reset(sandbox):
    assert matches(1)
    with db.engine.connect() as con:
        assert con.exec_driver_sql("PRAGMA journal_mode").scalar() == "wal"
        assert len(inspect(con).get_table_names()) == 14 and "alerts" in inspect(con).get_table_names()
    (sandbox / "keep").touch()
    (sandbox / "quarantine" / "item").touch()
    safety.reset_lab()
    assert all(not list(safety.area(name).iterdir()) for name in safety.AREAS)
    assert db.DB.exists() and (sandbox / "keep").exists()
    seed()
    assert matches(1)


def test_paths(sandbox):
    base = safety.area("workspace")
    for path in ["../../etc/passwd", r"C:\Windows\win.ini", r"..\manifest", "a:b", sandbox]:
        with pytest.raises(ValueError):
            safety.safe_resolve_lab_path(path, base)


def test_link(sandbox):
    base = safety.area("workspace")
    link = base / "alias"
    if os.name == "nt":
        import _winapi
        try:
            _winapi.CreateJunction(str(sandbox / "manifest"), str(link))
        except PermissionError:
            pytest.skip("Junction creation blocked by Windows")
    else:
        link.symlink_to(sandbox / "manifest", target_is_directory=True)
    with pytest.raises(ValueError):
        safety.safe_resolve_lab_path("alias/file", base)
    with pytest.raises(ValueError):
        safety.reset_lab()
    assert matches(1)


def test_documents(sandbox):
    runs.scenario_1()
    assert not active() and not matches(1) and not matches(2)
    runs.scenario_2()
    assert active()[0].expected_manifest_id == "baseline_v2" and matches(2)


def test_settings_and_sources(sandbox):
    path = location("workspace", CONFIG)
    runs.scenario_5()
    assert not active() and not matches(1)
    runs.scenario_6()
    assert path.read_text() == UPDATE == active()[0].description
    runs.scenario_7()
    assert not active() and "редакция 4" in location("workspace", next(iter(DOCS))).read_text(encoding="utf-8")
    assert json.loads(location("policies", "sources.json").read_bytes()) == {
        "manifest": False, "control_log": False}
    with pytest.raises(ValueError):
        runs.run_custom_scenario({"action": "backup", "port": 443})
    with pytest.raises(ValueError):
        runs.run_custom_scenario({"action": "backup", "host": "example.org"})


def test_jury(sandbox, monkeypatch):
    runs.run_custom_scenario({"action": "settings", "session_minutes": 55})
    assert "session_minutes=55" in location("workspace", CONFIG).read_text()
    monkeypatch.setattr(runs.random, "choice", lambda choices: choices[5])
    assert runs.generate_random_scenario() == {"files": [CONFIG]}
    assert active()[0].description == UPDATE


def test_transfer_pair(sandbox, monkeypatch):
    async def post(url, content, headers):
        transport = httpx.ASGITransport(app=server.app, client=(HOST, 45000))
        async with httpx.AsyncClient(transport=transport, trust_env=False) as client:
            return await client.post(url, content=content, headers=headers)

    def request(url, content, headers, **kwargs):
        assert not kwargs["trust_env"] and not kwargs["follow_redirects"]
        response = asyncio.run(post(url, content, headers))
        assert response.status_code == 200 and "receiver_kind" not in response.json()
        return response

    monkeypatch.setattr(httpx, "post", request)
    a = runs.scenario_3()
    assert not active()
    b = runs.scenario_4()
    assert active()[0].target_scope == f"{HOST}:18081"
    assert a["sha256"] == b["sha256"]
    url = f"http://{HOST}:18081/upload"
    assert asyncio.run(post(url, b"x" * (server.LIMIT + 1), {})).status_code == 413
    log = (server.LOG_DIR / "receiver_receipts.jsonl").read_text().splitlines()
    with Session(db.engine) as session:
        rows = session.scalars(select(TransferReceipt).order_by(TransferReceipt.id)).all()
        assert [r.destination_port for r in rows] == [18082, 18081]
        for row, line in zip(rows, log, strict=True):
            assert row.sha256 == json.loads(line)["sha256"] == a["sha256"]
            assert row.control_sha256 == hashlib.sha256(location("workspace", CONTROL).read_bytes()).hexdigest()
        for table in ("events", "incidents", "verdicts"):
            assert session.connection().exec_driver_sql(f"SELECT count(*) FROM {table}").scalar() == 0


def test_tar_and_file():
    data = BytesIO()
    with tarfile.open(fileobj=data, mode="w") as archive:
        member = tarfile.TarInfo(CONTROL)
        member.size = 4
        archive.addfile(member, BytesIO(b"demo"))
    digest = hashlib.sha256(b"demo").hexdigest()
    assert server.control_hash("docs.tar", data.getvalue()) == digest
    assert server.control_hash("control_marker.txt", b"demo") == digest
    assert server.control_hash("notes.txt", b"demo") is None
