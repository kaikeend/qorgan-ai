import hashlib
import json
import os
import time
from datetime import timedelta

import psutil
import pytest
from sqlalchemy import select
from sqlalchemy.orm import Session

from ai_agent.tools import InvestigationTools, collect_baseline_evidence
from backend.app.database import db
from backend.app.models.tables import (
    Alert, Event, Evidence, Incident, Investigation, TransferReceipt, Verdict, now,
)
from lab import safety
from lab.generator import scenarios
from lab.generator.seed import CONFIG, DOCS, HOST, location, seed
from monitoring.base import register_host
from monitoring.detector import Detector
from monitoring.event_logs import CHANNELS, EventLogs
from monitoring.file_monitor import FileMonitor
from monitoring.normalizer import normalize
from monitoring.processes import Processes, sanitized_cmdline

HOST_ID = "local"


@pytest.fixture
def lab(tmp_path, monkeypatch):
    folder = tmp_path / "lab"
    folder.mkdir()
    monkeypatch.setattr(safety, "LAB", folder)
    monkeypatch.setattr(db, "DB", tmp_path / "test.db")
    monkeypatch.setattr(db, "engine", db.make_engine(db.DB))
    seed()
    yield folder
    db.engine.dispose()


def investigation(incident_id=None):
    with Session(db.engine) as s, s.begin():
        if not incident_id:
            row = Incident(host_id=HOST_ID, title="test", trigger_source="test",
                           event_type="test", status="new")
            s.add(row)
            s.flush()
            incident_id = row.id
        job = Investigation(incident_id=incident_id, status="running", analysis_mode="local")
        s.add(job)
        s.flush()
        return job.id


@pytest.fixture
def tools(lab):
    register_host(HOST_ID)
    return InvestigationTools(investigation())


def wait_until(predicate):
    end = time.monotonic() + 6
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(.05)
    raise AssertionError("watchdog deadline")


def test_live_psutil(tools):
    processes = tools.get_processes(HOST_ID)
    network = tools.get_network_connections(HOST_ID)
    print("psutil", processes["status"], len(processes["data"] or []),
          network["status"], len(network["data"] or []))
    assert processes["status"] == network["status"] == "collected"
    assert any(psutil.pid_exists(p["pid"]) for p in processes["data"])
    assert any(p["process_guid"] == f"{p['pid']}:{p['create_time']}" for p in processes["data"])
    assert all("cmdline" not in p for p in processes["data"])
    assert any(r["laddr"] for r in network["data"])
    assert "secret" not in sanitized_cmdline(["tool", "--token=secret", "secret", "--password", "secret"])
    assert tools.get_process_tree(HOST_ID, os.getpid())["data"]["roots"] == [os.getpid()]
    assert tools.get_host_info(HOST_ID)["status"] == "collected"


def test_windows_logs(lab):
    for channel, codes in CHANNELS.items():
        response = EventLogs(HOST_ID).collect(channel)
        print(channel, response["status"], response.get("reason", ""))
        assert response["status"] in ("collected", "empty", "unavailable")
        if response["status"] == "unavailable":
            assert response["reason"] and response["data"] is None
        for row in response["data"] or []:
            assert row["source"] == channel and row["event_code"] in codes and row["record_id"]


def test_watchdog_scenario_1(lab):
    def complete():
        with Session(db.engine) as s:
            return set(s.scalars(select(Event.file_path))) == set(DOCS)

    with FileMonitor(Detector(HOST_ID)) as monitor:
        scenarios.scenario_1()
        wait_until(complete)
        time.sleep(.3)
    assert not monitor.errors
    with Session(db.engine) as s:
        incident = s.scalars(select(Incident)).one()
        alert = s.scalars(select(Alert)).one()
        assert incident.status == alert.status == "new"
        assert incident.event_type == alert.rule == "mass_change"
        assert incident.verdict is None and s.scalar(select(Verdict)) is None
        assert alert.incident_id == incident.id
        assert any(e.metadata_json.get("status") == "new" for e in s.scalars(select(Event)))
        tools = InvestigationTools(investigation(incident.id))
        events = tools.get_related_events(incident.id)["data"]
        assert {e["file_path"] for e in events} == set(DOCS)
        assert tools.get_file_changes(HOST_ID)["status"] == "collected"


def test_unavailable_scenario_7(tools):
    scenarios.scenario_7()
    for response in [tools.check_file_integrity(), tools.get_file_changes(HOST_ID),
                     EventLogs(HOST_ID).lab()]:
        assert response["status"] == "unavailable" and response["reason"] and response["data"] is None


def test_receipt_projection_and_correlation(tools):
    detector = Detector(HOST_ID)
    digest = hashlib.sha256(b"sample").hexdigest()
    detector.ingest(normalize(HOST_ID, "watchdog", "created", file_path="documents.zip",
                              file_hash=digest))
    with Session(db.engine) as s, s.begin():
        assert not s.scalar(select(Alert))
        s.add(TransferReceipt(destination_host=HOST, destination_port=18082,
              filename="documents.zip", sha256=digest, receiver_kind="private-routing",
              size_bytes=6, client_ip=HOST, is_control_doc=False))
    detector.poll_receipts()
    detector.poll_receipts()
    assert EventLogs(HOST_ID).lab()["data"][0]["source"] == "lab_event_log"
    response = tools.get_transfer_receipts()
    assert response["data"][0]["sha256"] == digest
    detail = tools.get_evidence_details(response["evidence_id"])
    with Session(db.engine) as s:
        assert s.scalars(select(Alert)).one().rule == "archive_transfer"
        ev = s.get(Evidence, (response["evidence_id"], tools.investigation_id))
        assert ev.evidence_id == "EV-001"
        payload = json.dumps([response, ev.raw_excerpt, detail])
        assert "receiver_kind" not in payload and "private-routing" not in payload
        raw = json.dumps(ev.raw_excerpt, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
        assert hashlib.sha256(raw.encode()).hexdigest() == ev.sha256
    other = InvestigationTools(investigation())
    assert other.get_evidence_details("EV-001")["status"] == "empty"


def test_scope_and_validation(tools):
    for value in ["../../Windows/win.ini", r"..\manifest\baseline_v1.json",
                  r"C:\Windows\win.ini", str(location("workspace", CONFIG))]:
        with pytest.raises(ValueError):
            tools.get_file_hash(value)
    for call in [lambda: tools.get_processes(HOST_ID, "5"),
                 lambda: tools.get_network_connections(HOST_ID, 101),
                 lambda: tools.get_host_info("other"), lambda: tools.get_related_events(999),
                 lambda: tools.check_file_integrity("../outside")]:
        with pytest.raises(ValueError):
            call()
    assert tools.get_file_hash(CONFIG)["data"]["sha256"] == hashlib.sha256(
        location("workspace", CONFIG).read_bytes()).hexdigest()
    assert tools.get_approved_destinations()["data"][0]["port"] == 18081
    scenarios.scenario_2()
    assert tools.get_change_requests(True)["data"][0]["expected_manifest_id"] == "baseline_v2"
    assert all(r["matches"] for r in tools.check_file_integrity("baseline_v2")["data"])
    assert not all(r["matches"] for r in tools.check_file_integrity()["data"])


def test_baseline(tools):
    response = collect_baseline_evidence(HOST_ID, tools.investigation_id)
    categories = response["categories"]
    print("collect_ms", response["collect_ms"], {k: v["status"] for k, v in categories.items()})
    assert set(categories) == {"processes", "network", "logins", "file_changes"}
    assert categories["processes"]["status"] == categories["network"]["status"] == "collected"
    assert response["collect_ms"] < 5500
    with Session(db.engine) as s:
        assert set(s.scalars(select(Evidence.evidence_id))) == {f"EV-{n:03}" for n in range(1, 5)}


def test_timeout_and_error(tools, monkeypatch):
    tools.timeout = .05
    monkeypatch.setattr(Processes, "collect", lambda *_: time.sleep(.3))
    assert tools.get_processes(HOST_ID)["status"] == "timeout"
    assert tools.get_change_requests()["status"] == "empty"
    monkeypatch.setattr(Processes, "collect", lambda *_: 1 / 0)
    assert tools.get_processes(HOST_ID)["status"] == "error"


def test_threshold_and_dedup(lab):
    detector = Detector(HOST_ID, threshold=3)
    for path in ["a.txt", "a.txt", "b.txt", "c.txt"]:
        detector.ingest(normalize(HOST_ID, "watchdog", "modified", file_path=path))
        with Session(db.engine) as s:
            assert bool(s.scalar(select(Alert))) == (path == "c.txt")
    with Session(db.engine) as s:
        assert len(s.scalars(select(Alert)).one().event_ids) == 4


def test_config_and_window(lab):
    detector = Detector(HOST_ID)
    stamp = now()
    for sec, path in [(0, CONFIG), (1, CONFIG), (20, CONFIG), (22, next(iter(DOCS)))]:
        detector.ingest(normalize(HOST_ID, "watchdog", "modified", file_path=path,
            timestamp=stamp + timedelta(seconds=sec), metadata={"matches": False}))
    with Session(db.engine) as s:
        assert list(s.scalars(select(Alert.rule).order_by(Alert.id))) == [
            "protected_config", "protected_config", "file_integrity"]
