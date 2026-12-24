import hashlib
import json

from sqlalchemy import select, update
from sqlalchemy.orm import Session

from backend.app.database import db
from backend.app.models.tables import ApprovedDestination, ChangeRequest, now
from lab.safety import area, init_lab, safe_resolve_lab_path

HOST = "127.0.0.1"
PORTS = (18081, 18082)
CONFIG = "config/edu_app.conf"
CONTROL = "docs/control_marker.txt"
DOCS = {
    "docs/vedomost_demo.txt": "Ведомость группы DEMO-41\nУченик D-031 | 86\nУченик D-044 | 94",
    "docs/finance_q4_demo.txt": "Смета IV квартала\nПроект «Орбита-Демо» | 328 000 учебных единиц",
    "docs/contract_edu_demo.txt": "Договор EDU-012\nУчебный центр «Макет» | 12 мест на курсе",
    "docs/schedule_demo.txt": "Расписание DEMO-41\nПонедельник | 10:00 | Введение в анализ данных",
    "docs/inventory_demo.txt": "Инвентарная опись\nЛаборатория D-12 | 16 рабочих станций",
    "docs/library_demo.txt": "Библиотека\nСерия EDU-308 | «Логика для начинающих» | 24 экз.",
}
SETTINGS = "audit_enabled=true\nsession_minutes=30\n"
UPDATE = "audit_enabled=true\nsession_minutes=45\n"
TEMPLATES = {
    "documents": ["docs/*.txt", "baseline_v2", "Плановое обновление учебных документов"],
    "backup": [f"{HOST}:{PORTS[0]}", None, "Копирование комплекта docs/"],
    "settings": [CONFIG, None, UPDATE],
}


def document(name, revision):
    return f"Учебные данные | редакция {revision}\n{DOCS[name]}\n"


def fixtures(revision):
    return {**{name: document(name, revision) for name in DOCS},
            CONTROL: "EDU-CONTROL-2026-01\n", CONFIG: SETTINGS}


def location(folder, name):
    return safe_resolve_lab_path(name, area(folder))


def write(folder, name, text):
    path = location(folder, name)
    path.parent.mkdir(exist_ok=True, parents=True)
    path.write_bytes(text.encode("utf-8"))


def save_json(folder, name, value):
    write(folder, name, json.dumps(value, ensure_ascii=False, indent=2) + "\n")


def set_sources(available):
    save_json("policies", "sources.json", {"manifest": available, "control_log": available})


def close_requests(session):
    session.execute(update(ChangeRequest).where(
        ChangeRequest.ref_id.startswith("LAB-"), ChangeRequest.status == "active"
    ).values(status="closed", valid_to=now()))


def seed():
    init_lab()
    db.init_db()
    for name, text in fixtures(1).items():
        write("workspace", name, text)
    for version in (1, 2):
        hashes = {name: hashlib.sha256(text.encode()).hexdigest()
                  for name, text in fixtures(version).items()}
        save_json("manifest", f"baseline_v{version}.json", hashes)
    set_sources(True)
    save_json("policies", "change_requests.json", [
        dict(action_type=key, target_scope=scope, expected_manifest_id=manifest,
             description=description, status="template")
        for key, (scope, manifest, description) in TEMPLATES.items()
    ])
    with Session(db.engine) as session, session.begin():
        close_requests(session)
        dest = session.scalar(select(ApprovedDestination).filter_by(host=HOST, port=PORTS[0]))
        if dest is None:
            dest = ApprovedDestination(host=HOST, port=PORTS[0], name="EDU-01", purpose="backup")
            session.add(dest)
        dest.active = True


if __name__ == "__main__":
    seed()
