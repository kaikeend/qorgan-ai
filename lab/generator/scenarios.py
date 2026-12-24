import argparse
import json
import random
import zipfile
from datetime import timedelta
from typing import Literal
from uuid import uuid4

import httpx
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.orm import Session

from backend.app.database import db
from backend.app.models.tables import ChangeRequest, now
from lab.generator.seed import (
    CONFIG, CONTROL, DOCS, HOST, PORTS, TEMPLATES, close_requests, document,
    location, set_sources, write,
)


class Options(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    action: Literal["documents", "backup", "settings", "document"]
    change_request: bool = False
    port: Literal[18081, 18082] = 18081
    revision: int = Field(default=2, ge=2, le=99)
    session_minutes: int = Field(default=45, ge=5, le=180)
    sources_available: bool = True


def prepare(options):
    if options.change_request and options.action not in TEMPLATES:
        raise ValueError("No template for this action")
    set_sources(options.sources_available)
    with Session(db.engine) as session, session.begin():
        close_requests(session)
        if options.change_request:
            scope, manifest, description = TEMPLATES[options.action]
            start = now()
            session.add(ChangeRequest(
                ref_id=f"LAB-{uuid4().hex[:12]}", action_type=options.action,
                target_scope=scope, expected_manifest_id=manifest,
                approved_by="edu-ops", valid_from=start, valid_to=start + timedelta(minutes=15),
                status="active", description=description,
            ))


def transfer(port):
    if port not in PORTS:
        raise ValueError("Invalid destination")
    path = location("workspace", "documents.zip")
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name in [*DOCS, CONTROL]:
            archive.write(location("workspace", name), arcname=name)
    response = httpx.post(
        f"http://{HOST}:{port}/upload", content=path.read_bytes(),
        headers={"Content-Type": "application/zip", "X-Filename": path.name},
        trust_env=False, follow_redirects=False, timeout=10,
    )
    response.raise_for_status()
    return {"filename": path.name, "port": port, "sha256": response.json()["sha256"]}


def run_custom_scenario(params):
    options = Options.model_validate(params)
    prepare(options)
    if options.action == "backup":
        return transfer(options.port)
    if options.action == "settings":
        write("workspace", CONFIG, f"audit_enabled=true\nsession_minutes={options.session_minutes}\n")
        return {"files": [CONFIG]}
    names = list(DOCS) if options.action == "documents" else [next(iter(DOCS))]
    for name in names:
        write("workspace", name, document(name, options.revision))
    return {"files": names}


def scenario_1():
    return run_custom_scenario(dict(action="documents", revision=3))


def scenario_2():
    return run_custom_scenario(dict(action="documents", change_request=True))


def scenario_3():
    return run_custom_scenario(dict(action="backup", port=18082))


def scenario_4():
    return run_custom_scenario(dict(action="backup", port=18081, change_request=True))


def scenario_5():
    return run_custom_scenario(dict(action="settings", session_minutes=90))


def scenario_6():
    return run_custom_scenario(dict(action="settings", change_request=True))


def scenario_7():
    return run_custom_scenario(dict(action="document", revision=4, sources_available=False))


SCENARIOS = (scenario_1, scenario_2, scenario_3, scenario_4, scenario_5, scenario_6, scenario_7)


def generate_random_scenario():
    return random.choice(SCENARIOS)()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("number", choices=[*map(str, range(1, 8)), "random"])
    number = parser.parse_args().number
    run = generate_random_scenario if number == "random" else SCENARIOS[int(number) - 1]
    print(json.dumps(run()))
