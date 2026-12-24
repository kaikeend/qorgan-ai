import hashlib
from datetime import datetime
from fnmatch import fnmatchcase
from pathlib import PurePosixPath

from ai_agent.risk_engine import assess

CONFIG = "config/edu_app.conf"


def analyze(facts):
    """Only incident-linked files and receipts are candidates for a decision."""
    missing, findings, good, bad = [], [], [], []
    points, target = {}, None
    authorized = False

    def rows(key, title, required=False):
        entry = facts.get(key, {})
        status = entry.get("status", "unavailable")
        if status not in ("empty", "collected") or entry.get("truncated"):
            missing.append(f"{title} ({'truncated' if entry.get('truncated') else status})")
            return []
        if required and not entry.get("data"):
            missing.append(title)
        return entry.get("data") or []

    def note(message, *keys):
        refs = [facts[k]["evidence_id"] for k in keys if facts.get(k, {}).get("evidence_id")]
        if refs:
            findings.append(dict(description=message, evidence_ids=refs))

    events = rows("related", "Связанные события", True)
    files = {e["file_path"]: e for e in events if e["source"] == "watchdog" and e["file_path"]}
    transfers = [e for e in events if e["event_type"] == "transfer" and e["source"] == "lab_event_log"]
    requests = rows("changes", "Заявки на изменения")
    if events:
        note(f"Связанных событий: {len(events)}. Файлов: {len(files)}.", "related")
        stamp = datetime.fromisoformat(events[-1]["timestamp"])
        requests = [r for r in requests if r["status"] == "active" and
                    datetime.fromisoformat(r["valid_from"]) <= stamp <= datetime.fromisoformat(r["valid_to"])]
    if transfers:
        receipts = rows("receipts", "Квитанции приёмников", True)
        destinations = rows("destinations", "Политика направлений")
        event = transfers[-1]
        receipt = next((r for r in receipts if r["id"] == event["metadata"].get("receipt_id")
                        and r["sha256"] == event["file_hash"]
                        and r["destination_host"] == event["destination_ip"]
                        and r["destination_port"] == event["destination_port"]), None)
        if not receipt:
            missing.append("Квитанция с совпадающими адресом и хешем")
        else:
            pair = receipt["destination_host"], receipt["destination_port"]
            allowed = any((d["host"], d["port"]) == pair and d["active"]
                          and d["purpose"] == "backup" for d in destinations)
            approved = any(r["action_type"] == "backup" and
                           r["target_scope"] == f"{pair[0]}:{pair[1]}" for r in requests)
            target = next(((path, receipt["sha256"]) for path, e in files.items()
                           if PurePosixPath(path).name == receipt["filename"]
                           and e["file_hash"] == receipt["sha256"]), None)
            if not target:
                missing.append("Локальный архив с подтверждённым хешем")
            if not missing:
                authorized = allowed and approved
                points["Передача контрольного документа"] = 10 if receipt["is_control_doc"] else 0
                if not allowed:
                    points["Направление вне политики"] = 40
                if not approved:
                    points["Нет заявки на передачу"] = 40
                if allowed != approved:
                    missing.append("Согласование расхождения между политикой и заявкой")
                note(f"Порт {pair[1]}. Разрешение по политике: {'да' if allowed else 'нет'}. "
                     f"Заявка на копирование: {'есть' if approved else 'нет'}.",
                     "receipts", "destinations", "changes", "related")
                if authorized:
                    good.append("Резервное копирование согласовано для указанного адреса и порта.")
    elif files:
        rows("file_changes", "Контрольный журнал файлов", True)
        reference = rows("baseline_v1", "Манифест baseline_v1", True)
        changed = [r for r in reference if r["file_path"] in files and not r["matches"]]
        if changed:
            updated = rows("baseline_v2", "Манифест baseline_v2", True)
            paths = {r["file_path"] for r in changed}
            target = next(((r["file_path"], r["sha256"]) for r in changed if r["sha256"]), None)
            if any(r["sha256"] != files[r["file_path"]]["file_hash"] for r in changed):
                missing.append("Хеш на момент события не совпадает с текущим")
            note(f"Отклонений от baseline_v1: {len(changed)}.", "related", "baseline_v1")
            if paths == {CONFIG}:
                authorized = any(r["action_type"] == "settings" and r["target_scope"] == CONFIG
                                 and hashlib.sha256(r["description"].encode()).hexdigest()
                                 == changed[0]["sha256"] for r in requests)
                detail = "Проверка параметров конфигурации по хешу заявки"
            else:
                matches = {r["file_path"] for r in updated if r["matches"]}
                authorized = paths <= matches and any(
                    r["action_type"] == "documents" and r["expected_manifest_id"] == "baseline_v2"
                    and all(fnmatchcase(path, r["target_scope"]) for path in paths)
                    for r in requests)
                detail = "Проверка области заявки и baseline_v2"
            if not missing:
                note(detail + (": совпадение." if authorized else ": нет совпадения."),
                     "changes", "baseline_v1", "baseline_v2")
                if authorized:
                    good.append("Параметры изменения соответствуют действующей заявке.")
                    points["Согласованное изменение"] = 5
                else:
                    points["Нарушена целостность"] = 35
                    points["Нет подходящей заявки"] = 35
                    if CONFIG in paths:
                        points["Защищённая конфигурация"] = 15
                    elif len(paths) >= 2:
                        points["Массовое изменение"] = 10
        elif not missing:
            missing.append("Нет подтверждённого отклонения для указанных файлов")
    elif not missing:
        missing.append("Нет связанных файлов или передач")
    if not authorized and not missing:
        bad = list(k for k,v in points.items() if v)
    verdict, severity, score = assess(points, missing, authorized)
    actions = []
    if not missing and not authorized and target and score >= 65:
        actions.append(dict(action_type="quarantine_lab_file", title="Изолировать учебный файл",
                            reason="Проверить файл до дальнейшего использования.",
                            target_path=target[0], target_sha256=target[1], requires_approval=True))
    summary = ("Требуется ручная проверка." if missing else
               "Операция согласована." if authorized else "Обнаружено несогласованное действие.")
    return dict(verdict=verdict, severity=severity, risk_score=score, summary=summary,
                explanation=summary + " " + "; ".join(missing or good or bad),
                findings=findings, benign_indicators=good, suspicious_indicators=bad,
                missing_information=missing, recommended_actions=actions), points
