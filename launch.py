"""Local Windows launcher. One supervised process owns all three loopback sockets."""
import argparse
from contextlib import ExitStack
from getpass import getpass
from pathlib import Path
import socket
import subprocess
import sys
import threading
import time
import webbrowser

import httpx
import uvicorn
from dotenv import set_key

ROOT = Path(__file__).resolve().parent
HOST = "127.0.0.1"
URL = f"http://{HOST}:8000"
STATE = ROOT / "data" / "server.pid"
STOP = STATE.with_suffix(".stop")


def setup():
    from ai_agent.deepseek_client import Settings
    from backend.app.database import db
    from lab.generator.seed import seed, location
    db.init_db()
    if not location("manifest", "baseline_v1.json").exists():
        seed()
    config = Settings.load()
    if config.enabled and not config.key.strip():
        provider = input("Provider [groq/deepseek, default groq]: ").strip().lower() or "groq"
        if provider not in ("groq", "deepseek"):
            sys.exit("Unknown provider")
        key = Settings.load(provider).key or getpass("API key (Enter for local mode): ").strip()
        env = ROOT / ".env"
        set_key(str(env), "LLM_PROVIDER", provider)
        if key:
            set_key(str(env), provider.upper() + "_API_KEY", key)
    from backend.app.main import app
    with db.engine.connect() as conn:
        if conn.exec_driver_sql("pragma integrity_check").scalar() != "ok":
            sys.exit("SQLite integrity check failed")
    if not app or not all((ROOT / "frontend" / f).is_file() for f in ("app.js","styles.css","index.html")):
        sys.exit("Missing UI")
    cfg = Settings.load()
    print("Ready: SQLite WAL, lab, API, UI.", cfg.provider if cfg.enabled and cfg.key else "Local rules")


def serve():
    import os
    from backend.app.main import app
    from lab.receiver.server import app as receiver
    from lab.generator.seed import PORTS

    with ExitStack() as stack:
        sockets = [stack.enter_context(socket.create_server((HOST, p))) for p in (8000, *PORTS)]
        def server(target, port, ws):
            return uvicorn.Server(uvicorn.Config(target, host=HOST, port=port, ws=ws,
                access_log=False, proxy_headers=False, log_level="warning"))
        api = server(app, 8000, "websockets-sansio")
        uploads = server(receiver, PORTS[0], "none")
        threads = [threading.Thread(target=s.run, kwargs={"sockets": group}, daemon=True)
                   for s, group in [(uploads, sockets[1:]), (api, sockets[:1])]]
        STOP.unlink(missing_ok=True)
        STATE.write_text(str(os.getpid()))
        try:
            for t in threads:
                t.start()
            while all(t.is_alive() for t in threads) and not STOP.exists():
                time.sleep(.2)
        finally:
            api.should_exit = True
            threads[1].join()
            uploads.should_exit = True
            threads[0].join()
            STOP.unlink(missing_ok=True)
            STATE.unlink(missing_ok=True)


def running():
    import psutil
    try:
        proc = psutil.Process(int(STATE.read_text()))
        return proc.cmdline()[-2:] == [str(ROOT / "launch.py"), "serve"]
    except (OSError, ValueError, psutil.Error):
        return False


def start():
    child = None
    if not running():
        STATE.parent.mkdir(exist_ok=True)
        log = ROOT / "logs" / "launcher.log"
        log.parent.mkdir(exist_ok=True)
        with log.open("ab") as stream:
            child = subprocess.Popen([sys.executable, str(ROOT / "launch.py"), "serve"],
                cwd=ROOT, stdin=subprocess.DEVNULL, stdout=stream, stderr=stream,
                creationflags=subprocess.CREATE_NO_WINDOW)
    with httpx.Client(trust_env=False, timeout=1) as client:
        for _ in range(100):
            if child and child.poll() is not None:
                break
            try:
                if running() and client.get(URL + "/api/health").json().get("status") == "ok":
                    print("QORGAN AI", URL)
                    webbrowser.open(URL + "/")
                    return
            except (httpx.HTTPError, ValueError):
                pass
            time.sleep(.2)
    sys.exit("Startup failed. Check ports 8000, 18081, 18082 and logs/launcher.log")


def stop():
    if running():
        STOP.touch()
        for _ in range(300):
            if not STATE.exists():
                break
            time.sleep(.2)
        else:
            sys.exit("Shutdown pending")
    print("QORGAN AI stopped")


if __name__ == "__main__":
    operations = {"setup": setup, "start": start, "stop": stop, "serve": serve}
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=operations)
    operations[parser.parse_args().command]()
