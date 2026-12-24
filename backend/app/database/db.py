from pathlib import Path

from sqlalchemy import URL, create_engine, event

from backend.app.models.tables import Base

ROOT = Path(__file__).resolve().parents[3]
DB = ROOT / "data" / "qorgan.db"


def make_engine(path):
    engine = create_engine(URL.create("sqlite", database=str(path)),
                           connect_args={"timeout": 10, "check_same_thread": False})

    @event.listens_for(engine, "connect")
    def configure(conn, _):
        conn.execute("PRAGMA foreign_keys=ON")
        if conn.execute("PRAGMA journal_mode=WAL").fetchone()[0] != "wal":
            raise RuntimeError("SQLite WAL unavailable")

    return engine


engine = make_engine(DB)


def init_db():
    DB.parent.mkdir(exist_ok=True)
    Base.metadata.create_all(engine)


if __name__ == "__main__":
    init_db()
