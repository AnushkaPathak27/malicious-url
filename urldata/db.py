import pathlib
import sqlite3

SCHEMA = (pathlib.Path(__file__).parent / "schema.sql").read_text()


def connect(path="data/urls.db"):
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def init(conn):
    conn.executescript(SCHEMA)
    conn.commit()
