"""
SQLite event storage with simple schema.
Functions:
 - init_db(db_path)
 - save_event(event, verdict, reasons, evidence)
 - export_csv(path)
"""

import sqlite3
import json
from .utils import SQLITE_DB, LOGGER

CREATE_EVENTS = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    timestamp REAL,
    qname TEXT,
    txid INTEGER,
    src_ip TEXT,
    answers TEXT,
    verdict TEXT,
    reasons TEXT,
    evidence TEXT
);
"""

def init_db(db_path=SQLITE_DB):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute(CREATE_EVENTS)
    conn.commit()
    conn.close()

def save_event(event, verdict, reasons, evidence, db_path=SQLITE_DB):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO events (timestamp, qname, txid, src_ip, answers, verdict, reasons, evidence) VALUES (?,?,?,?,?,?,?,?)",
        (
            event.get("timestamp"),
            event.get("qname"),
            event.get("txid"),
            event.get("src_ip"),
            json.dumps(event.get("answers")),
            verdict,
            json.dumps(reasons),
            json.dumps(evidence)
        )
    )
    conn.commit()
    conn.close()
    LOGGER.info(f"Saved event: qname={event.get('qname')} verdict={verdict}")

def export_csv(path, db_path=SQLITE_DB):
    import csv
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("SELECT timestamp, qname, txid, src_ip, answers, verdict, reasons, evidence FROM events")
    rows = cur.fetchall()
    with open(path, "w", newline='') as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp","qname","txid","src_ip","answers","verdict","reasons","evidence"])
        for r in rows:
            writer.writerow(r)
    conn.close()
    LOGGER.info(f"Exported {len(rows)} events to {path}")
