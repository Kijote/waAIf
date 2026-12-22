"""Local nginx JSONL ingestion; no network or mitigation capabilities."""
import argparse
import json
import os
import sqlite3
import time
import re

MAX_LINE = 65536
BATCH = 256


def initialize(db):
    db.executescript("""
    CREATE TABLE IF NOT EXISTS cursor_state (
        source TEXT PRIMARY KEY, device INTEGER, inode INTEGER, offset INTEGER
    );
    CREATE TABLE IF NOT EXISTS events (
        source TEXT, request_id TEXT, timestamp TEXT, method TEXT,
        status INTEGER, duration REAL, size INTEGER,
        PRIMARY KEY(source, request_id)
    );
    CREATE TABLE IF NOT EXISTS counters (
        source TEXT, name TEXT, value INTEGER NOT NULL,
        PRIMARY KEY(source, name)
    );
    """)


def normalize(row):
    key = row["request_id"]
    if not isinstance(key, str) or not re.fullmatch("[0-9a-f]{32}", key):
        raise ValueError("invalid request ID")
    method = row["request_method"]
    if method not in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "CONNECT", "TRACE"):
        raise ValueError("invalid method")
    status, duration, size = row["status"], row["request_time"], row["bytes_sent"]
    if type(status) is not int or not 100 <= status <= 599:
        raise ValueError("invalid status")
    if type(duration) not in (int, float) or not 0 <= duration <= 86400:
        raise ValueError("invalid duration")
    if type(size) is not int or not 0 <= size < 2**63:
        raise ValueError("invalid size")
    timestamp = row["timestamp"]
    if not isinstance(timestamp, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}[+-]\d{2}:\d{2}", timestamp):
        raise ValueError("invalid timestamp")
    return key, timestamp, method, status, duration, size


def ingest(db, path, source):
    """One bounded batch. Fail closed on rotation/truncation until reconciled."""
    with open(path, "rb") as stream, db:
        stat = os.fstat(stream.fileno())
        old = db.execute("SELECT device,inode,offset FROM cursor_state WHERE source=?", (source,)).fetchone()
        offset = 0
        if old:
            if old[:2] != (stat.st_dev, stat.st_ino) or stat.st_size < old[2]:
                raise RuntimeError("source rotated or truncated; operator reconciliation required")
            offset = old[2]
        stream.seek(offset)
        counts = {"accepted": 0, "invalid": 0, "duplicate": 0}
        for _ in range(BATCH):
            line = stream.readline(MAX_LINE + 1)
            if len(line) > MAX_LINE:
                raise RuntimeError("oversized log line; operator reconciliation required")
            if not line.endswith(b"\n"):
                break
            offset = stream.tell()
            try:
                values = normalize(json.loads(line))
            except (ValueError, KeyError, TypeError, UnicodeError):
                counts["invalid"] += 1
                continue
            result = db.execute("INSERT OR IGNORE INTO events VALUES (?,?,?,?,?,?,?)", (source, *values))
            counts["accepted" if result.rowcount else "duplicate"] += 1
        db.execute("INSERT OR REPLACE INTO cursor_state VALUES (?,?,?,?)", (source, stat.st_dev, stat.st_ino, offset))
        for name, value in counts.items():
            db.execute("INSERT INTO counters VALUES (?,?,?) ON CONFLICT(source,name) DO UPDATE SET value=value+excluded.value", (source, name, value))
        return counts


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("log")
    parser.add_argument("database")
    parser.add_argument("--source", required=True)
    parser.add_argument("--follow", action="store_true")
    args = parser.parse_args()
    os.umask(0o077)
    with sqlite3.connect(args.database) as db:
        db.execute("PRAGMA journal_mode=WAL")
        initialize(db)
        while True:
            counts = ingest(db, args.log, args.source)
            print(json.dumps(counts), flush=True)
            if not args.follow:
                break
            if sum(counts.values()) < BATCH:
                time.sleep(1)


if __name__ == "__main__":
    main()
