"""Durable analyst decisions for the augmented intelligence workflow."""
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path
from datetime import datetime, timezone


class ReviewStore:
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(exist_ok=True, parents=True)
        with self.connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS reviews (
                identity TEXT PRIMARY KEY, process TEXT NOT NULL, remote TEXT NOT NULL,
                disposition TEXT NOT NULL, note TEXT NOT NULL, reviewed_at TEXT NOT NULL,
                evidence TEXT NOT NULL)''')

    @contextmanager
    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.row_factory = sqlite3.Row
        try:
            with db:
                yield db
        finally:
            db.close()

    @staticmethod
    def identity(record):
        return json.dumps([record['process'], record['remote_ip'], record['remote_port']], separators=(',', ':'))

    def save(self, record, disposition, note, evidence):
        if disposition not in ('expected', 'suspicious', 'unreviewed'):
            raise ValueError('Choose expected, suspicious, or unreviewed.')
        if not isinstance(note, str) or len(note) > 2000:
            raise ValueError('Notes must be text with at most 2,000 characters.')
        identity = self.identity(record)
        with self.connect() as db:
            if disposition == 'unreviewed':
                db.execute('DELETE FROM reviews WHERE identity = ?', (identity,))
            else:
                db.execute('''INSERT INTO reviews VALUES (?, ?, ?, ?, ?, ?, ?)
                    ON CONFLICT(identity) DO UPDATE SET disposition=excluded.disposition,
                    note=excluded.note, reviewed_at=excluded.reviewed_at, evidence=excluded.evidence''',
                    (identity, record['process'], record['remote'], disposition, note,
                     datetime.now(timezone.utc).isoformat(), json.dumps(evidence)))

    def all(self):
        with self.connect() as db:
            rows = db.execute('SELECT * FROM reviews ORDER BY reviewed_at DESC').fetchall()
        return [dict(row) for row in rows]

    def mapping(self):
        return {row['identity']: row for row in self.all()}
