"""Persistent IDS events and analyst alert lifecycle."""
import json
import sqlite3
from contextlib import contextmanager
from pathlib import Path


class EventStore:
    def __init__(self, path):
        self.path=Path(path); self.path.parent.mkdir(parents=True,exist_ok=True)
        with self.connect() as db:
            db.execute('''CREATE TABLE IF NOT EXISTS events (id INTEGER PRIMARY KEY, time TEXT,
                src TEXT, dst TEXT, label TEXT, confidence REAL, risk TEXT, source TEXT,
                is_alert INTEGER, status TEXT DEFAULT 'new', row_json TEXT)''')

    @contextmanager
    def connect(self):
        db=sqlite3.connect(self.path,timeout=10);db.row_factory=sqlite3.Row
        try:
            with db:yield db
        finally:db.close()

    def add(self,event,row):
        is_alert=event['label'] not in ('Benign','Unclassified') and event['source']!='Synthetic sample'
        with self.connect() as db:
            db.execute('INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?,?)',(
                event['flow_id'],event['time'],event['src'],event['dst'],event['label'],event['confidence'],
                event['risk'],event['source'],int(is_alert),'new',json.dumps(row,default=str)))

    def recent(self,limit=500):
        with self.connect() as db:
            rows=db.execute('SELECT * FROM events ORDER BY id DESC LIMIT ?',(limit,)).fetchall()
        return [dict(r) for r in rows]

    def summary(self):
        with self.connect() as db:
            total=db.execute('SELECT COUNT(*) FROM events').fetchone()[0]
            alerts=db.execute("SELECT COUNT(*) FROM events WHERE is_alert=1 AND status!='resolved'").fetchone()[0]
            classes=[dict(r) for r in db.execute('SELECT label,COUNT(*) AS count FROM events GROUP BY label')]
            max_id=db.execute('SELECT COALESCE(MAX(id),0) FROM events').fetchone()[0]
        return {'total':total,'open_alerts':alerts,'classes':classes,'max_id':max_id}

    def update(self,event_id,status):
        if status not in ('new','acknowledged','resolved'):raise ValueError('Invalid alert status')
        with self.connect() as db:
            cur=db.execute('UPDATE events SET status=? WHERE id=? AND is_alert=1',(status,event_id))
        return cur.rowcount>0
