"""Durable hot log and immutable cold pages for instrument diagnostics."""

import hashlib
import json
import sqlite3
from contextlib import closing, contextmanager

PAGE = 32
MAX_SEQ = 2**63 - 2


class Conflict(ValueError):
    pass


def position(value):
    if type(value) is not int or not 0 <= value <= MAX_SEQ:
        raise ValueError('invalid record cursor')
    return value


def message(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 128:
        raise ValueError('expected 1–128 characters of diagnostic text')
    value.encode('utf-8')
    return value


def fingerprint(rows):
    return hashlib.sha256(json.dumps(rows, separators=(',', ':')).encode()).hexdigest()


class Partition:
    def __init__(self, path):
        self.path = path
        with closing(self.connect()) as db:
            if db.execute('PRAGMA journal_mode=WAL').fetchone()[0] != 'wal':
                raise RuntimeError('store requires WAL')
            db.executescript('''
                CREATE TABLE IF NOT EXISTS state(id INTEGER PRIMARY KEY CHECK(id=1), cutoff INTEGER, head INTEGER);
                INSERT OR IGNORE INTO state VALUES(1,0,0);
                CREATE TABLE IF NOT EXISTS records(seq INTEGER PRIMARY KEY, body TEXT NOT NULL);
            ''')

    def connect(self):
        db = sqlite3.connect(self.path, timeout=5)
        db.execute('PRAGMA synchronous=FULL')
        return db

    @contextmanager
    def transaction(self, writer=False):
        with closing(self.connect()) as db, db:
            db.execute('BEGIN IMMEDIATE' if writer else 'BEGIN')
            yield db

    @staticmethod
    def state(db):
        return db.execute('SELECT cutoff,head FROM state').fetchone()

    @staticmethod
    def rows(db, start, end):
        return [list(row) for row in db.execute('SELECT seq,body FROM records WHERE seq>? AND seq<=? ORDER BY seq',
                                               (start, end))]

    def read(self, start, end):
        position(start)
        position(end)
        if not 0 <= end - start <= PAGE:
            raise ValueError('requested range exceeds page size')
        with self.transaction() as db:
            cutoff, head = self.state(db)
            return {'cutoff': cutoff, 'head': head, 'rows': self.rows(db, start, end)}


class Hot(Partition):
    def append(self, text):
        message(text)
        with self.transaction(writer=True) as db:
            _, head = self.state(db)
            seq = position(head + 1)
            db.execute('INSERT INTO records VALUES(?,?)', (seq, text))
            db.execute('UPDATE state SET head=?', (seq,))
            return seq

    def export(self):
        with self.transaction() as db:
            cutoff, head = self.state(db)
            end = min(cutoff + PAGE, head)
            return {'start': cutoff, 'end': end, 'rows': self.rows(db, cutoff, end)}

    def trim(self, start, end, checksum):
        position(start)
        position(end)
        if not 1 <= end - start <= PAGE:
            raise ValueError('invalid trim extent')
        with self.transaction(writer=True) as db:
            cutoff, head = self.state(db)
            rows = self.rows(db, start, end)
            if cutoff != start or end > head or len(rows) != end - start or fingerprint(rows) != checksum:
                raise Conflict('hot prefix no longer matches cold receipt')
            db.execute('DELETE FROM records WHERE seq<=?', (end,))
            db.execute('UPDATE state SET cutoff=?', (end,))
            return end


class Cold(Partition):
    def ingest(self, start, rows):
        position(start)
        if not isinstance(rows, list) or not 1 <= len(rows) <= PAGE:
            raise ValueError('invalid archive page size')
        for n, row in enumerate(rows, start + 1):
            if not isinstance(row, list) or len(row) != 2 or position(row[0]) != n:
                raise ValueError('archive records are not contiguous')
            message(row[1])
        end = start + len(rows)
        with self.transaction(writer=True) as db:
            _, head = self.state(db)
            prior = self.rows(db, start, min(end, head))
            overlap = max(0, min(end, head) - start)
            if start > head or prior != rows[:overlap]:
                raise Conflict('cold prefix has a gap or divergent records')
            db.executemany('INSERT INTO records VALUES(?,?)', rows[overlap:])
            db.execute('UPDATE state SET head=?', (max(head, end),))
        return {'start': start, 'end': end, 'digest': fingerprint(rows)}
