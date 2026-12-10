"""Durable hot log and immutable cold pages for instrument diagnostics."""

import hashlib
import json
import re
import sqlite3
from contextlib import closing, contextmanager

PAGE = 32
MAX_SEQ = 2**63 - 2
MAX_HOLDS = 16
HOLD_ID_RE = re.compile(r'[a-z0-9-]{1,48}\Z')


class Conflict(ValueError):
    pass


class Gone(Exception):
    """The requested range only covers records that retention has expired."""


def position(value):
    if type(value) is not int or not 0 <= value <= MAX_SEQ:
        raise ValueError('invalid record cursor')
    return value


def hold_id(value):
    if not isinstance(value, str) or HOLD_ID_RE.fullmatch(value) is None:
        raise ValueError('invalid investigation id')
    return value


def hold_range(start, end):
    position(start)
    position(end)
    if not 1 <= end - start <= PAGE:
        raise ValueError('investigation interval must span 1–32 sequences')
    return start, end


def message(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 128:
        raise ValueError('expected 1–128 characters of diagnostic text')
    value.encode('utf-8')
    return value


def address(value):
    if not isinstance(value, str) or not 1 <= len(value) <= 128:
        raise ValueError('expected 1–128 characters of storage address')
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
                CREATE TABLE IF NOT EXISTS route(id INTEGER PRIMARY KEY CHECK(id=1), cold TEXT, head INTEGER);
                CREATE TABLE IF NOT EXISTS holds(id TEXT PRIMARY KEY, start INTEGER NOT NULL, end INTEGER NOT NULL);
                CREATE TABLE IF NOT EXISTS retention(id INTEGER PRIMARY KEY CHECK(id=1), through INTEGER NOT NULL DEFAULT 0);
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
    def retention_through(db):
        row = db.execute('SELECT through FROM retention WHERE id=1').fetchone()
        return row[0] if row is not None else 0

    def reclaim(self):
        """Checkpoint the WAL and rebuild the file so freed pages return disk."""
        db = self.connect()
        try:
            db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
            db.execute('VACUUM')
            db.execute('PRAGMA wal_checkpoint(TRUNCATE)')
        finally:
            db.close()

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

    def route(self):
        with self.transaction() as db:
            row = db.execute('SELECT cold,head FROM route WHERE id=1').fetchone()
            if not row:
                return {'cold': None, 'head': self.state(db)[0]}
            return {'cold': row[0], 'head': row[1]}

    def install(self, cold, head):
        address(cold)
        position(head)
        with self.transaction(writer=True) as db:
            cutoff, current = self.state(db)
            if head < cutoff or head > current:
                raise Conflict('cold target does not cover the unsaved hot prefix')
            db.execute('INSERT INTO route VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET cold=excluded.cold,'
                       'head=excluded.head', (cold, head))
            return {'cold': cold, 'head': head}


class Hot(Partition):
    def read(self, start, end):
        position(start)
        position(end)
        if not 0 <= end - start <= PAGE:
            raise ValueError('requested range exceeds page size')
        with self.transaction() as db:
            cutoff, head = self.state(db)
            route = db.execute('SELECT cold FROM route WHERE id=1').fetchone()
            return {'cutoff': cutoff, 'head': head, 'rows': self.rows(db, start, end),
                    'cold': route[0] if route else None,
                    'retention': self.retention_through(db)}

    def register_hold(self, hid, start, end):
        hold_id(hid)
        hold_range(start, end)
        with self.transaction(writer=True) as db:
            cutoff, head = self.state(db)
            through = self.retention_through(db)
            existing = db.execute('SELECT start,end FROM holds WHERE id=?', (hid,)).fetchone()
            if existing is not None:
                # Retrying the exact reserved interval replays the original result,
                # even when the interval has since crossed the retention boundary.
                if tuple(existing) == (start, end):
                    return {'id': hid, 'start': start, 'end': end}
                raise Conflict('hold id is already used for a different interval')
            if end > head:
                raise Conflict('hold interval contains unconfirmed records')
            if start < through:
                raise Conflict('hold interval contains expired records')
            count = db.execute('SELECT COUNT(*) FROM holds').fetchone()[0]
            if count >= MAX_HOLDS:
                raise Conflict('at most 16 active investigations are allowed')
            db.execute('INSERT INTO holds(id,start,end) VALUES(?,?,?)', (hid, start, end))
            return {'id': hid, 'start': start, 'end': end}

    def get_hold(self, hid):
        with self.transaction() as db:
            row = db.execute('SELECT start,end FROM holds WHERE id=?', (hid,)).fetchone()
        if row is None:
            return None
        return {'id': hid, 'start': row[0], 'end': row[1]}

    def list_holds(self):
        with self.transaction() as db:
            return [{'id': row[0], 'start': row[1], 'end': row[2]}
                    for row in db.execute('SELECT id,start,end FROM holds ORDER BY rowid')]

    def release_hold(self, hid):
        with self.transaction(writer=True) as db:
            db.execute('DELETE FROM holds WHERE id=?', (hid,))
        return {'id': hid}

    def set_retention(self, through):
        position(through)
        with self.transaction(writer=True) as db:
            cutoff, _head = self.state(db)
            current = self.retention_through(db)
            if through > cutoff:
                raise Conflict('retention through exceeds the archived-and-trimmed cutoff')
            if through < current:
                raise Conflict('retention boundary cannot move backwards')
            db.execute('INSERT INTO retention(id,through) VALUES(1,?) '
                       'ON CONFLICT(id) DO UPDATE SET through=excluded.through', (through,))
            # Snapshot the active investigations inside the same write transaction so
            # a registration committing concurrently is covered by this GC pass.
            holds = [{'id': row[0], 'start': row[1], 'end': row[2]}
                     for row in db.execute('SELECT id,start,end FROM holds ORDER BY rowid')]
        self.reclaim()
        return {'through': through, 'holds': holds}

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

    def trim(self, start, end, checksum, cold=None):
        position(start)
        position(end)
        if not 1 <= end - start <= PAGE:
            raise ValueError('invalid trim extent')
        if cold is not None:
            address(cold)
        with self.transaction(writer=True) as db:
            cutoff, head = self.state(db)
            rows = self.rows(db, start, end)
            # The routed cold store only holds records through route.head. A trim from
            # any other store may not remove hot records the routed store lacks.
            route = db.execute('SELECT cold,head FROM route WHERE id=1').fetchone()
            if route and cold is not None and route[0] != cold and end > route[1]:
                raise Conflict('trim exceeds what the routed cold store holds')
            if cutoff != start or end > head or len(rows) != end - start or fingerprint(rows) != checksum:
                raise Conflict('hot prefix no longer matches cold receipt')
            db.execute('DELETE FROM records WHERE seq<=?', (end,))
            db.execute('UPDATE state SET cutoff=?', (end,))
            if route and route[0] == cold:
                db.execute('UPDATE route SET head=? WHERE id=1', (max(route[1], end),))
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

    def gc_expired(self, through, holds):
        """Delete expired bodies except sequences covered by active holds, then reclaim."""
        position(through)
        if not isinstance(holds, list) or len(holds) > MAX_HOLDS:
            raise ValueError('invalid hold coverage')
        intervals = []
        for hold in holds:
            if not isinstance(hold, dict):
                raise ValueError('invalid hold coverage')
            start, end = hold_range(hold.get('start'), hold.get('end'))
            intervals.append((start, end))
        with self.transaction(writer=True) as db:
            if intervals:
                cover = ' OR '.join('(seq > ? AND seq <= ?)' for _ in intervals)
                params = [through]
                for start, end in intervals:
                    params.extend((start, end))
                cursor = db.execute(
                    f'DELETE FROM records WHERE seq <= ? AND NOT ({cover})', params)
            else:
                cursor = db.execute('DELETE FROM records WHERE seq <= ?', (through,))
            deleted = cursor.rowcount
        self.reclaim()
        return {'through': through, 'deleted': deleted}
