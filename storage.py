"""Durable hot log and immutable cold pages for instrument diagnostics."""

import hashlib
import json
import re
import sqlite3
from contextlib import closing, contextmanager

PAGE = 32
MAX_SEQ = 2**63 - 2
MAX_HOLDS = 16
MAX_BATCH_FRAMES = 2048
# Rescue points only support legacy logs that predate the expiry boundary and
# stay small enough for one portable packet.
RESCUE_MAX_SEQ = 32768
RESCUE_MAX_BATCHES = 128
RESCUE_MAX_RECORDS = 128
RESCUE_PACKET_MAX = 256 * 1024
HOLD_ID_RE = re.compile(r'[a-z0-9-]{1,48}\Z')
BATCH_KEY_RE = re.compile(r'[a-z0-9-]{1,48}\Z')


class Conflict(ValueError):
    pass


class BatchInProgress(Conflict):
    """A rescue snapshot would split a registered batch across the trim line."""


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


def batch_key(value):
    if not isinstance(value, str) or BATCH_KEY_RE.fullmatch(value) is None:
        raise ValueError('invalid batch device or id')
    return value


def batch_frames(value):
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_BATCH_FRAMES:
        raise ValueError('a batch must carry 1–2048 ordered frames')
    return [message(frame) for frame in value]


def batch_meta(value):
    """Validate the per-page batch descriptors carried by an export page."""
    if value is None:
        return []
    if not isinstance(value, list):
        raise ValueError('invalid batch descriptors')
    result = []
    for item in value:
        if not isinstance(item, dict):
            raise ValueError('invalid batch descriptors')
        device, bid = batch_key(item.get('device')), batch_key(item.get('id'))
        first, last = position(item.get('first_seq')), position(item.get('last_seq'))
        digest = item.get('digest')
        if not isinstance(digest, str) or not re.fullmatch(r'[0-9a-f]{64}', digest):
            raise ValueError('invalid batch digest')
        if not 1 <= first <= last:
            raise ValueError('invalid batch sequence span')
        result.append({'device': device, 'id': bid, 'first_seq': first,
                       'last_seq': last, 'digest': digest})
    return result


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
                CREATE TABLE IF NOT EXISTS batches(
                    device TEXT NOT NULL, id TEXT NOT NULL,
                    first_seq INTEGER NOT NULL, last_seq INTEGER NOT NULL,
                    digest TEXT NOT NULL, PRIMARY KEY(device, id));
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

    def append_batch(self, device, bid, frames):
        device, bid = batch_key(device), batch_key(bid)
        frames = batch_frames(frames)
        digest = fingerprint([[0, frame] for frame in frames])
        with self.transaction(writer=True) as db:
            _, head = self.state(db)
            registered = db.execute(
                'SELECT first_seq,last_seq,digest FROM batches WHERE device=? AND id=?',
                (device, bid)).fetchone()
            if registered is not None:
                # A retransmitted sweep is answered with the original interval and
                # never allocates new sequences; a different body or order conflicts.
                first, last, stored = registered
                if stored != digest:
                    raise Conflict('batch id is already bound to different frames')
                return {'first': first, 'last': last}
            first = position(head + 1)
            last = position(first + len(frames) - 1)
            db.executemany('INSERT INTO records VALUES(?,?)',
                           ((first + offset, frame) for offset, frame in enumerate(frames)))
            db.execute('UPDATE state SET head=?', (last,))
            db.execute('INSERT INTO batches VALUES(?,?,?,?,?)',
                       (device, bid, first, last, digest))
            return {'first': first, 'last': last}

    def export(self):
        with self.transaction() as db:
            cutoff, head = self.state(db)
            end = min(cutoff + PAGE, head)
            rows = self.rows(db, cutoff, end)
            descriptors = [dict(device=row[0], id=row[1], first_seq=row[2],
                                last_seq=row[3], digest=row[4])
                           for row in db.execute(
                               'SELECT device,id,first_seq,last_seq,digest FROM batches '
                               'WHERE last_seq>? AND last_seq<=? ORDER BY last_seq',
                               (cutoff, end))]
            return {'start': cutoff, 'end': end, 'rows': rows, 'batches': descriptors}

    def rescue_point(self):
        """Snapshot the confirmed log at one instant for an offline rescue packet.

        Only whole batches are accepted: a batch whose frames straddle the trim
        line would be unprovable after the hot disk is lost, so such a state is
        refused with 409 instead of shipping a split batch.
        """
        with self.transaction() as db:
            cutoff, head = self.state(db)
            if self.retention_through(db) > 0:
                raise Conflict('rescue points are rejected once retention has advanced')
            if head > RESCUE_MAX_SEQ:
                raise Conflict('rescue points support at most 32768 confirmed sequences')
            batches = [dict(device=row[0], id=row[1], first_seq=row[2],
                            last_seq=row[3], digest=row[4])
                       for row in db.execute(
                           'SELECT device,id,first_seq,last_seq,digest FROM batches '
                           'ORDER BY last_seq')]
            if len(batches) > RESCUE_MAX_BATCHES:
                raise Conflict('rescue points support at most 128 registered batches')
            holds = [{'id': row[0], 'start': row[1], 'end': row[2]}
                     for row in db.execute('SELECT id,start,end FROM holds ORDER BY rowid')]
            rows = self.rows(db, cutoff, head)
            if len(rows) > RESCUE_MAX_RECORDS:
                raise Conflict('rescue points support at most 128 untrimmed records')
            for descriptor in batches:
                first, last = descriptor['first_seq'], descriptor['last_seq']
                if first <= cutoff < last:
                    raise BatchInProgress('a batch spans the trim line; rescue only accepts '
                                          'whole batches')
            return {'cutoff': cutoff, 'head': head, 'rows': rows,
                    'batches': batches, 'holds': holds}

    @classmethod
    def create_restored(cls, path, snapshot, effective_cutoff, cold_address, cold_head):
        """Build a brand new writable hot store from a verified rescue snapshot.

        The caller has already proven every candidate-cold body; this method only
        materializes the database. Records at or below the effective cutoff live
        in the routed cold store, so only rows above it are inserted here.
        """
        position(effective_cutoff)
        address(cold_address)
        position(cold_head)
        cutoff, head = snapshot['cutoff'], snapshot['head']
        if not cutoff <= effective_cutoff <= head:
            raise ValueError('restored cutoff must stay between the rescue cutoff and head')
        with closing(sqlite3.connect(path)) as bootstrap:
            bootstrap.execute('PRAGMA journal_mode=WAL')
        hot = cls(path)
        with hot.transaction(writer=True) as db:
            db.execute('UPDATE state SET cutoff=?, head=?', (effective_cutoff, head))
            if cutoff < cold_head:
                db.execute('INSERT INTO route VALUES(1,?,?)', (cold_address, cold_head))
            db.executemany('INSERT INTO records VALUES(?,?)',
                           (row for row in snapshot['rows'] if row[0] > effective_cutoff))
            db.executemany('INSERT INTO batches VALUES(?,?,?,?,?)',
                           ((descriptor['device'], descriptor['id'], descriptor['first_seq'],
                             descriptor['last_seq'], descriptor['digest'])
                            for descriptor in snapshot['batches']))
            db.executemany('INSERT INTO holds(id,start,end) VALUES(?,?,?)',
                           ((hold['id'], hold['start'], hold['end']) for hold in snapshot['holds']))
            db.execute('INSERT INTO retention(id,through) VALUES(1,0)')
        return hot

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
    def ingest(self, start, rows, batches=None):
        position(start)
        if not isinstance(rows, list) or not 1 <= len(rows) <= PAGE:
            raise ValueError('invalid archive page size')
        for n, row in enumerate(rows, start + 1):
            if not isinstance(row, list) or len(row) != 2 or position(row[0]) != n:
                raise ValueError('archive records are not contiguous')
            message(row[1])
        descriptors = batch_meta(batches)
        end = start + len(rows)
        with self.transaction(writer=True) as db:
            _, head = self.state(db)
            prior = self.rows(db, start, min(end, head))
            overlap = max(0, min(end, head) - start)
            if start > head or prior != rows[:overlap]:
                raise Conflict('cold prefix has a gap or divergent records')
            db.executemany('INSERT INTO records VALUES(?,?)', rows[overlap:])
            db.execute('UPDATE state SET head=?', (max(head, end),))
            for descriptor in descriptors:
                if not (start < descriptor['last_seq'] <= end):
                    raise ValueError('batch descriptor does not belong to this page')
                db.execute(
                    'INSERT INTO batches VALUES(?,?,?,?,?) ON CONFLICT(device,id) DO UPDATE SET '
                    'first_seq=excluded.first_seq,last_seq=excluded.last_seq,digest=excluded.digest',
                    (descriptor['device'], descriptor['id'], descriptor['first_seq'],
                     descriptor['last_seq'], descriptor['digest']))
        return {'start': start, 'end': end, 'digest': fingerprint(rows)}

    def batch_span(self, device, bid):
        """The registered span of a fully archived batch, or None while incomplete."""
        batch_key(device)
        batch_key(bid)
        db = self.connect()
        try:
            batch = db.execute(
                'SELECT first_seq,last_seq FROM batches WHERE device=? AND id=?',
                (device, bid)).fetchone()
            if batch is None:
                return None
            first, last = batch
            _, head = self.state(db)
            # A descriptor only lands with the page carrying the batch's final frame,
            # and ingestion is contiguous, so head >= last means every frame is durable.
            if head < last:
                return None
            count = db.execute('SELECT COUNT(*) FROM records WHERE seq>=? AND seq<=?',
                               (first, last)).fetchone()[0]
            if count != last - first + 1:
                return None
            return first, last
        finally:
            db.close()

    def page_digests(self, through):
        """One SHA-256 digest per 32-row page ending at or below ``through``.

        The final page may be partial when ``through`` is not page aligned. The
        chain is returned as raw 32-byte hashes, so authenticating a fully
        archived legacy prefix costs only one byte per sequence over HTTP
        instead of re-sending every archived body.
        """
        position(through)
        with self.transaction() as db:
            _, head = self.state(db)
            if through > head:
                raise ValueError('digest request passes the cold head')
            pieces = []
            start = 0
            while start < through:
                end = min(start + PAGE, through)
                rows = self.rows(db, start, end)
                if len(rows) != end - start:
                    raise Conflict('cold store has a gap in its archived prefix')
                pieces.append(bytes.fromhex(fingerprint(rows)))
                start = end
            return b''.join(pieces)

    def batch_descriptors(self, start, end):
        """Batch descriptors whose final frame lives inside the page ``(start,end]``."""
        position(start)
        position(end)
        with self.transaction() as db:
            return [dict(device=row[0], id=row[1], first_seq=row[2],
                         last_seq=row[3], digest=row[4])
                    for row in db.execute(
                        'SELECT device,id,first_seq,last_seq,digest FROM batches '
                        'WHERE last_seq>? AND last_seq<=? ORDER BY last_seq',
                        (start, end))]

    def batch_rows(self, device, bid, chunk=PAGE):
        """Yield ``[seq,body]`` rows of a complete batch in short read transactions.

        Each chunk is fully fetched and its transaction closed before the rows are
        handed out, so no read lock (and no whole-batch Python list) is held while a
        slow client is backed up: another connection can run a truncating WAL
        checkpoint inside the same pause.
        """
        span = self.batch_span(device, bid)
        if span is None:
            raise KeyError(f'/batches/{device}/{bid}')
        first, last = span
        for start in range(first - 1, last, chunk):
            with self.transaction() as db:
                page = [list(row) for row in db.execute(
                    'SELECT seq,body FROM records WHERE seq>? AND seq<=? ORDER BY seq',
                    (start, min(start + chunk, last)))]
            for row in page:
                yield row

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
