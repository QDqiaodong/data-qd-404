"""Durable hot log and immutable cold pages for instrument diagnostics."""

import hashlib
import json
import re
import sqlite3
from contextlib import closing, contextmanager, nullcontext as _nullcontext

PAGE = 32
MAX_SEQ = 2**63 - 2
MAX_HOLDS = 16
MAX_BATCH_FRAMES = 2048
# Emergency capture reserve bounds (--capture-reserve).
CAPTURE_RESERVE_MIN = 1
CAPTURE_RESERVE_MAX = 64
# How long a write probes the main database before treating the maintenance
# write lock as held. The emergency path must answer inside two seconds even
# when the probe fails, so this stays well below that budget.
LOCK_PROBE_TIMEOUT = 0.25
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


class ReserveFull(Exception):
    """Every emergency capture slot is occupied by an un-archived record."""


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


def capture_reserve(value):
    if value is None:
        return None
    if type(value) is not int or not CAPTURE_RESERVE_MIN <= value <= CAPTURE_RESERVE_MAX:
        raise ValueError('capture reserve must be an integer between 1 and 64')
    return value


validate_capture_reserve = capture_reserve


def fingerprint(rows):
    return hashlib.sha256(json.dumps(rows, separators=(',', ':')).encode()).hexdigest()


class Partition:
    SCHEMA = '''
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
    '''
    TABLES = ('state', 'records', 'route', 'holds', 'retention', 'batches')

    def __init__(self, path):
        self.path = path
        with closing(self.connect()) as db:
            if db.execute('PRAGMA journal_mode=WAL').fetchone()[0] != 'wal':
                raise RuntimeError('store requires WAL')
            present = {row[0] for row in db.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            if not all(table in present for table in self.TABLES):
                # Only a brand new database initializes its schema in a write
                # transaction. An existing store never reaches this path, so
                # reopening while the maintenance write lock is held needs no
                # write lock: the WAL pragma and the already-present CREATE
                # TABLE IF NOT EXISTS statements are no-op reads under WAL.
                db.executescript(self.SCHEMA)

    def connect(self, timeout=5):
        db = sqlite3.connect(self.path, timeout=timeout)
        db.execute('PRAGMA synchronous=FULL')
        return db

    @contextmanager
    def transaction(self, writer=False):
        with closing(self.connect()) as db, db:
            db.execute('BEGIN IMMEDIATE' if writer else 'BEGIN')
            yield db

    @contextmanager
    def probe_transaction(self):
        """A short busy-timeout write transaction used to detect the held lock."""
        with closing(self.connect(timeout=LOCK_PROBE_TIMEOUT)) as db, db:
            db.execute('BEGIN IMMEDIATE')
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
    def __init__(self, path, capture_reserve=None):
        super().__init__(path)
        self.capture_reserve = validate_capture_reserve(capture_reserve)
        # Emergency appends land in a separate WAL database so the maintenance
        # write lock on the main database can never block them. Every emergency
        # row is durable before its sequence is acknowledged, and the side store
        # alone reconstructs slot occupancy and the archive cursor after a kill.
        self.emergency_path = str(path) + '-emergency'
        if self.capture_reserve is not None:
            with closing(self.emergency_connect()) as edb:
                edb.executescript('''
                    CREATE TABLE IF NOT EXISTS emergency_state(
                        id INTEGER PRIMARY KEY CHECK(id=1), cutoff INTEGER NOT NULL DEFAULT 0);
                    INSERT OR IGNORE INTO emergency_state VALUES(1,0);
                    CREATE TABLE IF NOT EXISTS emergency_records(
                        seq INTEGER PRIMARY KEY, body TEXT NOT NULL);
                ''')

    def emergency_connect(self, timeout=5):
        db = sqlite3.connect(self.emergency_path, timeout=timeout)
        db.execute('PRAGMA journal_mode=WAL')
        db.execute('PRAGMA synchronous=FULL')
        return db

    @contextmanager
    def emergency_transaction(self, writer=False):
        with closing(self.emergency_connect()) as db, db:
            db.execute('BEGIN IMMEDIATE' if writer else 'BEGIN')
            yield db

    @contextmanager
    def emergency_read(self):
        # A plain read connection never takes the side store's write lock, so
        # queries and exports stay available while an emergency trim commits.
        db = self.emergency_connect()
        try:
            yield db
        finally:
            db.close()

    @staticmethod
    def _locked(error):
        return isinstance(error, sqlite3.OperationalError) and 'locked' in str(error).lower()

    def _main_state(self, db):
        return self.state(db)

    def _emergency_cutoff(self, edb):
        row = edb.execute('SELECT cutoff FROM emergency_state WHERE id=1').fetchone()
        return row[0] if row is not None else 0

    def _emergency_rows(self, edb, start, end):
        return [list(row) for row in edb.execute(
            'SELECT seq,body FROM emergency_records WHERE seq>? AND seq<=? ORDER BY seq',
            (start, end))]

    def _emergency_occupied(self, edb):
        return edb.execute('SELECT COUNT(*) FROM emergency_records').fetchone()[0]

    def _effective_state(self, db, edb):
        """The visible (cutoff, head) across the main and emergency stores."""
        cutoff, head = self._main_state(db)
        emergency_cutoff = self._emergency_cutoff(edb) if edb is not None else 0
        if edb is not None:
            extra = edb.execute('SELECT COUNT(*) FROM emergency_records').fetchone()[0]
        else:
            extra = 0
        return (max(cutoff, emergency_cutoff),
                max(head, emergency_cutoff) + extra)

    def _merge_rows(self, db, edb, start, end):
        rows = self.rows(db, start, end)
        if edb is not None:
            rows = sorted(rows + self._emergency_rows(edb, start, end))
        # Rows trimmed through the emergency-only archive cursor remain in the
        # main database while the maintenance lock is held; filter them here.
        cutoff = self._emergency_cutoff(edb) if edb is not None else 0
        return [row for row in rows if row[0] > cutoff]

    def read(self, start, end):
        position(start)
        position(end)
        if not 0 <= end - start <= PAGE:
            raise ValueError('requested range exceeds page size')
        if self.capture_reserve is None:
            with self.transaction() as db:
                cutoff, head = self.state(db)
                route = db.execute('SELECT cold FROM route WHERE id=1').fetchone()
                return {'cutoff': cutoff, 'head': head, 'rows': self.rows(db, start, end),
                        'cold': route[0] if route else None,
                        'retention': self.retention_through(db)}
        with self.transaction() as db, self.emergency_read() as edb:
            cutoff, head = self._effective_state(db, edb)
            route = db.execute('SELECT cold FROM route WHERE id=1').fetchone()
            return {'cutoff': cutoff, 'head': head,
                    'rows': self._merge_rows(db, edb, start, end),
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

    def _reconcile(self, db):
        """Fold the side store back into the main database inside a main write txn.

        Runs on the first main-database write after the maintenance lock is
        released. The INSERT OR IGNORE plus a max(head) update make a crash
        halfway through the fold idempotent: a reopen just re-runs it. Returns
        the folded side state so the caller can reset the side store only after
        this transaction has committed durably.
        """
        if self.capture_reserve is None:
            return None
        with self.emergency_transaction() as edb:
            emergency_cutoff = self._emergency_cutoff(edb)
            side = [list(row) for row in edb.execute(
                'SELECT seq,body FROM emergency_records ORDER BY seq')]
        if not side and emergency_cutoff == 0:
            return None
        cutoff, head = self._main_state(db)
        if side:
            db.executemany('INSERT OR IGNORE INTO records VALUES(?,?)',
                           ((seq, body) for seq, body in side))
        new_cutoff = max(cutoff, emergency_cutoff)
        # The side cursor proves rows through emergency_cutoff were confirmed and
        # archived in cold storage, so the main head must reach it even when every
        # side row has already been trimmed out of the side store.
        new_head = max(head, emergency_cutoff, side[-1][0] if side else 0)
        # Perform the main-database part of the trims the lock deferred: the rows
        # up to the side cursor are durable in the single routed cold store.
        db.execute('DELETE FROM records WHERE seq<=?', (new_cutoff,))
        db.execute('UPDATE state SET cutoff=?, head=?', (new_cutoff, new_head))
        # Keep the routed-cold cursor consistent with the archived prefix. The
        # emergency trims were only accepted against the single routed cold store
        # (trim rejects a foreign cold route), so advancing its head here to the
        # side cursor cannot outrun what that cold store actually holds.
        route = db.execute('SELECT cold,head FROM route WHERE id=1').fetchone()
        if route is not None and emergency_cutoff > route[1]:
            db.execute('UPDATE route SET head=? WHERE id=1', (emergency_cutoff,))
        return True

    def _finish_reconcile(self):
        """Drop the folded emergency rows once their main-database commit is durable."""
        if self.capture_reserve is None:
            return
        with self.emergency_transaction(writer=True) as edb:
            edb.execute('DELETE FROM emergency_records')
            edb.execute('UPDATE emergency_state SET cutoff=0 WHERE id=1')

    def _emergency_append(self, text):
        # A single side-store write transaction both claims a slot and allocates
        # the next continuous sequence, so concurrent contenders can never both
        # take the last slot. The main database is read inside that transaction
        # while the side-store write lock is held, which serializes every
        # emergency allocation. Reads of the locked main database still succeed
        # under WAL and return the pre-lock confirmed head.
        with self.emergency_transaction(writer=True) as edb:
            with closing(self.connect()) as db:
                _, main_head = self._main_state(db)
            emergency_cutoff = self._emergency_cutoff(edb)
            occupied = self._emergency_occupied(edb)
            if occupied >= self.capture_reserve:
                raise ReserveFull('the emergency capture reserve is full')
            seq = position(max(main_head, emergency_cutoff) + occupied + 1)
            edb.execute('INSERT INTO emergency_records VALUES(?,?)', (seq, text))
            return seq

    def append(self, text):
        message(text)
        if self.capture_reserve is None:
            with self.transaction(writer=True) as db:
                _, head = self.state(db)
                seq = position(head + 1)
                db.execute('INSERT INTO records VALUES(?,?)', (seq, text))
                db.execute('UPDATE state SET head=?', (seq,))
                return seq
        try:
            with self.probe_transaction() as db:
                folded = self._reconcile(db)
                _, head = self._main_state(db)
                seq = position(head + 1)
                db.execute('INSERT INTO records VALUES(?,?)', (seq, text))
                db.execute('UPDATE state SET head=?', (seq,))
        except sqlite3.OperationalError as error:
            if self._locked(error):
                return self._emergency_append(text)
            raise
        if folded:
            self._finish_reconcile()
        return seq

    def append_batch(self, device, bid, frames):
        device, bid = batch_key(device), batch_key(bid)
        frames = batch_frames(frames)
        digest = fingerprint([[0, frame] for frame in frames])
        # Batch registration is not admitted through the emergency reserve: while
        # the maintenance lock is held it simply waits on (or reports) the lock,
        # and the reserve stays reserved for ordinary urgent /append traffic.
        with self.transaction(writer=True) as db:
            folded = None
            if self.capture_reserve is not None:
                folded = self._reconcile(db)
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
                result = {'first': first, 'last': last}
            else:
                first = position(head + 1)
                last = position(first + len(frames) - 1)
                db.executemany('INSERT INTO records VALUES(?,?)',
                               ((first + offset, frame) for offset, frame in enumerate(frames)))
                db.execute('UPDATE state SET head=?', (last,))
                db.execute('INSERT INTO batches VALUES(?,?,?,?,?)',
                           (device, bid, first, last, digest))
                result = {'first': first, 'last': last}
        if folded:
            self._finish_reconcile()
        return result

    def export(self):
        if self.capture_reserve is None:
            with self.transaction() as db:
                cutoff, head = self.state(db)
                end = min(cutoff + PAGE, head)
                rows = self.rows(db, cutoff, end)
                descriptors = self._batch_descriptors(db, cutoff, end)
                return {'start': cutoff, 'end': end, 'rows': rows, 'batches': descriptors}
        with self.transaction() as db, self.emergency_read() as edb:
            cutoff, head = self._effective_state(db, edb)
            end = min(cutoff + PAGE, head)
            rows = self._merge_rows(db, edb, cutoff, end)
            descriptors = self._batch_descriptors(db, cutoff, end)
            return {'start': cutoff, 'end': end, 'rows': rows, 'batches': descriptors}

    @staticmethod
    def _batch_descriptors(db, start, end):
        return [dict(device=row[0], id=row[1], first_seq=row[2],
                     last_seq=row[3], digest=row[4])
                for row in db.execute(
                    'SELECT device,id,first_seq,last_seq,digest FROM batches '
                    'WHERE last_seq>? AND last_seq<=? ORDER BY last_seq',
                    (start, end))]

    def rescue_point(self):
        """Snapshot the confirmed log at one instant for an offline rescue packet.

        Only whole batches are accepted: a batch whose frames straddle the trim
        line would be unprovable after the hot disk is lost, so such a state is
        refused with 409 instead of shipping a split batch.
        """
        if self.capture_reserve is None:
            side_cm = None
            db_cm = self.transaction()
        else:
            side_cm = self.emergency_read()
            db_cm = self.transaction()
        with db_cm as db, (side_cm if side_cm is not None else _nullcontext()) as edb:
            cutoff, head = (self.state(db) if edb is None
                            else self._effective_state(db, edb))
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
            rows = (self.rows(db, cutoff, head) if edb is None
                    else self._merge_rows(db, edb, cutoff, head))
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
        if self.capture_reserve is None:
            return self._trim_main(start, end, checksum, cold)
        # Read-only validation on dedicated read connections: the main database
        # stays readable while the maintenance write lock is held. No write may
        # ever run on these connections, or Python sqlite3 would upgrade the read
        # transaction into a writer and mutate the main database under the lock.
        with self.transaction() as db, self.emergency_read() as edb:
            cutoff, head = self._effective_state(db, edb)
            if cutoff != start or end > head:
                raise Conflict('hot prefix no longer matches cold receipt')
            rows = self._merge_rows(db, edb, start, end)
            route = db.execute('SELECT cold,head FROM route WHERE id=1').fetchone()
            if route and cold is not None and route[0] != cold and end > route[1]:
                raise Conflict('trim exceeds what the routed cold store holds')
            if len(rows) != end - start or fingerprint(rows) != checksum:
                raise Conflict('hot prefix no longer matches cold receipt')
        try:
            # A separate short-timeout write connection probes whether the
            # maintenance lock has been released.
            with self.probe_transaction() as db:
                folded = self._reconcile(db)
                result = self._trim_main_locked(db, start, end, checksum, cold)
        except sqlite3.OperationalError as error:
            if not self._locked(error):
                raise
            # The maintenance lock still covers the main database. Advance the
            # archive cursor in the side store instead and release exactly the
            # emergency slots whose pages are now confirmed in cold storage. The
            # main database contents are never modified while the lock is held.
            return self._trim_emergency(start, end)
        if folded:
            self._finish_reconcile()
        return result

    def _trim_main_locked(self, db, start, end, checksum, cold):
        cutoff, head = self.state(db)
        rows = self.rows(db, start, end)
        route = db.execute('SELECT cold,head FROM route WHERE id=1').fetchone()
        if route and cold is not None and route[0] != cold and end > route[1]:
            raise Conflict('trim exceeds what the routed cold store holds')
        if cutoff != start or end > head or len(rows) != end - start \
                or fingerprint(rows) != checksum:
            raise Conflict('hot prefix no longer matches cold receipt')
        db.execute('DELETE FROM records WHERE seq<=?', (end,))
        db.execute('UPDATE state SET cutoff=?', (end,))
        if route and route[0] == cold:
            db.execute('UPDATE route SET head=? WHERE id=1', (max(route[1], end),))
        return end

    def _trim_main(self, start, end, checksum, cold):
        with self.transaction(writer=True) as db:
            return self._trim_main_locked(db, start, end, checksum, cold)

    def _trim_emergency(self, start, end):
        with self.emergency_transaction(writer=True) as edb:
            emergency_cutoff = self._emergency_cutoff(edb)
            # The read-only merged-view validation above already proved that the
            # requested (start, end] page matches the confirmed prefix. The side
            # cursor is advanced idempotently, so an archive retried after a kill
            # (the side cutoff already moved while the main lock stayed held)
            # simply re-confirms the same page instead of conflicting.
            if emergency_cutoff > end:
                raise Conflict('emergency archive cursor passed the trim request')
            # Only emergency rows are removed here; their freed slots return to
            # the reserve. Main-database rows above the side cursor stay put and
            # are hidden by reads until the lock releases and reconciliation runs.
            edb.execute('DELETE FROM emergency_records WHERE seq>? AND seq<=?',
                        (start, end))
            edb.execute('UPDATE emergency_state SET cutoff=? WHERE id=1', (end,))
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
