"""Portable rescue packets and offline hot-store reconstruction.

A rescue packet is a single self-contained file the operator carries away from
the site.  It bundles a consistent snapshot of the hot log (trim line, head,
every still-readable body, active investigations and batch registrations), a
hash chain proving the archived prefix that no longer exists in the hot store,
and an end-to-end SHA-256 checksum.

``restore`` rebuilds a writable hot store using only that packet and a cold
copy the operator controls.  Exit codes::

    0  reconstruction succeeded
    1  corrupt packet, unreadable rescue file, or the target path already exists
    2  the candidate cold copy fails a proof (divergent body or descriptor)
    3  the candidate cold copy cannot be reached
"""

import hashlib
import json
import struct
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from storage import (PAGE, RESCUE_MAX_BATCHES, RESCUE_MAX_RECORDS,
                     RESCUE_MAX_SEQ, RESCUE_PACKET_MAX, address, batch_meta,
                     hold_id, hold_range, message, position)

MAGIC = b'RSC1'
VERSION = 1
HEADER = struct.Struct('>4sBIIIII')  # magic, version, cutoff, head, cold_head, json_len, chain_len
DIGEST_LEN = 32
RESTORE_TIMEOUT = 15


class CorruptPacket(Exception):
    """The rescue file is missing, unreadable or fails its own proofs."""


class CandidateConflict(Exception):
    """The candidate cold store is reachable but does not match the packet."""


class CandidateUnreachable(Exception):
    """The candidate cold store cannot be contacted."""


def page_count(through):
    return (through + PAGE - 1) // PAGE if through else 0


def build_packet(snapshot, cold_head, digest_chain):
    """Serialize a hot snapshot plus the archived-prefix hash chain."""
    payload = json.dumps(snapshot, separators=(',', ':')).encode('utf-8')
    header = HEADER.pack(MAGIC, VERSION, snapshot['cutoff'], snapshot['head'],
                         cold_head, len(payload), len(digest_chain))
    body = header + payload + digest_chain
    packet = body + hashlib.sha256(body).digest()
    if len(packet) > RESCUE_PACKET_MAX:
        raise ValueError('rescue packet exceeds 256 KiB')
    return packet


def load_packet(path):
    """Validate framing, checksum and every embedded bound; return snapshot+chain."""
    try:
        with open(path, 'rb') as handle:
            raw = handle.read()
    except OSError as error:
        raise CorruptPacket(f'cannot read rescue packet: {error}')
    return parse_packet(raw)


def parse_packet(raw):
    """Validate an in-memory rescue packet the same way ``load_packet`` does."""
    if not isinstance(raw, (bytes, bytearray)):
        raise CorruptPacket('rescue packet must be an octet stream')
    if len(raw) < HEADER.size + DIGEST_LEN:
        raise CorruptPacket('rescue packet is truncated')
    prefix, checksum = raw[:-DIGEST_LEN], raw[-DIGEST_LEN:]
    if hashlib.sha256(prefix).digest() != checksum:
        raise CorruptPacket('rescue packet checksum mismatch')
    magic, version, cutoff, head, cold_head, json_len, chain_len = HEADER.unpack(
        prefix[:HEADER.size])
    if magic != MAGIC or version != VERSION:
        raise CorruptPacket('unsupported rescue packet format')
    if HEADER.size + json_len + chain_len != len(prefix):
        raise CorruptPacket('rescue packet length fields are inconsistent')
    try:
        snapshot = json.loads(prefix[HEADER.size:HEADER.size + json_len].decode('utf-8'))
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise CorruptPacket(f'rescue snapshot is not valid JSON: {error}')
    chain = prefix[HEADER.size + json_len:]
    _validate_snapshot(snapshot, cutoff, head, cold_head, chain)
    return snapshot, chain, cold_head


def _validate_snapshot(snapshot, cutoff, head, cold_head, chain):
    if not isinstance(snapshot, dict):
        raise CorruptPacket('rescue snapshot must be an object')
    try:
        position(cutoff)
        position(head)
        position(cold_head)
    except ValueError as error:
        raise CorruptPacket(str(error))
    if head > RESCUE_MAX_SEQ or not cutoff <= head or cold_head < cutoff:
        raise CorruptPacket('rescue snapshot cursors are inconsistent')
    rows = snapshot.get('rows')
    if not isinstance(rows, list) or len(rows) > RESCUE_MAX_RECORDS:
        raise CorruptPacket('rescue snapshot carries an invalid untrimmed record set')
    expected_seq = cutoff
    for row in rows:
        if not isinstance(row, list) or len(row) != 2:
            raise CorruptPacket('rescue snapshot row is malformed')
        seq, body = row
        try:
            position(seq)
            message(body)
        except ValueError as error:
            raise CorruptPacket(str(error))
        expected_seq += 1
        if seq != expected_seq:
            raise CorruptPacket('rescue snapshot rows are not contiguous with the trim line')
    if expected_seq != head:
        raise CorruptPacket('rescue snapshot does not reach the recorded head')
    try:
        batches = batch_meta(snapshot.get('batches'))
    except ValueError as error:
        raise CorruptPacket(str(error))
    if len(batches) > RESCUE_MAX_BATCHES:
        raise CorruptPacket('rescue snapshot carries too many batches')
    keys = set()
    for descriptor in batches:
        key = (descriptor['device'], descriptor['id'])
        if key in keys or descriptor['last_seq'] > head:
            raise CorruptPacket('rescue batch registry is inconsistent')
        keys.add(key)
        # A batch split by the trim line could never be proven after the hot loss.
        if descriptor['first_seq'] <= cutoff < descriptor['last_seq']:
            raise CorruptPacket('rescue snapshot splits a batch across the trim line')
    holds = snapshot.get('holds')
    if not isinstance(holds, list) or len(holds) > 16:
        raise CorruptPacket('rescue snapshot carries an invalid investigation set')
    for hold in holds:
        if not isinstance(hold, dict):
            raise CorruptPacket('rescue investigation is malformed')
        try:
            hold_id(hold.get('id'))
            start, end = hold_range(hold.get('start'), hold.get('end'))
        except ValueError as error:
            raise CorruptPacket(str(error))
        if end > head:
            raise CorruptPacket('rescue investigation passes the recorded head')
    if len(chain) != page_count(cutoff) * DIGEST_LEN or len(chain) % DIGEST_LEN:
        raise CorruptPacket('rescue hash chain does not match the trim line')


def _get_json(cold, path):
    request = Request(f'http://{cold}{path}', method='GET')
    with urlopen(request, timeout=RESTORE_TIMEOUT) as response:
        return json.load(response)


def _post_json(cold, path, payload):
    data = json.dumps(payload).encode()
    request = Request(f'http://{cold}{path}', data=data, method='POST',
                      headers={'Content-Type': 'application/json'})
    with urlopen(request, timeout=RESTORE_TIMEOUT) as response:
        return json.load(response)


def _post_bytes(cold, path, payload):
    data = json.dumps(payload).encode()
    request = Request(f'http://{cold}{path}', data=data, method='POST',
                      headers={'Content-Type': 'application/json'})
    with urlopen(request, timeout=RESTORE_TIMEOUT) as response:
        return response.read()


def _candidate_head(cold):
    try:
        return _get_json(cold, '/records?start=0&end=0')['head']
    except (URLError, TimeoutError) as error:
        raise CandidateUnreachable(f'candidate cold store is unreachable: {error}')
    except HTTPError as error:
        with error:
            error.read()
        raise CandidateConflict('candidate cold store rejected its state query')
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        raise CandidateConflict(f'candidate cold store returned an invalid state: {error}')


def _digest_chain(cold, through):
    try:
        chain = _post_bytes(cold, '/page-digests', {'through': through})
    except (URLError, TimeoutError) as error:
        raise CandidateUnreachable(f'candidate cold store is unreachable: {error}')
    except HTTPError as error:
        with error:
            error.read()
        raise CandidateConflict('candidate cold store rejected the digest request')
    if len(chain) != page_count(through) * DIGEST_LEN:
        raise CandidateConflict('candidate returned an invalid digest chain')
    return chain


def _candidate_rows(cold, start, end):
    try:
        return _get_json(cold, f'/records?start={start}&end={end}')['rows']
    except (URLError, TimeoutError) as error:
        raise CandidateUnreachable(f'candidate cold store is unreachable: {error}')
    except HTTPError as error:
        with error:
            error.read()
        raise CandidateConflict('candidate cold store rejected a records query')
    except (KeyError, TypeError, json.JSONDecodeError) as error:
        raise CandidateConflict(f'candidate cold store returned invalid rows: {error}')


def _candidate_descriptors(cold, candidate_head):
    descriptors = {}
    for start in range(0, candidate_head, PAGE):
        end = min(start + PAGE, candidate_head)
        try:
            batch = _post_json(cold, '/batch-meta', {'start': start, 'end': end})['batches']
        except (URLError, TimeoutError) as error:
            raise CandidateUnreachable(f'candidate cold store is unreachable: {error}')
        except HTTPError as error:
            with error:
                error.read()
            raise CandidateConflict('candidate cold store rejected a batch metadata query')
        except (KeyError, TypeError, json.JSONDecodeError) as error:
            raise CandidateConflict(f'candidate returned invalid batch metadata: {error}')
        for descriptor in batch:
            descriptors[(descriptor['device'], descriptor['id'])] = descriptor
    return descriptors


def verify_candidate(cold, snapshot, chain):
    """Prove the candidate cold copy; return its head and the restored trim line."""
    cutoff, head = snapshot['cutoff'], snapshot['head']
    candidate_head = _candidate_head(cold)
    if not isinstance(candidate_head, int) or isinstance(candidate_head, bool) \
            or not cutoff <= candidate_head <= head:
        raise CandidateConflict(
            f'candidate head {candidate_head!r} is outside the trim line {cutoff} '
            f'and rescue head {head}')
    # The archived prefix the hot snapshot no longer carries is proven by hashes,
    # so no archived body has to cross the network again.
    if _digest_chain(cold, cutoff) != chain:
        raise CandidateConflict('candidate archived prefix diverges from the rescue point')
    # Everything the candidate holds above the old trim line must match the
    # packet's readable bodies byte for byte.
    hot_rows = {row[0]: row[1] for row in snapshot['rows']}
    start = cutoff
    while start < candidate_head:
        end = min(start + PAGE, candidate_head)
        observed = _candidate_rows(cold, start, end)
        expected = [[seq, hot_rows[seq]] for seq in range(start + 1, end + 1)]
        if observed != expected:
            raise CandidateConflict(f'candidate body diverges around sequence {start + 1}')
        start = end
    effective_cutoff = cutoff
    registered = _candidate_descriptors(cold, candidate_head)
    for descriptor in snapshot['batches']:
        key = (descriptor['device'], descriptor['id'])
        present = registered.get(key)
        if descriptor['last_seq'] <= cutoff:
            # Batches already finished inside the trimmed prefix must be fully
            # described, or their archived frames could never be delivered again.
            if present != descriptor:
                raise CandidateConflict(f'candidate is missing batch descriptor {key}')
        elif descriptor['last_seq'] <= candidate_head:
            if present is None:
                # A complete post-cutoff batch without a descriptor is tolerable,
                # but the new trim line must stay before that batch so a later
                # archive re-exports its descriptor and can still deliver all of
                # it. The earliest such batch sets the binding limit for them all.
                effective_cutoff = min(effective_cutoff, descriptor['first_seq'] - 1)
            elif present != descriptor:
                raise CandidateConflict(f'candidate batch descriptor diverges for {key}')
    if not cutoff <= effective_cutoff <= candidate_head:
        raise CandidateConflict('restored trim line would leave the provable range')
    return candidate_head, effective_cutoff


def run_restore(target_path, cold, rescue_path):
    """CLI entry point. Returns the process exit code and never raises."""
    from pathlib import Path

    from storage import Hot

    target = Path(target_path)
    try:
        address(cold)
    except ValueError as error:
        print(f'error: {error}', flush=True)
        return 1
    if target.exists():
        print(f'error: target already exists: {target}', flush=True)
        return 1
    try:
        snapshot, chain, _cold_head = load_packet(rescue_path)
    except CorruptPacket as error:
        print(f'error: {error}', flush=True)
        return 1
    try:
        candidate_head, effective_cutoff = verify_candidate(cold, snapshot, chain)
    except CandidateUnreachable as error:
        print(f'error: {error}', flush=True)
        return 3
    except CandidateConflict as error:
        print(f'error: {error}', flush=True)
        return 2
    try:
        Hot.create_restored(target, snapshot, effective_cutoff, cold, candidate_head)
    except Exception as error:  # a half-built target must never be left behind
        for suffix in ('', '-wal', '-shm'):
            try:
                target.with_name(target.name + suffix).unlink()
            except OSError:
                pass
        print(f'error: failed to build the restored hot store: {error}', flush=True)
        return 1
    print(json.dumps({'head': snapshot['head'], 'cutoff': effective_cutoff,
                      'cold': cold, 'cold_head': candidate_head}), flush=True)
    return 0
