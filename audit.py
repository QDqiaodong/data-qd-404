"""Cold-store audit groups and in-place repairs driven by rescue packets.

A rescue packet (see :mod:`rescue`) is the duty officer's independent evidence:
a hash chain proves every fully archived 32-row page, while the still-readable
bodies above the packet's trim line are carried verbatim. The cold store uses
that evidence to:

* isolate every 32-record segment whose current bodies or sequence layout no
  longer match the packet (``POST /cold-audit``), and
* verify replacement pages fetched from a read-only backup copy and hold them
  in a separate staging area until the whole isolated group can be restored at
  the original addresses in one durable transaction (``POST /cold-repairs``).

Nothing proven only by part of a segment is published early: a repaired body is
only reachable through the normal records once the complete group is restored.
"""

import json

from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from rescue import CorruptPacket, parse_packet
from storage import PAGE, address, fingerprint, message, position

REPAIR_FETCH_TIMEOUT = 15


class ReplicaUnavailable(Exception):
    """The read-only backup copy cannot be reached or does not answer."""


def packet_evidence(raw):
    """Validate a raw rescue packet and return its independently proven pieces."""
    snapshot, chain, cold_head = parse_packet(bytes(raw))
    return Evidence(snapshot, chain, cold_head)


class Evidence:
    """The evidence a rescue packet provides for one fixed cut line."""

    def __init__(self, snapshot, chain, cold_head):
        self.snapshot = snapshot
        self.chain = chain
        self.packet_cold_head = cold_head
        self.cutoff = snapshot['cutoff']
        self.head = snapshot['head']
        # Every readable body above the trim line, keyed by sequence number.
        self.bodies = {row[0]: row[1] for row in snapshot['rows']}

    @property
    def segments(self):
        """The 32-aligned evidence segments ``(start, end]`` up to the cut line."""
        result = []
        for start in range(0, self.head, PAGE):
            end = min(start + PAGE, self.head)
            result.append((start, end))
            if end == self.head:
                break
        return result

    def _chain_page(self, start, end):
        index = start // PAGE
        offset = index * 32
        digest = self.chain[offset:offset + 32]
        if len(digest) != 32:
            raise CorruptPacket('rescue hash chain is too short for its trim line')
        return digest

    def verify_rows(self, start, end, rows):
        """Check one ``(start, end]`` page against the packet evidence.

        Returns ``True`` when the page is byte-for-byte proven; a missing row, a
        divergent body or a broken sequence order returns ``False``.
        """
        if not isinstance(rows, list) or len(rows) != end - start:
            return False
        expected_seqs = list(range(start + 1, end + 1))
        if [row[0] if isinstance(row, list) and len(row) == 2 else None
                for row in rows] != expected_seqs:
            return False
        for seq, body in rows:
            try:
                message(body)
            except (ValueError, RecursionError):
                return False
        if end <= self.cutoff:
            # Fully archived pages are proven by the packet's hash chain; this
            # only works because every chain page ends exactly on a 32 boundary.
            return bytes.fromhex(fingerprint(rows)) == self._chain_page(start, end)
        if start >= self.cutoff:
            try:
                reference = [[seq, self.bodies[seq]] for seq in expected_seqs]
            except KeyError:
                return False
            return rows == reference
        # A segment straddling the trim line combines a chain-proven prefix and
        # verbatim snapshot bodies for the rest.
        split = self.cutoff
        if fingerprint(rows[:split - start]) != \
                bytes.hex(self._chain_page(start, split)):
            return False
        for seq in range(split + 1, end + 1):
            if seq not in self.bodies or [seq, self.bodies[seq]] != rows[seq - start - 1]:
                return False
        return True


def fetch_replica_rows(source, start, end):
    """Read one page from a read-only backup's existing ``/records`` endpoint."""
    address(source)
    position(start)
    position(end)
    query = urlencode({'start': start, 'end': end})
    request = Request(f'http://{source}/records?{query}', method='GET')
    try:
        with urlopen(request, timeout=REPAIR_FETCH_TIMEOUT) as response:
            payload = json.load(response)
    except (URLError, TimeoutError, OSError) as error:
        raise ReplicaUnavailable(f'backup copy is unavailable: {error}')
    except HTTPError as error:
        with error:
            try:
                error.read()
            except (ValueError, OSError):
                pass
        raise ReplicaUnavailable('backup copy rejected the records request')
    rows = payload.get('rows') if isinstance(payload, dict) else None
    if not isinstance(rows, list):
        raise ReplicaUnavailable('backup copy returned an invalid records page')
    return rows
