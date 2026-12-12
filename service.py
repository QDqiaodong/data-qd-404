"""Trusted network endpoints for hot storage, cold storage and archive movement."""

import argparse
import json
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Condition, Lock
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, unquote, urlsplit
from urllib.request import Request, urlopen

from rescue import CorruptPacket
from storage import (Cold, Conflict, Gone, Hot, PAGE, RESCUE_PACKET_MAX,
                     ReserveFull, ServiceUnavailable, address, fingerprint,
                     hold_id, hold_range, position)
from rescue import build_packet, page_count

CUTOVER_TIMEOUT = 30
GC_TIMEOUT = 30
RESCUE_TRAFFIC_MAX = 64 * 1024
DIGEST_LEN = 32
HOLD_PATH_RE = re.compile(r'/holds/([^/]+)\Z')
HOLD_RECORDS_PATH_RE = re.compile(r'/holds/([^/]+)/records\Z')
BATCH_PATH_RE = re.compile(r'/batches/([^/]+)/([^/]+)\Z')
COLD_REPAIR_PATH_RE = re.compile(r'/cold-repairs/([^/]+)\Z')
MAX_BATCH_BODY = 4 * 1024 * 1024


def request(address_, path, payload=None, timeout=5, method=None):
    data = json.dumps(payload).encode() if payload is not None else None
    if method is None:
        method = 'POST' if data is not None else 'GET'
    with urlopen(Request(f'http://{address_}{path}', data=data, method=method),
                 timeout=timeout) as response:
        return json.load(response)


def request_bytes(address_, path, payload, timeout=5):
    """POST JSON and return the raw body together with both body sizes."""
    data = json.dumps(payload).encode()
    request = Request(f'http://{address_}{path}', data=data, method='POST')
    with urlopen(request, timeout=timeout) as response:
        body = response.read()
    return body, len(data), len(body)


def read_http_error(error):
    """Decode a downstream HTTP error without assuming its body is still open.

    A response object may already be closed by the time the exception reaches
    this handler, and entering its context manager again raises ValueError.
    """
    try:
        raw = error.read()
    except (ValueError, OSError):
        raw = b''
    try:
        return json.loads(raw), error.code
    except (ValueError, json.JSONDecodeError):
        return {'error': error.reason or 'downstream request failed'}, error.code


def uri(start, end):
    return f'/records?start={start}&end={end}'


def state(address_, timeout=5):
    result = request(address_, uri(0, 0), timeout=timeout)
    return result['cutoff'], result['head']


class Gateway:
    def __init__(self, hot, cold):
        self.hot, self.cold = hot, cold
        self.lock = Lock()
        self.route_lock = Lock()
        self.resolved = False
        self.swapping = Condition(Lock())
        self.cutover_pending = None

    def current_cold(self):
        if self.resolved:
            return self.cold
        with self.route_lock:
            if not self.resolved:
                effective = request(self.hot, '/route')['cold']
                if effective:
                    self.cold = effective
                self.resolved = True
            return self.cold

    def archive(self):
        cold = self.current_cold()
        with self.lock:
            page = request(self.hot, '/export')
            start, end, rows = page['start'], page['end'], page['rows']
            if not rows:
                return {'cutoff': start}
            # A retried archive may find the whole page already confirmed: the
            # cold commit landed before a kill that lost the receipt, and the
            # reopened hot store advanced its (possibly emergency-side) cutoff.
            # Re-ingesting the same page would look like a cold gap, so verify
            # the durable copy and short-circuit without writing to cold again.
            confirmed_cutoff, _ = state(self.hot)
            if confirmed_cutoff >= end:
                observed = request(cold, uri(start, end))['rows']
                if observed != rows:
                    raise Conflict('cold storage did not retain the confirmed prefix')
                return {'cutoff': confirmed_cutoff}
            expected = fingerprint(rows)
            receipt = request(cold, '/ingest', {'start': start, 'rows': rows,
                                                'batches': page.get('batches') or []})
            if receipt != {'start': start, 'end': end, 'digest': expected}:
                raise Conflict('cold storage did not return the exported prefix')
            try:
                observed = request(cold, uri(start, end))['rows']
            except HTTPError as error:
                read_http_error(error)
                if error.code != 503:
                    raise
                # An archive page extending an isolated (blocked) page is held by
                # the cold store but cannot be read back until the repair lands;
                # the ingest receipt above already proves the durable write.
                state_resp = request(cold, uri(0, 0))
                if not self._intersects(start, end, state_resp.get('blocked') or []):
                    raise
            else:
                if observed != rows:
                    raise Conflict('cold storage did not retain the exported prefix')
        # Trimming outside the archive lock lets an in-flight trim overlap a cutover;
        # a trim that arrives too late is rejected and advances nothing. While the
        # maintenance write lock is held, the hot store instead advances its archive
        # cursor through the emergency side store, which surfaces here as the same
        # confirmed cutoff. Both cases mean the page is durable in cold storage.
        try:
            return request(self.hot, '/trim', {'start': start, 'end': end, 'digest': expected,
                                               'cold': cold})
        except HTTPError as error:
            read_http_error(error)
            if error.code != 409:
                raise
            cutoff, _ = state(self.hot)
            if cutoff < end:
                raise
            # A concurrent archive, or the emergency lock-period trim, already
            # advanced the confirmed cutoff to the end of this page.
            return {'cutoff': cutoff}

    def source_rows(self, cold, start, end):
        snapshot = request(self.hot, uri(start, end))
        cutoff, rows = snapshot['cutoff'], snapshot['rows']
        if start < cutoff:
            rows = request(cold, uri(start, min(end, cutoff)))['rows'] + rows
        if [row[0] for row in rows] != list(range(start + 1, min(end, snapshot['head']) + 1)):
            raise Conflict('hot and cold range is incomplete')
        return rows

    def page_descriptors(self, old, start, end, cutoff):
        """Batch descriptors for a cutover page, from the hot export or old cold."""
        if end > cutoff:
            export = request(self.hot, '/export', timeout=CUTOVER_TIMEOUT)
            if export['start'] == start:
                return export.get('batches') or []
        # Fully trimmed pages only exist in the routed cold store.
        if old is None:
            return []
        return request(old, '/batch-meta',
                       {'start': start, 'end': end}, timeout=CUTOVER_TIMEOUT)['batches']

    def retention_through(self):
        return request(self.hot, uri(0, 0), timeout=CUTOVER_TIMEOUT).get('retention') or 0

    def cutover(self, target):
        address(target)
        # Once a retention boundary has advanced, expired bodies may already have
        # been reclaimed from the routed cold store, so a different target cannot
        # be proven contiguous. Repeating the current cold store stays idempotent.
        if self.retention_through() > 0 and self.current_cold() != target:
            raise Conflict('retention has advanced; replacing the cold store is rejected')
        with self.swapping:
            while self.cutover_pending == target:
                self.swapping.wait()
            if self.cutover_pending is not None:
                raise Conflict('another cold cutover is in progress')
            if self.current_cold() == target:
                return {'cold': target}
            self.cutover_pending = target
        try:
            result = self.move_cold(target)
        finally:
            with self.swapping:
                self.cutover_pending = None
                self.swapping.notify_all()
        return result

    def move_cold(self, target):
        old = self.current_cold()
        for _ in range(8):
            hot_cutoff, hot_head = state(self.hot, timeout=CUTOVER_TIMEOUT)
            target_head = state(target, timeout=CUTOVER_TIMEOUT)[1]
            if target_head > hot_head:
                raise Conflict('cold target holds records beyond the acknowledged log')
            for start in range(0, target_head, PAGE):
                end = min(start + PAGE, target_head)
                expected = self.source_rows(old, start, end)
                observed = request(target, uri(start, end), timeout=CUTOVER_TIMEOUT)['rows']
                if observed != expected:
                    raise Conflict('cold target diverges from the confirmed log')
                # Re-publish batch metadata for pages the target already holds.
                descriptors = self.page_descriptors(old, start, end, hot_cutoff)
                if descriptors:
                    request(target, '/ingest',
                            {'start': start, 'rows': observed, 'batches': descriptors},
                            timeout=CUTOVER_TIMEOUT)
            start = target_head
            while start < hot_head:
                end = min(start + PAGE, hot_head)
                rows = self.source_rows(old, start, end)
                descriptors = self.page_descriptors(old, start, end, hot_cutoff)
                receipt = request(target, '/ingest',
                                  {'start': start, 'rows': rows, 'batches': descriptors},
                                  timeout=CUTOVER_TIMEOUT)
                expected = {'start': start, 'end': end, 'digest': fingerprint(rows)}
                if receipt != expected:
                    raise Conflict('cold target did not confirm the copied prefix')
                if request(target, uri(start, end), timeout=CUTOVER_TIMEOUT)['rows'] != rows:
                    raise Conflict('cold target did not retain the copied prefix')
                start = end
            with self.lock:
                try:
                    installed = request(self.hot, '/route', {'cold': target, 'head': hot_head},
                                        timeout=CUTOVER_TIMEOUT)
                except HTTPError as error:
                    read_http_error(error)
                    if error.code == 409:
                        continue
                    raise
                with self.route_lock:
                    self.cold = installed['cold']
                    self.resolved = True
                return {'cold': target}
        raise Conflict('hot log kept moving during cutover')

    def fetch_rows(self, start, end, snapshot=None):
        snapshot = snapshot or request(self.hot, uri(start, end))
        cold = snapshot.get('cold') or self.current_cold()
        cutoff = snapshot['cutoff']
        archived = request(cold, uri(start, min(end, cutoff)))['rows'] if start < cutoff else []
        return archived + snapshot['rows']

    def cold_blocked(self, cold):
        """Active isolation segments on the routed cold store, ordered by seq."""
        # The state query is the cheap (0,0] read; cold enforces isolation there
        # too, but (0,0] never intersects a segment so it always answers.
        return request(cold, uri(0, 0)).get('blocked') or []

    @staticmethod
    def _intersects(start, end, blocked):
        return any(start < block_end and block_start < end
                   for block_start, block_end in blocked)

    def read(self, start, end):
        snapshot = request(self.hot, uri(start, end))
        through = snapshot.get('retention') or 0
        # Any touch of an expired sequence is 410, even when the page also holds
        # live records or an active investigation covers the expired ones.
        if end > start and start < through:
            raise Gone(f'records up to sequence {through} have expired')
        cold = snapshot.get('cold') or self.current_cold()
        blocked = self.cold_blocked(cold)
        if end > start and self._intersects(start, end, blocked):
            # The cold store enforces the same rule; checking here as well keeps
            # a fully hot (untrimmed) damaged range from leaking through the
            # gateway and guarantees no original fragment is ever returned.
            raise ServiceUnavailable('range is isolated pending an in-place repair')
        rows = self.fetch_rows(start, end, snapshot)
        if [row[0] for row in rows] != list(range(start + 1, min(end, snapshot['head']) + 1)):
            raise Conflict('hot and cold range is incomplete')
        return {'rows': rows, 'cutoff': snapshot['cutoff'], 'head': snapshot['head']}

    def register_hold(self, payload):
        if not isinstance(payload, dict):
            raise ValueError('expected request object')
        hid = hold_id(payload.get('id'))
        start, end = hold_range(payload.get('start'), payload.get('end'))
        return request(self.hot, '/holds', {'id': hid, 'start': start, 'end': end},
                       timeout=GC_TIMEOUT)

    def hold_records(self, hid):
        hold = request(self.hot, '/holds/' + quote(hid, safe=''), timeout=GC_TIMEOUT)
        start, end = hold['start'], hold['end']
        cold = self.current_cold()
        blocked = self.cold_blocked(cold)
        if self._intersects(start, end, blocked):
            raise ServiceUnavailable('investigation range is isolated pending a repair')
        rows = self.fetch_rows(start, end)
        if [row[0] for row in rows] != list(range(start + 1, end + 1)):
            raise Conflict('investigation range is incomplete')
        return {'rows': rows}

    def release_hold(self, hid):
        return request(self.hot, '/holds/' + quote(hid, safe=''), method='DELETE',
                       timeout=GC_TIMEOUT)

    def retention(self, payload):
        if not isinstance(payload, dict):
            raise ValueError('expected request object')
        through = payload.get('through')
        position(through)
        committed = request(self.hot, '/retention', {'through': through},
                            timeout=GC_TIMEOUT)
        # Reclaim inside the same call so a successful response has already
        # returned the expired, unprotected bodies' disk allocation.
        request(self.cold, '/gc',
                {'through': committed['through'], 'holds': committed['holds']},
                timeout=GC_TIMEOUT)
        return {'through': committed['through']}

    def rescue_point(self):
        """Build a portable rescue packet for one confirmed instant of the log.

        The hot snapshot is a single read transaction, so appends, batch commits
        and archives interleaving around this call never produce a mixed view.
        Archived bodies never cross the network: only 32-byte page hashes do,
        which keeps the total gateway<->cold traffic under 64 KiB.
        """
        cold = self.current_cold()
        snapshot = request(self.hot, '/rescue-point', {}, method='POST',
                           timeout=GC_TIMEOUT)
        cutoff, head = snapshot['cutoff'], snapshot['head']
        traffic = 0
        # The state query proves the routed cold store still covers the trim line.
        state_url = f'http://{cold}{uri(0, 0)}'
        with urlopen(Request(state_url, method='GET'), timeout=GC_TIMEOUT) as response:
            state_body = response.read()
        traffic += len(state_body)
        cold_state = json.loads(state_body)
        cold_head = cold_state['head']
        if cold_head < cutoff:
            raise Conflict('routed cold store no longer covers the hot trim line')
        chain, request_size, response_size = request_bytes(
            cold, '/page-digests', {'through': cutoff}, timeout=GC_TIMEOUT)
        traffic += request_size + response_size
        if traffic > RESCUE_TRAFFIC_MAX or \
                len(chain) != page_count(cutoff) * DIGEST_LEN:
            raise Conflict('rescue cold traffic budget exceeded or invalid digest chain')
        packet = build_packet(snapshot, cold_head, chain)
        if len(packet) > RESCUE_PACKET_MAX:
            raise Conflict('rescue packet exceeds 256 KiB')
        return packet


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def do_DELETE(self):
        self.respond()

    def respond(self):
        # Cold batch reads stream straight from SQLite in short transactions; they
        # need their own response path so the whole batch is never buffered here.
        if self.command == 'GET' and isinstance(self.server.backend, Cold) \
                and BATCH_PATH_RE.fullmatch(urlsplit(self.path).path) is not None:
            self.serve_batch()
            return
        # Rescue packets and the cold digest chain are raw octet streams rather
        # than JSON, so they get their own framing path.
        binary_operation = (self.command, urlsplit(self.path).path)
        if binary_operation == ('POST', '/page-digests') and \
                isinstance(self.server.backend, Cold):
            self.serve_binary()
            return
        if binary_operation == ('POST', '/rescue-point') and \
                isinstance(self.server.backend, (Hot, Gateway)):
            self.serve_binary()
            return
        if binary_operation == ('POST', '/cold-audit') and \
                isinstance(self.server.backend, Cold):
            self.serve_binary()
            return
        try:
            result, code = self.route(), 200
        except KeyError:
            result, code = {'error': 'unknown endpoint'}, 404
        except ReserveFull as error:
            result, code = {'error': str(error)}, 429
        except ServiceUnavailable as error:
            result, code = {'error': str(error)}, 503
        except Gone as error:
            result, code = {'error': str(error)}, 410
        except Conflict as error:
            result, code = {'error': str(error)}, 409
        except (ValueError, RecursionError) as error:
            result, code = {'error': str(error)}, 400
        except HTTPError as error:
            result, code = read_http_error(error)
        except (URLError, TimeoutError):
            result, code = {'error': 'storage service unavailable'}, 503
        body = json.dumps(result).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def serve_binary(self):
        # route() is called exactly once: it consumes the request body, so a
        # second call would block waiting for bytes that are already gone.
        try:
            result = self.route()
        except KeyError:
            body, code, content_type = json.dumps(
                {'error': 'unknown endpoint'}).encode(), 404, 'application/json'
        except ServiceUnavailable as error:
            body, code, content_type = json.dumps(
                {'error': str(error)}).encode(), 503, 'application/json'
        except Gone as error:
            body, code, content_type = json.dumps(
                {'error': str(error)}).encode(), 410, 'application/json'
        except Conflict as error:
            body, code, content_type = json.dumps(
                {'error': str(error)}).encode(), 409, 'application/json'
        except (CorruptPacket, ValueError, RecursionError) as error:
            body, code, content_type = json.dumps(
                {'error': str(error)}).encode(), 400, 'application/json'
        except HTTPError as error:
            payload, code = read_http_error(error)
            body, content_type = json.dumps(payload).encode(), 'application/json'
        except (URLError, TimeoutError):
            body, code, content_type = json.dumps(
                {'error': 'storage service unavailable'}).encode(), 503, 'application/json'
        else:
            # The hot store answers with a JSON snapshot; the gateway answers
            # with a fully framed binary rescue packet.
            if isinstance(result, dict):
                body, content_type = json.dumps(result).encode(), 'application/json'
            else:
                body, content_type = result, 'application/octet-stream'
            code = 200
        self.send_response(code)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def serve_batch(self):
        match = BATCH_PATH_RE.fullmatch(urlsplit(self.path).path)
        device, bid = unquote(match.group(1)), unquote(match.group(2))
        try:
            stream = self.server.backend.batch_rows(device, bid)
            first = next(stream)
        except KeyError:
            body = json.dumps({'error': 'batch is not fully archived yet'}).encode()
            self.send_response(404)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        except ServiceUnavailable as error:
            body = json.dumps({'error': str(error)}).encode()
            self.send_response(503)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        except (ValueError, RecursionError) as error:
            body = json.dumps({'error': str(error)}).encode()
            self.send_response(400)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        self.send_response(200)
        self.send_header('Content-Type', 'application/x-ndjson')
        # HTTP/1.0 with Connection: close lets the stream end at EOF without
        # buffering the batch to compute a content length.
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(json.dumps(first, separators=(',', ':')).encode())
        self.wfile.write(b'\n')
        for row in stream:
            self.wfile.write(json.dumps(row, separators=(',', ':')).encode())
            self.wfile.write(b'\n')

    def body(self):
        length = int(self.headers.get('Content-Length', '0'))
        if not 1 <= length <= 65536:
            raise ValueError('invalid request length')
        data = json.loads(self.rfile.read(length))
        if not isinstance(data, dict):
            raise ValueError('expected request object')
        return data

    def raw_packet(self):
        # Cold audits carry the same self-contained application/octet-stream
        # rescue packet as /rescue-point, with the same 256 KiB ceiling.
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            raise CorruptPacket('invalid request length')
        if not 1 <= length <= RESCUE_PACKET_MAX:
            raise CorruptPacket('rescue packet exceeds the supported size')
        return self.rfile.read(length)

    def batch_body(self):
        try:
            length = int(self.headers.get('Content-Length', '0'))
        except ValueError:
            raise ValueError('invalid request length')
        if not 1 <= length <= MAX_BATCH_BODY:
            # Drain the request so the 400 response can still be delivered instead
            # of the client receiving a connection reset on an unread body.
            remaining = max(0, length)
            while remaining:
                swallowed = self.rfile.read(min(remaining, 65536))
                if not swallowed:
                    break
                remaining -= len(swallowed)
            raise ValueError('invalid request length')
        data = json.loads(self.rfile.read(length))
        if not isinstance(data, dict):
            raise ValueError('expected request object')
        return data

    def route(self):
        store = self.server.backend
        url = urlsplit(self.path)
        operation = (self.command, url.path)
        if operation == ('GET', '/health'):
            return {'ready': True}
        if operation == ('GET', '/records'):
            args = parse_qs(url.query)
            return store.read(int(args.get('start', ['0'])[0]), int(args.get('end', ['32'])[0]))
        if isinstance(store, Hot):
            if operation == ('POST', '/append'):
                return {'seq': store.append(self.body().get('body'))}
            if operation == ('POST', '/append-batch'):
                payload = self.batch_body()
                return store.append_batch(payload.get('device'), payload.get('id'),
                                          payload.get('frames'))
            if operation == ('GET', '/export'):
                page = store.export()
                return {'start': page['start'], 'end': page['end'], 'rows': page['rows'],
                        'batches': page['batches']}
            if operation == ('POST', '/trim'):
                body = self.body()
                return {'cutoff': store.trim(body.get('start'), body.get('end'), body.get('digest'),
                                            body.get('cold'))}
            if operation == ('GET', '/route'):
                return store.route()
            if operation == ('POST', '/route'):
                body = self.body()
                return store.install(body.get('cold'), body.get('head'))
            if operation == ('POST', '/holds'):
                body = self.body()
                return store.register_hold(body.get('id'), body.get('start'), body.get('end'))
            if operation == ('POST', '/retention'):
                body = self.body()
                return store.set_retention(body.get('through'))
            if operation == ('POST', '/rescue-point'):
                return store.rescue_point()
            match = HOLD_PATH_RE.fullmatch(url.path)
            if match is not None and self.command in ('GET', 'DELETE'):
                hid = unquote(match.group(1))
                if self.command == 'GET':
                    hold = store.get_hold(hid)
                    if hold is None:
                        raise KeyError(url.path)
                    return hold
                return store.release_hold(hid)
        elif isinstance(store, Cold):
            if operation == ('POST', '/ingest'):
                body = self.body()
                return store.ingest(body.get('start'), body.get('rows'),
                                    body.get('batches'))
            if operation == ('POST', '/batch-meta'):
                body = self.body()
                return {'batches': store.batch_descriptors(
                    body.get('start'), body.get('end'))}
            if operation == ('POST', '/gc'):
                body = self.body()
                return store.gc_expired(body.get('through'), body.get('holds'))
            if operation == ('POST', '/page-digests'):
                return store.page_digests(self.body().get('through'))
            if operation == ('POST', '/cold-audit'):
                return store.audit(self.raw_packet())
            repair_match = COLD_REPAIR_PATH_RE.fullmatch(url.path)
            if repair_match is not None:
                rid = unquote(repair_match.group(1))
                if self.command == 'GET':
                    return store.repair_status(rid)
                if self.command == 'POST':
                    payload = self.body()
                    return store.repair(rid, payload.get('source'))
                raise KeyError(url.path)
        elif isinstance(store, Gateway):
            if operation == ('POST', '/holds'):
                return store.register_hold(self.body())
            if operation == ('POST', '/retention'):
                return store.retention(self.body())
            match = HOLD_RECORDS_PATH_RE.fullmatch(url.path)
            if self.command == 'GET' and match is not None:
                return store.hold_records(unquote(match.group(1)))
            match = HOLD_PATH_RE.fullmatch(url.path)
            if self.command == 'DELETE' and match is not None:
                return store.release_hold(unquote(match.group(1)))
            if operation == ('POST', '/cold-cutover'):
                return store.cutover(self.body().get('cold'))
            if operation == ('POST', '/archive'):
                return store.archive()
            if operation == ('POST', '/rescue-point'):
                return store.rescue_point()
        raise KeyError(url.path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('role', choices=('hot', 'cold', 'gateway', 'restore'))
    parser.add_argument('target')
    parser.add_argument('--cold')
    parser.add_argument('--rescue')
    parser.add_argument('--bind', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8080)
    parser.add_argument('--capture-reserve', type=int, default=None,
                        help='emergency append slots kept available while the '
                             'main SQLite write lock is held (1–64)')
    args = parser.parse_args()
    if args.capture_reserve is not None and not 1 <= args.capture_reserve <= 64:
        parser.error('--capture-reserve must be between 1 and 64')
    if args.role == 'restore':
        if not args.cold or not args.rescue:
            parser.error('restore needs --cold and --rescue')
        from rescue import run_restore
        raise SystemExit(run_restore(args.target, args.cold, args.rescue))
    if args.role == 'gateway':
        if not args.cold:
            parser.error('gateway needs --cold')
        backend = Gateway(args.target, args.cold)
    elif args.role == 'hot':
        backend = Hot(args.target, capture_reserve=args.capture_reserve)
    else:
        backend = Cold(args.target)
    with ThreadingHTTPServer((args.bind, args.port), Handler) as server:
        server.backend = backend
        server.serve_forever()


if __name__ == '__main__':
    main()
