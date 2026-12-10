"""Trusted network endpoints for hot storage, cold storage and archive movement."""

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Condition, Lock
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

from storage import Cold, Conflict, Hot, PAGE, address, fingerprint

CUTOVER_TIMEOUT = 30


def request(address_, path, payload=None, timeout=5):
    data = json.dumps(payload).encode() if payload is not None else None
    with urlopen(Request(f'http://{address_}{path}', data=data), timeout=timeout) as response:
        return json.load(response)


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
            expected = fingerprint(rows)
            receipt = request(cold, '/ingest', {'start': start, 'rows': rows})
            observed = request(cold, uri(start, end))['rows']
            if receipt != {'start': start, 'end': end, 'digest': expected} or observed != rows:
                raise Conflict('cold storage did not return the exported prefix')
        # Trimming outside the archive lock lets an in-flight trim overlap a cutover;
        # a trim that arrives too late is rejected and advances nothing.
        try:
            return request(self.hot, '/trim', {'start': start, 'end': end, 'digest': expected,
                                               'cold': cold})
        except HTTPError as error:
            with error:
                if error.code != 409:
                    raise
            cutoff, _ = state(self.hot)
            if cutoff < end:
                raise
            # A concurrent archive already trimmed this exact page; the data is in cold.
            return {'cutoff': cutoff}

    def source_rows(self, cold, start, end):
        snapshot = request(self.hot, uri(start, end))
        cutoff, rows = snapshot['cutoff'], snapshot['rows']
        if start < cutoff:
            rows = request(cold, uri(start, min(end, cutoff)))['rows'] + rows
        if [row[0] for row in rows] != list(range(start + 1, min(end, snapshot['head']) + 1)):
            raise Conflict('hot and cold range is incomplete')
        return rows

    def cutover(self, target):
        address(target)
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
            _, hot_head = state(self.hot, timeout=CUTOVER_TIMEOUT)
            target_head = state(target, timeout=CUTOVER_TIMEOUT)[1]
            if target_head > hot_head:
                raise Conflict('cold target holds records beyond the acknowledged log')
            for start in range(0, target_head, PAGE):
                end = min(start + PAGE, target_head)
                expected = self.source_rows(old, start, end)
                observed = request(target, uri(start, end), timeout=CUTOVER_TIMEOUT)['rows']
                if observed != expected:
                    raise Conflict('cold target diverges from the confirmed log')
            start = target_head
            while start < hot_head:
                end = min(start + PAGE, hot_head)
                rows = self.source_rows(old, start, end)
                receipt = request(target, '/ingest', {'start': start, 'rows': rows},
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
                    with error:
                        if error.code == 409:
                            continue
                    raise
                with self.route_lock:
                    self.cold = installed['cold']
                    self.resolved = True
                return {'cold': target}
        raise Conflict('hot log kept moving during cutover')

    def read(self, start, end):
        snapshot = request(self.hot, uri(start, end))
        cold = snapshot.get('cold') or self.current_cold()
        cutoff = snapshot['cutoff']
        archived = request(cold, uri(start, min(end, cutoff)))['rows'] if start < cutoff else []
        rows = archived + snapshot['rows']
        if [row[0] for row in rows] != list(range(start + 1, min(end, snapshot['head']) + 1)):
            raise Conflict('hot and cold range is incomplete')
        return {'rows': rows, 'cutoff': cutoff, 'head': snapshot['head']}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.respond()

    def do_POST(self):
        self.respond()

    def respond(self):
        try:
            result, code = self.route(), 200
        except KeyError:
            result, code = {'error': 'unknown endpoint'}, 404
        except Conflict as error:
            result, code = {'error': str(error)}, 409
        except (ValueError, RecursionError) as error:
            result, code = {'error': str(error)}, 400
        except HTTPError as error:
            with error:
                result, code = json.load(error), error.code
        except (URLError, TimeoutError):
            result, code = {'error': 'storage service unavailable'}, 503
        body = json.dumps(result).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def body(self):
        length = int(self.headers.get('Content-Length', '0'))
        if not 1 <= length <= 65536:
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
            if operation == ('GET', '/export'):
                return store.export()
            if operation == ('POST', '/trim'):
                body = self.body()
                return {'cutoff': store.trim(body.get('start'), body.get('end'), body.get('digest'),
                                            body.get('cold'))}
            if operation == ('GET', '/route'):
                return store.route()
            if operation == ('POST', '/route'):
                body = self.body()
                return store.install(body.get('cold'), body.get('head'))
        elif isinstance(store, Cold):
            if operation == ('POST', '/ingest'):
                body = self.body()
                return store.ingest(body.get('start'), body.get('rows'))
        elif operation == ('POST', '/cold-cutover'):
            return store.cutover(self.body().get('cold'))
        elif operation == ('POST', '/archive'):
            return store.archive()
        raise KeyError(url.path)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('role', choices=('hot', 'cold', 'gateway'))
    parser.add_argument('target')
    parser.add_argument('--cold')
    parser.add_argument('--bind', default='127.0.0.1')
    parser.add_argument('--port', type=int, default=8080)
    args = parser.parse_args()
    if args.role == 'gateway':
        if not args.cold:
            parser.error('gateway needs --cold')
        backend = Gateway(args.target, args.cold)
    else:
        backend = (Hot if args.role == 'hot' else Cold)(args.target)
    with ThreadingHTTPServer((args.bind, args.port), Handler) as server:
        server.backend = backend
        server.serve_forever()


if __name__ == '__main__':
    main()
