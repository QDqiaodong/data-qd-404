"""Trusted network endpoints for hot storage, cold storage and archive movement."""

import argparse
import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from threading import Lock
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlsplit
from urllib.request import Request, urlopen

from storage import Cold, Conflict, Hot, fingerprint


def request(address, path, payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    with urlopen(Request(f'http://{address}{path}', data=data), timeout=5) as response:
        return json.load(response)


def uri(start, end):
    return f'/records?start={start}&end={end}'


class Gateway:
    def __init__(self, hot, cold):
        self.hot, self.cold = hot, cold
        self.lock = Lock()

    def archive(self):
        with self.lock:
            page = request(self.hot, '/export')
            start, end, rows = page['start'], page['end'], page['rows']
            if not rows:
                return {'cutoff': start}
            expected = fingerprint(rows)
            receipt = request(self.cold, '/ingest', {'start': start, 'rows': rows})
            observed = request(self.cold, uri(start, end))['rows']
            if receipt != {'start': start, 'end': end, 'digest': expected} or observed != rows:
                raise Conflict('cold storage did not return the exported prefix')
            return request(self.hot, '/trim', {'start': start, 'end': end, 'digest': expected})

    def read(self, start, end):
        snapshot = request(self.hot, uri(start, end))
        cutoff = snapshot['cutoff']
        archived = request(self.cold, uri(start, min(end, cutoff)))['rows'] if start < cutoff else []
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
                return {'cutoff': store.trim(body.get('start'), body.get('end'), body.get('digest'))}
        elif isinstance(store, Cold):
            if operation == ('POST', '/ingest'):
                body = self.body()
                return store.ingest(body.get('start'), body.get('rows'))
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
