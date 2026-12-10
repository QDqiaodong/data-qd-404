import socket
import subprocess
import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Barrier, Event, Lock, Thread
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit

from service import Gateway, Handler, request, uri
from storage import Cold, Hot

ROOT = Path(__file__).resolve().parent


def ready(address):
    deadline = time.monotonic() + 7
    while True:
        try:
            request(address, '/health')
            return
        except (URLError, TimeoutError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(.05)


@contextmanager
def local(backend):
    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        server.backend = backend
        server.daemon_threads = True
        thread = Thread(target=server.serve_forever, kwargs={'poll_interval': .02}, daemon=True)
        thread.start()
        try:
            yield f'127.0.0.1:{server.server_port}'
        finally:
            server.shutdown()
            thread.join()


def error_code(call):
    try:
        call()
    except HTTPError as error:
        with error:
            return error.code
    return 200


def current_cold(hot):
    deadline = time.monotonic() + 10
    while True:
        try:
            return request(hot, '/route')['cold']
        except (URLError, TimeoutError):
            if time.monotonic() >= deadline:
                raise
            time.sleep(.05)


def pages(address, first, last, size=8):
    with ThreadPoolExecutor(max_workers=4) as pool:
        chunks = list(pool.map(lambda start: request(address, uri(start, min(start + size, last)))['rows'],
                               range(first, last, size)))
    return [row for chunk in chunks for row in chunk]


def scenario(hot, cold, gateway):
    for address in (hot, cold, gateway):
        ready(address)

    def append(text):
        return request(hot, '/append', {'body': text})['seq'], text

    recorded = dict(append(f'warmup-{n}') for n in range(36))
    try:
        request(hot, '/trim', {'start': 0, 'end': 32, 'digest': 'wrong'})
    except HTTPError as error:
        with error:
            assert error.code == 409
    else:
        raise AssertionError('mismatched trim proof accepted')
    assert len(request(hot, uri(0, 32))['rows']) == 32

    barrier = Barrier(5, timeout=6)

    def collect(device):
        first = append(f'{device}-start')
        barrier.wait()
        return [first] + [append(f'{device}-{n}') for n in range(9)]

    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(collect, d) for d in ('a', 'b', 'c', 'd')]
        barrier.wait()
        assert request(gateway, '/archive', {}) == {'cutoff': 32}
        for job in jobs:
            recorded.update(job.result(timeout=10))
    assert len(recorded) == 76
    assert request(hot, uri(0, 32))['rows'] == []
    assert len(request(cold, uri(0, 32))['rows']) == 32
    actual = []
    for start in range(0, 76, 24):
        actual.extend(request(gateway, uri(start, start + 24))['rows'])
    assert actual == [[n, recorded[n]] for n in range(1, 77)]
    assert request(gateway, '/archive', {}) == {'cutoff': 64}
    assert request(gateway, uri(60, 76))['rows'] == [[n, recorded[n]] for n in range(61, 77)]
    print('Wrong proof rejected; 76 acknowledged diagnostics kept across hot/cold boundaries at 32 and 64')


class Held:
    """Storage server that holds one endpoint before execution until released."""

    def __init__(self, backend, operation, after=1):
        self.backend, self.operation, self.after = backend, '/' + operation.lstrip('/'), after
        self.entered, self.release, self.guard = Event(), Event(), Lock()
        self.release.set()
        self.calls = 0
        self.server = self.thread = None

    def hold(self):
        with self.guard:
            self.entered.clear()
            self.release.clear()
            self.calls = 0

    def wait_entered(self):
        assert self.entered.wait(6), f'{self.operation} never reached the held endpoint'

    @property
    def address(self):
        return f'127.0.0.1:{self.server.server_port}'

    def start(self):
        outer = self
        current = self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        current.daemon_threads = True
        current.backend = self.backend

        class HeldHandler(Handler):
            def route(handler):
                if (handler.command, urlsplit(handler.path).path) == ('POST', outer.operation):
                    with outer.guard:
                        outer.calls += 1
                        if outer.calls == outer.after:
                            outer.entered.set()
                            outer.release.wait(10)
                return Handler.route(handler)

        current.RequestHandlerClass = HeldHandler
        self.thread = Thread(target=current.serve_forever, kwargs={'poll_interval': .02}, daemon=True)
        self.thread.start()
        return self.address

    def stop(self):
        if self.server:
            self.release.set()
            self.server.shutdown()
            self.server.server_close()
            self.thread.join(timeout=1)
            self.server = self.thread = None

    def resume(self):
        self.release.set()

    @contextmanager
    def serving(self):
        self.start()
        try:
            yield self.address
        finally:
            self.stop()


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


class RealGateway:
    """A gateway process that may be forcibly killed and reopened with identical arguments."""

    def __init__(self, hot, cold):
        self.hot, self.cold, self.port = hot, cold, free_port()
        self.process = None

    @property
    def address(self):
        return f'127.0.0.1:{self.port}'

    def start(self):
        self.process = subprocess.Popen(
            [sys.executable, '-B', 'service.py', 'gateway', self.hot, '--cold', self.cold,
             '--bind', '127.0.0.1', '--port', str(self.port)],
            cwd=ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        ready(self.address)

    def kill(self):
        if self.process:
            self.process.kill()
            self.process.wait(timeout=5)
            self.process = None

    def close(self):
        if self.process:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)
            self.process = None


def fill(hot, texts, first, last):
    for n in range(first, last + 1):
        assert request(hot, '/append', {'body': texts[n]})['seq'] == n


def accept_cutover(hot, held_hot, old, target, gateway, texts):
    """64 confirmed, page two handed to old cold with its trim still outstanding."""
    full = {n: texts[n] for n in range(1, 65)}
    full[65] = full[66] = 'during-cutover'
    for address in (hot, old.address, target.address, gateway.address):
        ready(address)
    fill(hot, texts, 1, 64)
    assert request(gateway.address, '/archive', {}) == {'cutoff': 32}
    page = request(hot, '/export')
    assert (page['start'], page['end']) == (32, 64)
    assert request(old.address, '/ingest', {'start': 32, 'rows': page['rows']})['end'] == 64
    assert pages(old.address, 0, 64) == [[n, texts[n]] for n in range(1, 65)]
    assert current_cold(hot) is None

    # Hold the hot trim so the old copy is still outstanding throughout the cutover.
    held_hot.hold()
    archive = Thread(target=lambda: request(gateway.address, '/archive', {}, timeout=12), daemon=True)
    archive.start()
    held_hot.wait_entered()

    target.hold()
    with ThreadPoolExecutor(max_workers=3) as pool:
        query = pool.submit(lambda: request(gateway.address, uri(20, 50), timeout=2))
        writes = [pool.submit(lambda: request(hot, '/append', {'body': full[s]})['seq'])
                  for s in (65, 66)]
        swap = pool.submit(lambda: request(gateway.address, '/cold-cutover', {'cold': target.address},
                                           timeout=12))
        result = query.result(timeout=2)
        assert result['rows'] == [[n, full[n]] for n in range(21, min(50, result['head']) + 1)]
        assert sorted(job.result(timeout=2) for job in writes) == [65, 66]
        assert not swap.done(), 'cutover finished while the target ingest was held'
        assert error_code(lambda: request(gateway.address, '/cold-cutover',
                                          {'cold': f'127.0.0.1:{free_port()}'}, timeout=1)) == 409

    target.resume()
    assert swap.result(timeout=8) == {'cold': target.address}
    assert current_cold(hot) == target.address
    assert request(gateway.address, '/cold-cutover', {'cold': target.address}) == {'cold': target.address}
    assert pages(old.address, 0, 64) == [[n, texts[n]] for n in range(1, 65)]

    # The old cold store goes away before its pending trim resolves.
    old.stop()
    held_hot.resume()
    archive.join(timeout=8)
    assert not archive.is_alive()
    assert request(hot, uri(32, 64))['cutoff'] in (32, 64)

    gateway.kill()
    gateway.start()
    first = request(gateway.address, uri(20, 50))
    assert first['rows'] == [[n, full[n]] for n in range(21, min(50, first['head']) + 1)]
    assert request(gateway.address, '/archive', {}) == {'cutoff': 66}
    assert pages(gateway.address, 0, 66) == [[n, full[n]] for n in range(1, 67)]
    assert request(gateway.address, uri(0, 32))['rows'] == [[n, texts[n]] for n in range(1, 33)]
    print('Cutover kept 64 confirmed and 2 in-flight diagnostics; reopened gateway serves the new cold route')


def interrupted_copy(hot, held_hot, old, target, gateway, texts):
    """Target availability and divergence rules, then a kill during the prefix copy."""
    for address in (hot, old.address, target.address, gateway.address):
        ready(address)
    fill(hot, texts, 1, 40)
    assert request(gateway.address, '/archive', {}) == {'cutoff': 32}
    page = request(hot, '/export')
    assert (page['start'], page['end']) == (32, 40)
    assert request(old.address, '/ingest', {'start': 32, 'rows': page['rows']})['end'] == 40

    with tempfile.TemporaryDirectory() as temp:
        bad = Cold(Path(temp) / 'bad.sqlite')
        assert bad.ingest(0, [[1, 'divergent']])['end'] == 1
        with local(bad) as bad_address:
            assert error_code(lambda: request(gateway.address, '/cold-cutover',
                                             {'cold': bad_address}, timeout=2)) == 409
    assert error_code(lambda: request(gateway.address, '/cold-cutover',
                                      {'cold': f'127.0.0.1:{free_port()}'}, timeout=2)) == 503
    assert pages(gateway.address, 0, 40) == [[n, texts[n]] for n in range(1, 41)]
    assert current_cold(hot) is None

    # The first copied page lands; the second is held while the gateway is killed.
    target.hold()
    target.after = 2
    swap = Thread(target=lambda: _ignore(lambda: request(gateway.address, '/cold-cutover',
                                                        {'cold': target.address}, timeout=10)))
    swap.start()
    target.wait_entered()
    gateway.kill()
    target.resume()
    swap.join(timeout=8)

    assert request(hot, '/route')['cold'] is None, 'a copy without install moved the route'
    assert pages(target.address, 0, 32) == [[n, texts[n]] for n in range(1, 33)]
    gateway.start()
    assert request(gateway.address, uri(20, 40))['rows'] == [[n, texts[n]] for n in range(21, 41)]
    assert request(gateway.address, '/cold-cutover', {'cold': target.address}) == {'cold': target.address}
    assert request(gateway.address, '/cold-cutover', {'cold': target.address}) == {'cold': target.address}
    assert request(gateway.address, '/archive', {}) == {'cutoff': 40}
    assert pages(gateway.address, 0, 40) == [[n, texts[n]] for n in range(1, 41)]

    gateway.kill()
    gateway.start()
    assert current_cold(hot) == target.address
    assert request(gateway.address, uri(20, 40))['rows'] == [[n, texts[n]] for n in range(21, 41)]
    print('Interrupted prefix copy left the old route; the same target retried and persisted')


def _ignore(call):
    try:
        call()
    except (HTTPError, URLError, TimeoutError):
        pass


def cutover():
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        texts = {n: f'diagnostic-{n}' for n in range(1, 100)}

        hot = Hot(root / 'cutover-hot.sqlite')
        old = Held(Cold(root / 'cutover-old.sqlite'), '/trim')
        target = Held(Cold(root / 'cutover-target.sqlite'), 'ingest')
        with ExitStack() as stack:
            hot_address = stack.enter_context(local(hot))
            held = Held(hot, '/trim')
            held_address = stack.enter_context(held.serving())
            old_address = stack.enter_context(old.serving())
            target_address = stack.enter_context(target.serving())
            gateway = RealGateway(held_address, old_address)
            gateway.start()
            stack.callback(gateway.close)
            accept_cutover(hot_address, held, old, target, gateway, texts)

        hot = Hot(root / 'retry-hot.sqlite')
        old = Held(Cold(root / 'retry-old.sqlite'), '/trim')
        target = Held(Cold(root / 'retry-target.sqlite'), 'ingest')
        with ExitStack() as stack:
            hot_address = stack.enter_context(local(hot))
            held = Held(hot, '/trim')
            held_address = stack.enter_context(held.serving())
            old_address = stack.enter_context(old.serving())
            target_address = stack.enter_context(target.serving())
            gateway = RealGateway(held_address, old_address)
            gateway.start()
            stack.callback(gateway.close)
            interrupted_copy(hot_address, held, old, target, gateway, texts)


def main(addresses=()):
    if len(addresses) == 3:
        scenario(*addresses)
    elif not addresses:
        with tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
            root = Path(temp)
            hot = stack.enter_context(local(Hot(root / 'hot.sqlite')))
            cold = stack.enter_context(local(Cold(root / 'cold.sqlite')))
            gateway = stack.enter_context(local(Gateway(hot, cold)))
            scenario(hot, cold, gateway)
        cutover()
    else:
        raise SystemExit('usage: demo.py [HOT COLD GATEWAY]')


if __name__ == '__main__':
    main(sys.argv[1:])
