import sys
import tempfile
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from http.server import ThreadingHTTPServer
from pathlib import Path
from threading import Barrier, Thread
from urllib.error import HTTPError, URLError

from service import Gateway, Handler, request, uri
from storage import Cold, Hot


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


@contextmanager
def local(backend):
    with ThreadingHTTPServer(('127.0.0.1', 0), Handler) as server:
        server.backend = backend
        thread = Thread(target=server.serve_forever, kwargs={'poll_interval': .02})
        thread.start()
        try:
            yield f'127.0.0.1:{server.server_port}'
        finally:
            server.shutdown()
            thread.join()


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
    else:
        raise SystemExit('usage: demo.py [HOT COLD GATEWAY]')


if __name__ == '__main__':
    main(sys.argv[1:])
