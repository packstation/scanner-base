"""The HTTP part of a custom scanner for Packstation, see api/scanner.yaml. You don't need to change this file."""

import base64
import json
import os
import select
import signal
import socket
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class NotReady(Exception):
    """The scanner is loading or busy. The worker sends the file again later."""


class NoTests(Exception):
    """The scanner has no own test files. The worker tests it with the EICAR test file."""


class TimeLimit(Exception):
    """The scan reached a time limit of the scanner."""


class Disconnected(Exception):
    """The worker closed the connection, so it doesn't need the result."""


def clean():
    """The scanner looked at all of the file and found nothing."""
    return {"verdict": "CLEAN"}


def malicious(*names, gaps=()):
    """Malware. Packstation deletes the file by default."""
    return _result("MALICIOUS", names, gaps)


def suspicious(*names, gaps=()):
    """The scanner isn't sure. The policy decides."""
    return _result("SUSPICIOUS", names, gaps)


def unknown(*gaps):
    """The scanner did not look at all of the file. A gap says what it left out, for example "Encrypted content"."""
    return _result("UNKNOWN", (), gaps)


def unsupported(name):
    """The scanner recognized the format and doesn't check it, for example "Windows installer". Not for archives."""
    return _result("UNSUPPORTED", (), (name,))


def _result(verdict, names, gaps):
    result = {"verdict": verdict}
    if names:
        result["findings"] = [{"type": "malware", "name": name} for name in names]
    if gaps:
        result["coverage_gaps"] = list(gaps)
    return result


def test(name, content, verdict):
    """A test file with the verdict that the scanner must give, for example "SUSPICIOUS"."""
    return {"name": name, "content": base64.b64encode(content).decode(), "verdict": verdict}


class File:
    """The file that the worker sends. It counts the bytes that you read."""

    def __init__(self, connection, stream, size):
        self._connection, self._stream = connection, stream
        self.size, self.bytes = size, 0

    def read(self, most=1 << 20):
        """Returns the next part, and b"" at the end."""
        part = self._stream.read(min(most, self.size - self.bytes))
        if not part and most > 0 and self.bytes < self.size:
            raise Disconnected
        self.bytes += len(part)
        return part

    def canceled(self):
        """Whether the worker has closed the connection. Check it in long scans, after you have read the whole file."""
        readable, _, _ = select.select([self._connection], [], [], 0)
        return bool(readable) and not self._connection.recv(1, socket.MSG_PEEK)


class _Handler(BaseHTTPRequestHandler):
    engine = None

    def do_GET(self):
        if self.path == "/v1/version":
            self._run(self.engine.version)
        elif self.path == "/v1/tests":
            self._run(lambda: {"tests": self.engine.tests()})
        else:
            self._respond(404, {"error": "not found"})

    def do_POST(self):
        if self.path != "/v1/scan":
            return self._respond(404, {"error": "not found"})
        if not self.headers.get("Content-Length", "").isdecimal():
            return self._respond(411, {"error": "Content-Length is missing"})
        file = File(self.connection, self.rfile, int(self.headers["Content-Length"]))

        def scan():
            try:
                return {**self.engine.scan(file), "bytes": file.bytes}
            finally:
                while file.read():  # the worker only reads the response when it has sent the whole file
                    pass

        self._run(scan)

    def _run(self, work):
        try:
            status, body = 200, work()
        except (Disconnected, ConnectionError):
            self.close_connection = True
            return
        except NoTests:
            status, body = 404, {"error": "no own test files"}
        except NotReady as error:
            status, body = 503, {"error": str(error)}
        except TimeLimit as error:
            status, body = 504, {"error": str(error)}
        except Exception as error:
            traceback.print_exc()
            status, body = 500, {"error": repr(error)}
        self._respond(status, body)

    def _respond(self, status, body):
        data = json.dumps(body).encode()
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        except ConnectionError:
            self.close_connection = True

    def log_request(self, code="-", size="-"):
        if code != 200:  # the worker asks for the version every few seconds
            super().log_request(code, size)


class _Server(ThreadingHTTPServer):
    daemon_threads = False  # at the end, running scans can finish


def serve(engine):
    """Serves an engine with the methods version(), tests() and scan(file) on the port in PORT, by default 8000."""
    _Handler.engine = engine
    signal.signal(signal.SIGTERM, lambda *_: sys.exit())  # as the first process of a container, it would ignore the signal
    with _Server(("", int(os.environ.get("PORT", "8000"))), _Handler) as server:
        print(f"listening on port {server.server_port}", flush=True)
        server.serve_forever()
