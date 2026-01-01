import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 64 * 1024
REQUEST_SECONDS = 10


# Serves receive(headers, raw_body) -> status, one thread per request, so a slow client cannot hold up other
# deliveries.
def make_server(address, receive, request_seconds=REQUEST_SECONDS):
    class Handler(BaseHTTPRequestHandler):
        def setup(self):
            super().setup()
            # The whole request must arrive in time, however slowly a client sends it.
            self.deadline = threading.Timer(request_seconds, self.cut)
            self.deadline.daemon = True
            self.deadline.start()

        def cut(self):
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

        def finish(self):
            self.deadline.cancel()
            super().finish()

        def do_POST(self):
            length = self.headers.get("Content-Length", "")
            if not (length.isascii() and length.isdigit()):
                return self.answer(400)
            if int(length) > MAX_BODY_BYTES:
                return self.answer(413)
            raw = self.rfile.read(int(length))
            self.deadline.cancel()
            if len(raw) < int(length):
                return
            self.answer(receive(self.headers, raw))

        # http.server answers 501 to a method with no do_ handler; every method but POST gets 405.
        def __getattr__(self, name):
            if name.startswith("do_"):
                return lambda: self.answer(405)
            raise AttributeError(name)

        def answer(self, status):
            self.send_response(status)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, format, *args):
            pass

    return ThreadingHTTPServer(address, Handler)
