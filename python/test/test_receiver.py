import base64
import hashlib
import hmac
import json
import socket
import sys
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from receiver import REMEMBERED_IDS, make_receiver  # noqa: E402
from server import MAX_BODY_BYTES, REQUEST_SECONDS, make_server  # noqa: E402
from verify import isFresh, verifySignature  # noqa: E402

VECTOR = json.loads((Path(__file__).resolve().parents[2] / "vector.json").read_text("utf-8"))
SECRET = VECTOR["secret"]
ID = VECTOR["id"]
TIMESTAMP = VECTOR["timestamp"]
BODY = VECTOR["body"].encode()


def signed_for(id, raw=BODY):
    key = base64.b64decode(SECRET[len("beam_whsec_"):])
    mac = hmac.new(key, f"{id}.{TIMESTAMP}.".encode() + raw, hashlib.sha256)
    signature = "v1," + base64.b64encode(mac.digest()).decode()
    return {"webhook-id": id, "webhook-timestamp": str(TIMESTAMP), "webhook-signature": signature}


class VerifyTest(unittest.TestCase):
    def test_vector_and_rotation_header_verify(self):
        self.assertTrue(verifySignature(SECRET, ID, str(TIMESTAMP), BODY, VECTOR["signature"]))
        self.assertTrue(verifySignature(SECRET, ID, str(TIMESTAMP), BODY, VECTOR["rotation"]["header"]))

    def test_fresh_within_five_minutes_either_way(self):
        self.assertTrue(isFresh(str(TIMESTAMP), TIMESTAMP + 300))
        self.assertFalse(isFresh(str(TIMESTAMP), TIMESTAMP + 301))
        self.assertFalse(isFresh("not a number", TIMESTAMP))

    def test_empty_or_missing_secret_is_refused_at_start(self):
        for empty in ("", None):
            with self.assertRaisesRegex(ValueError, r"Set BEAM_WEBHOOK_SECRET\."):
                make_receiver(empty, lambda event: None)

    def test_malformed_secret_is_refused_at_start(self):
        for malformed in ("not a secret", "beam_whsec_", "beam_whsec_!!!!", "beam_whsec_abc"):
            with self.assertRaisesRegex(ValueError, r"BEAM_WEBHOOK_SECRET is not a signing secret\."):
                make_receiver(malformed, lambda event: None)


class ReceiverTest(unittest.TestCase):
    def serve(self, now=TIMESTAMP, handle=None, request_seconds=REQUEST_SECONDS):
        self.handled = []
        receive = make_receiver(SECRET, handle or self.handled.append, now=lambda: now)
        server = make_server(("127.0.0.1", 0), receive, request_seconds=request_seconds)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.port = server.server_address[1]

    def send(self, headers, raw=BODY, method="POST"):
        request = urllib.request.Request(
            f"http://127.0.0.1:{self.port}/",
            data=raw if method == "POST" else None,
            headers=headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as answer:
                return answer.status
        except urllib.error.HTTPError as error:
            with error:
                return error.code

    def send_all(self, *headers):
        answers = [None] * len(headers)

        def one(i):
            answers[i] = self.send(headers[i])

        threads = [threading.Thread(target=one, args=(i,)) for i in range(len(headers))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        return answers

    def test_signed_delivery_is_handled_once_and_answered_204(self):
        self.serve()
        started = time.monotonic()
        self.assertEqual(self.send(signed_for(ID)), 204)
        self.assertLess(time.monotonic() - started, 1)
        self.assertEqual(self.send(signed_for(ID)), 204)
        self.assertEqual([e["type"] for e in self.handled], ["stream.started"])

    def test_signature_covers_raw_body_bytes(self):
        self.serve()
        respaced = json.dumps(json.loads(BODY), indent=1).encode()
        self.assertEqual(self.send(signed_for(ID), respaced), 401)
        self.assertEqual(self.handled, [])

    def test_unsigned_tampered_or_stale_is_refused(self):
        self.serve()
        self.assertEqual(self.send({"webhook-id": ID}), 401)
        self.assertEqual(self.send(signed_for(ID), BODY.replace(b"Any%", b"Any!")), 401)
        for now in (TIMESTAMP + 301, TIMESTAMP - 301):
            self.serve(now=now)
            self.assertEqual(self.send(signed_for(ID)), 401)
        self.assertEqual(self.handled, [])
        self.serve(now=TIMESTAMP + 300)
        self.assertEqual(self.send(signed_for(ID)), 204)

    def test_signed_body_that_is_not_json_gets_400(self):
        self.serve()
        self.assertEqual(self.send(signed_for(ID, b"not json"), b"not json"), 400)
        self.assertEqual(self.handled, [])

    def test_method_other_than_post_gets_405(self):
        self.serve()
        for method in ("GET", "HEAD", "OPTIONS", "TRACE", "PROPFIND"):
            self.assertEqual(self.send({}, method=method), 405, method)

    def test_body_of_exactly_64_kib_is_read_one_more_byte_gets_413(self):
        self.assertEqual(MAX_BODY_BYTES, 64 * 1024)
        self.serve()
        fits = BODY + b" " * (MAX_BODY_BYTES - len(BODY))
        self.assertEqual(self.send(signed_for("evt_fits", fits), fits), 204)
        over = fits + b" "
        self.assertEqual(self.send(signed_for("evt_over", over), over), 413)
        self.assertEqual(len(self.handled), 1)

    def test_failed_handle_answers_500_and_retry_runs_it_again(self):
        calls = []

        def handle(event):
            calls.append(event)
            if len(calls) == 1:
                raise RuntimeError("database down")

        self.serve(handle=handle)
        self.assertEqual(self.send(signed_for(ID)), 500)
        self.assertEqual(self.send(signed_for(ID)), 204)
        self.assertEqual(self.send(signed_for(ID)), 204)
        self.assertEqual(len(calls), 2)

    def test_two_copies_arriving_at_once_are_handled_once(self):
        calls = []

        def handle(event):
            calls.append(event)
            time.sleep(0.2)

        self.serve(handle=handle)
        self.assertEqual(self.send_all(signed_for(ID), signed_for(ID)), [204, 204])
        self.assertEqual(len(calls), 1)

    def test_deliveries_are_served_concurrently(self):
        # Each handle waits until both have started, so a server that serves one at a time never answers 204.
        both = threading.Barrier(2, timeout=2)
        self.serve(handle=lambda event: both.wait())
        self.assertEqual(self.send_all(signed_for("evt_a"), signed_for("evt_b")), [204, 204])

    def test_only_the_last_1000_ids_are_remembered(self):
        self.assertEqual(REMEMBERED_IDS, 1000)
        calls = []
        receive = make_receiver(SECRET, calls.append, now=lambda: TIMESTAMP)

        # The receiver is called directly: a thousand HTTP requests take seconds.
        def deliver(n):
            return receive(signed_for(f"evt_{n}"), BODY)

        for n in range(1000):
            self.assertEqual(deliver(n), 204)
        self.assertEqual(deliver(0), 204)
        self.assertEqual(len(calls), 1000)
        self.assertEqual(deliver(1000), 204)
        self.assertEqual(len(calls), 1001)
        self.assertEqual(deliver(1), 204)
        self.assertEqual(len(calls), 1001)
        self.assertEqual(deliver(0), 204)
        self.assertEqual(len(calls), 1002)

    def test_request_unfinished_at_deadline_is_cut_off(self):
        self.assertEqual(REQUEST_SECONDS, 10)
        self.serve(request_seconds=1)
        started = time.monotonic()
        with socket.create_connection(("127.0.0.1", self.port), timeout=5) as conn:
            # The headers promise 100 bytes; only 10 arrive.
            conn.sendall(b"POST / HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\n\r\n0123456789")
            try:
                reply = conn.recv(64)
            except ConnectionError:
                reply = b""
        self.assertLess(time.monotonic() - started, 4)
        self.assertTrue(reply == b"" or reply.startswith(b"HTTP/1.0 408"), reply)
        self.assertEqual(self.handled, [])


if __name__ == "__main__":
    unittest.main()
