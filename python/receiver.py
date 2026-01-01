import base64
import binascii
import json
import threading
import time

from verify import isFresh, verifySignature

REMEMBERED_IDS = 1000


# Returns receive(headers, raw_body) -> status. handle(event) does your work; an exception answers 500, so BEAM
# retries the delivery.
def make_receiver(secret, handle, now=time.time):
    if not secret:
        raise ValueError("Set BEAM_WEBHOOK_SECRET.")
    try:
        key = secret.startswith("beam_whsec_") and base64.b64decode(secret[len("beam_whsec_"):])
    except binascii.Error:
        key = None
    if not key:
        raise ValueError("BEAM_WEBHOOK_SECRET is not a signing secret.")
    seen = {}
    lock = threading.Lock()

    def receive(headers, raw):
        id, timestamp, signature = (headers.get(f"webhook-{h}") for h in ("id", "timestamp", "signature"))
        if None in (id, timestamp, signature) or not (
            isFresh(timestamp, now()) and verifySignature(secret, id, timestamp, raw, signature)
        ):
            return 401
        try:
            event = json.loads(raw)
        except ValueError:
            return 400
        # A retry keeps its webhook-id. Mark the id first, so a copy arriving meanwhile is not handled twice.
        with lock:
            if id in seen:
                return 204
            seen[id] = True
        try:
            handle(event)
        except Exception:
            with lock:
                seen.pop(id, None)
            return 500
        with lock:
            if len(seen) > REMEMBERED_IDS:
                del seen[next(iter(seen))]
        return 204

    return receive
