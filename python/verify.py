import base64
import hashlib
import hmac


# raw_body is the request body exactly as received (bytes), before any JSON parsing.
def verifySignature(secret, id, timestamp, raw_body, header):
    key = base64.b64decode(secret[len("beam_whsec_"):])
    if not key:
        return False
    message = f"{id}.{timestamp}.".encode() + raw_body
    expected = hmac.new(key, message, hashlib.sha256).digest()
    for part in header.split(" "):
        version, _, value = part.partition(",")
        try:
            got = base64.b64decode(value, validate=True)
        except ValueError:
            continue
        if version == "v1" and hmac.compare_digest(got, expected):
            return True
    return False


# timestamp is the webhook-timestamp header and now is the current time, both in Unix seconds.
def isFresh(timestamp, now):
    try:
        return abs(now - int(timestamp)) <= 300
    except ValueError:
        return False
