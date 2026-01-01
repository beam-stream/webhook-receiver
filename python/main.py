import os
import sys

from receiver import make_receiver
from server import make_server

# The signing secret comes from the environment and is never logged.
secret = os.environ.get("BEAM_WEBHOOK_SECRET")
if not secret:
    sys.exit("Set BEAM_WEBHOOK_SECRET.")
host = os.environ.get("HOST", "127.0.0.1")
port = int(os.environ.get("PORT", "8080"))


# Your work goes here. BEAM waits 10 seconds for the answer, so hand anything slow to a queue.
def handle(event):
    print(f"Received {event.get('type')}", flush=True)


print(f"Listening on {host}:{port}", flush=True)
make_server((host, port), make_receiver(secret, handle)).serve_forever()
