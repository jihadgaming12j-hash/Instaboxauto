import base64
import hashlib
import hmac
import json
import os
from flask import Flask, request, abort

app = Flask(__name__)

WEBHOOK_SECRET = os.environ.get("INSTABOX_WEBHOOK_SECRET", "whsec_0ibpKlIPBWchKYGTBb1J4Z/KOHc0P4cN")
API_KEY = os.environ.get("INSTABOX_API_KEY", "ibk_ofddqbwqhpkjk47lyf27erv65jlnuncopqjevgrrwp2p5dyrkrdq")


def verify_signature(raw_body: bytes, headers) -> bool:
    """InstaBox Webhook স্বাক্ষর যাচাই (Standard Webhooks স্পেসিফিকেশন)"""
    if not WEBHOOK_SECRET:
        return False

    webhook_id = headers.get("webhook-id", "")
    webhook_timestamp = headers.get("webhook-timestamp", "")
    webhook_signature = headers.get("webhook-signature", "")

    if not all([webhook_id, webhook_timestamp, webhook_signature]):
        return False

    try:
        key = base64.b64decode(WEBHOOK_SECRET.split("_", 1)[1])
    except Exception:
        return False

    signed_content = f"{webhook_id}.{webhook_timestamp}.".encode() + raw_body
    expected = hmac.new(key, signed_content, hashlib.sha256).digest()

    for sig in webhook_signature.split(" "):
        if sig.startswith("v1,"):
            try:
                received = base64.b64decode(sig[3:])
                if len(received) == len(expected) and hmac.compare_digest(received, expected):
                    return True
            except Exception:
                continue
    return False


def on_machine_started(event: dict):
    """মেশিন running অবস্থায় এলে এখানে আপনার 'শুরু' লজিক চালান"""
    machine_id = (
        event.get("data", {}).get("sandbox", {}).get("id")
        or event.get("machineId")
        or event.get("data", {}).get("machineId")
    )
    print(f"[START] Machine ready: {machine_id}", flush=True)

    if not API_KEY or not machine_id:
        print("[SKIP] Missing API_KEY or machine_id", flush=True)
        return

    import requests

    try:
        resp = requests.post(
            f"https://api.instabox.sh/v1/machines/{machine_id}/exec",
            headers={"Authorization": f"Bearer {API_KEY}"},
            json={"cmd": "echo 'InstaBox machine started'"},
            timeout=30,
        )
        print(f"[EXEC] {resp.status_code} {resp.text}", flush=True)
    except Exception as e:
        print(f"[EXEC ERROR] {e}", flush=True)


@app.route("/")
@app.route("/health")
def health():
    return "OK", 200


@app.route("/webhook", methods=["POST"])
def webhook():
    raw_body = request.get_data()
    if not verify_signature(raw_body, request.headers):
        abort(401, "Invalid signature")

    event = json.loads(raw_body)
    event_type = event.get("type", "")
    print(f"[EVENT] {event_type}", flush=True)

    if event_type == "sandbox.started":
        on_machine_started(event)

    return "", 200


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    app.run(host="0.0.0.0", port=port)
