import base64
import hashlib
import hmac
import json
import os
from flask import Flask, request, abort

app = Flask(__name__)

# পরিবেশ ভেরিয়েবল থেকে পড়ুন, হার্ডকোড এড়িয়ে চলুন
WEBHOOK_SECRET = os.environ.get("INSTABOX_WEBHOOK_SECRET", "whsec_0ibpKlIPBWchKYGTBb1J4Z/KOHc0P4cN")
API_KEY = os.environ.get("INSTABOX_API_KEY", "ibk_ofddqbwqhpkjk47lyf27erv65jlnuncopqjevgrrwp2p5dyrkrdq")

def verify_signature(raw_body: bytes, headers) -> bool:
    """InstaBox Webhook স্বাক্ষর যাচাই করুন (Standard Webhooks স্পেসিফিকেশন)"""
    if not WEBHOOK_SECRET:
        return False

    webhook_id = headers.get("webhook-id", "")
    webhook_timestamp = headers.get("webhook-timestamp", "")
    webhook_signature = headers.get("webhook-signature", "")

    if not all([webhook_id, webhook_timestamp, webhook_signature]):
        return False

    # গোপনীয়তা হলো whsec_ এর পরে base64 অংশ
    key = base64.b64decode(WEBHOOK_SECRET.split("_", 1)[1])
    signed_content = f"{webhook_id}.{webhook_timestamp}.".encode() + raw_body
    expected = hmac.new(key, signed_content, hashlib.sha256).digest()

    # হেডারে একাধিক স্বাক্ষর থাকতে পারে (রোটেশন সময়কালে), যেকোনো একটি মিললেই যথেষ্ট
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
    """মেশিন running অবস্থায় প্রবেশ করার পর, এখানে আপনার "শুরু" লজিক লিখুন"""
    machine_id = event.get("data", {}).get("sandbox", {}).get("id") or event.get("machineId")
    print(f"[START] মেশিন প্রস্তুত: {machine_id}")
    # উদাহরণ: এখানে InstaBox API কল করে কমান্ড চালানো, ফাইল লেখা, সার্ভিস চালু করা ইত্যাদি করা যায়
    # যেমন API_KEY ব্যবহার করে POST /v1/machines/{id}/exec কল করুন
    # নির্দিষ্ট লজিক আপনার ব্যবসায়িক চাহিদা অনুযায়ী পূরণ করুন

@app.route("/webhook", methods=["POST"])
def webhook():
    raw_body = request.get_data()
    if not verify_signature(raw_body, request.headers):
        abort(401, "Invalid signature")

    event = json.loads(raw_body)
    event_type = event.get("type", "")

    if event_type == "sandbox.started":
        on_machine_started(event)

    return "", 200

if __name__ == "__main__":
    # প্রোডাকশন পরিবেশে gunicorn ইত্যাদি WSGI সার্ভার ব্যবহার করার পরামর্শ দেওয়া হয়
    app.run(host="0.0.0.0", port=5000)
