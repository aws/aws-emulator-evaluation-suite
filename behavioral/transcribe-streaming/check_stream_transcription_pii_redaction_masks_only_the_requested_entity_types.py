"""stream-transcription-pii-redaction-masks-only-the-requested-entity-types."""
from __future__ import annotations

import binascii
import json
import ssl
import struct
import time
import urllib.parse

import websocket
from botocore.auth import SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.eventstream import EventStreamBuffer

from behavioral_harness import tags

CHECK = "stream-transcription-pii-redaction-masks-only-the-requested-entity-types"
GROUP = "data-plane"
SERVICES = ["transcribe-streaming"]

_CALLER = "Hello, this is Jane Doe calling. You can reach me at two zero six, five five five, zero one two three."


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """PII redaction limited to PHONE masks only the phone number as [PHONE] and reports only a
    PHONE entity, where redacting every type masks the name as [NAME] too.

    Reference: https://docs.aws.amazon.com/transcribe/latest/dg/pii-redaction-stream.html
    """
    pcm = _speak(ctx, _CALLER)

    phone_only = _session(ctx, pcm, {"content-redaction-type": "PII", "pii-entity-types": "PHONE"})
    heard = " ".join(phone_only["finals"])
    assert "[PHONE]" in heard, f"PHONE redaction left no [PHONE] mask in {heard!r}"
    assert "[NAME]" not in heard, f"PHONE-only redaction masked the caller's name: {heard!r}"
    kinds = sorted({(e["Category"], e["Type"]) for e in phone_only["entities"]})
    assert kinds == [("PII", "PHONE")], f"PHONE redaction reported entities {kinds!r}"

    every = _session(ctx, pcm, {"content-redaction-type": "PII"})
    masked = " ".join(every["finals"])
    assert "[NAME]" in masked and "[PHONE]" in masked, (
        f"redacting every PII type left the name or phone in {masked!r}")
    kinds = sorted({(e["Category"], e["Type"]) for e in every["entities"]})
    assert ("PII", "NAME") in kinds and ("PII", "PHONE") in kinds, (
        f"redacting every PII type reported entities {kinds!r}")


def _session(ctx, pcm: bytes, extra: dict) -> dict:
    """Stream ``pcm`` once with ``extra`` settings and return what the stream answered."""
    opened = _connect(ctx, extra)
    assert opened["status"] == 101, f"upgrade with {extra!r} answered {opened!r}"
    _send_audio(opened["ws"], pcm, finish=True)
    answer = _drain(opened["ws"], 60.0)
    assert answer["exceptions"] == [], f"stream with {extra!r} raised {answer['exceptions']!r}"
    assert answer["close_code"] == 1000, (
        f"stream with {extra!r} closed with {answer['close_code']!r}, expected 1000")
    return answer


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _speak(ctx, text: str) -> bytes:
    """16 kHz signed 16-bit little-endian mono PCM of ``text``."""
    reply = ctx.client("polly").synthesize_speech(
        Text=text, OutputFormat="pcm", SampleRate="16000", VoiceId="Matthew")
    return reply["AudioStream"].read()


def _connect(ctx, extra: dict) -> dict:
    """Open a SigV4-presigned transcription WebSocket with ``extra`` query parameters."""
    base = urllib.parse.urlsplit(
        ctx.service_url(f"https://transcribestreaming.{ctx.region}.amazonaws.com:8443"))
    query = urllib.parse.urlencode(sorted({
        "language-code": "en-US", "media-encoding": "pcm", "sample-rate": "16000",
        **extra}.items()), quote_via=urllib.parse.quote)
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    url = f"{base.scheme}://{base.netloc}/stream-transcription-websocket?{query}"
    signed = AWSRequest(method="GET", url=url)
    SigV4QueryAuth(creds, "transcribe", ctx.region, expires=300).add_auth(signed)
    ws_url = ("wss" if base.scheme == "https" else "ws") + signed.url[len(base.scheme):]
    sslopt = {"context": _ssl_context(ctx.http_verify)}
    if ctx.http_verify is False:
        sslopt["check_hostname"] = False
    try:
        ws = websocket.create_connection(ws_url, timeout=30, sslopt=sslopt)
    except websocket.WebSocketBadStatusException as exc:
        return {"ws": None, "status": exc.status_code, "body": exc.resp_body}
    ctx.on_cleanup(ws.close)
    return {"ws": ws, "status": ws.getstatus(), "body": None}


def _frame(event_type: str, payload: bytes) -> bytes:
    """An AudioEvent eventstream message with string headers and both CRCs."""
    head = b""
    for name, value in ((":content-type", "application/octet-stream"),
                        (":event-type", event_type), (":message-type", "event")):
        head += bytes([len(name)]) + name.encode() + b"\x07"
        head += struct.pack(">H", len(value)) + value.encode()
    prelude = struct.pack(">II", 16 + len(head) + len(payload), len(head))
    body = prelude + struct.pack(">I", binascii.crc32(prelude)) + head + payload
    return body + struct.pack(">I", binascii.crc32(body))


def _send_audio(ws, pcm: bytes, *, finish: bool) -> None:
    """Stream ``pcm`` in 100 ms chunks; ``finish`` adds the empty AudioEvent that ends input."""
    for offset in range(0, len(pcm), 3200):
        ws.send_binary(_frame("AudioEvent", pcm[offset:offset + 3200]))
        # fixed-wait: audio is paced near real time, as a live microphone delivers it.
        time.sleep(0.05)
    if finish:
        ws.send_binary(_frame("AudioEvent", b""))


def _drain(ws, budget_s: float) -> dict:
    """Read server frames until the close frame or ``budget_s``; decode each eventstream message."""
    out = {"exceptions": [], "finals": [], "entities": [], "closed": False, "close_code": None}
    decoder = EventStreamBuffer()
    deadline = time.monotonic() + budget_s
    while time.monotonic() < deadline:
        ws.settimeout(max(1.0, deadline - time.monotonic()))
        try:
            opcode, data = ws.recv_data(control_frame=True)
        except websocket.WebSocketConnectionClosedException:
            out["closed"] = True
            break
        except websocket.WebSocketTimeoutException:
            break
        if opcode == websocket.ABNF.OPCODE_CLOSE:
            out["closed"] = True
            out["close_code"] = struct.unpack(">H", data[:2])[0] if len(data) >= 2 else None
            break
        if opcode != websocket.ABNF.OPCODE_BINARY:
            continue
        decoder.add_data(data)
        for message in decoder:
            meta = dict(message.headers)
            body = json.loads(message.payload or b"{}")
            if meta.get(":message-type") == "exception":
                out["exceptions"].append((meta.get(":exception-type"), body.get("Message")))
            elif meta.get(":event-type") == "TranscriptEvent":
                for result in body["Transcript"]["Results"]:
                    if not result["IsPartial"]:
                        best = result["Alternatives"][0]
                        out["finals"].append(best["Transcript"])
                        out["entities"] += best.get("Entities") or []
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
