"""stream-transcription-rejects-pii-identification-combined-with-redaction."""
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

CHECK = "stream-transcription-rejects-pii-identification-combined-with-redaction"
GROUP = "data-plane"
SERVICES = ["transcribe-streaming"]

_CALLER = "Hello, this is Jane Doe calling. You can reach me at two zero six, five five five, zero one two three."

_BOTH_REFUSED = ("BadRequestException",
                 "You can't use both Content Identification and Redaction together in the same "
                 "stream. Please select only one of these and try your request again.")


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A stream asking for both PII identification and PII redaction is refused with
    BadRequestException, while identification alone tags the caller's name and phone as PII.

    Reference: https://docs.aws.amazon.com/transcribe/latest/dg/pii-redaction-stream.html
    """
    pcm = _speak(ctx, _CALLER)

    control = _connect(ctx, {"content-identification-type": "PII"})
    assert control["status"] == 101, f"identification-only upgrade answered {control!r}"
    _send_audio(control["ws"], pcm, finish=True)
    marked = _drain(control["ws"], 60.0)
    assert marked["exceptions"] == [], f"identification stream raised {marked['exceptions']!r}"
    heard = " ".join(marked["finals"])
    kinds = sorted({(e["Category"], e["Type"]) for e in marked["entities"]})
    assert ("PII", "PHONE") in kinds and ("PII", "NAME") in kinds, (
        f"identification tagged {kinds!r} in {heard!r}, expected PII NAME and PHONE")
    assert "[PII]" not in heard, f"identification alone must not mask the transcript: {heard!r}"

    both = _connect(ctx, {"content-identification-type": "PII", "content-redaction-type": "PII"})
    assert both["status"] == 101, f"identification plus redaction upgrade answered {both!r}"
    # The refusal arrives as soon as the upgrade completes, before any audio is accepted.
    refused = _drain(both["ws"], 60.0)
    assert refused["exceptions"] == [_BOTH_REFUSED], (
        f"identification plus redaction carried {refused['exceptions']!r}, "
        f"expected only {_BOTH_REFUSED!r}")
    assert refused["finals"] == [] and refused["entities"] == [], (
        f"a refused stream still transcribed {refused['finals']!r}")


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
