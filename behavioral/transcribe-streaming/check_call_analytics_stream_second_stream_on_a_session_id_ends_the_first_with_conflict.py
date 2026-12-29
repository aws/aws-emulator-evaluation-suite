"""call-analytics-stream-second-stream-on-a-session-id-ends-the-first-with-conflict."""
from __future__ import annotations

import binascii
import json
import ssl
import struct
import time
import urllib.parse
import uuid

import websocket
from botocore.auth import SigV4QueryAuth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.eventstream import EventStreamBuffer

from behavioral_harness import tags

CHECK = "call-analytics-stream-second-stream-on-a-session-id-ends-the-first-with-conflict"
GROUP = "data-plane"
SERVICES = ["transcribe-streaming"]

_FIRST_LINE = "The orange kayak drifted slowly past the quiet harbor wall."
_SECOND_LINE = "Seven green lanterns were glowing above the wooden bridge tonight."
_CONFLICT = ("ConflictException", "Another stream is in progress with the same session ID.")


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A Call Analytics stream opened with the session id of a live one ends the live stream with a
    ConflictException event, while the newer stream keeps the id and yields its own utterances.

    Reference: https://docs.aws.amazon.com/transcribe/latest/APIReference/API_streaming_StartCallAnalyticsStreamTranscription.html
    """
    session_id = str(uuid.uuid4())
    first_pcm = _speak(ctx, _FIRST_LINE)
    second_pcm = _speak(ctx, _SECOND_LINE)

    older = _connect(ctx, session_id)
    ctx.on_cleanup(older["ws"].close)
    assert older["status"] == 101, f"first upgrade answered {older['status']!r}"
    assert older["session_id"] == session_id, (
        f"first stream echoed session id {older['session_id']!r}, expected {session_id!r}")
    # Half of the first line keeps the older stream live without ending it.
    _send_audio(older["ws"], first_pcm[: len(first_pcm) // 4 * 2], finish=False)

    newer = _connect(ctx, session_id)
    ctx.on_cleanup(newer["ws"].close)
    assert newer["status"] == 101, (
        f"an upgrade reusing a live session id answered {newer['status']!r}, expected 101")
    assert newer["session_id"] == session_id, (
        f"second stream echoed session id {newer['session_id']!r}, expected the reused one")
    _send_audio(newer["ws"], second_pcm, finish=True)

    ended = _drain(older["ws"], 30.0)
    assert ended["exceptions"] == [_CONFLICT], (
        f"the older stream carried exceptions {ended['exceptions']!r}, expected only {_CONFLICT!r}")
    assert ended["closed"], "the older stream was never closed after its ConflictException"

    served = _drain(newer["ws"], 60.0)
    assert served["exceptions"] == [], (
        f"the newer stream carried exceptions {served['exceptions']!r}, expected none")
    heard = " ".join(served["finals"]).lower()
    missing = [w for w in ("lanterns", "wooden", "bridge") if w not in heard]
    assert not missing, f"newer stream's final transcript {heard!r} lacks {missing!r}"
    assert served["close_code"] == 1000, (
        f"newer stream closed with {served['close_code']!r}, expected a normal close 1000")
    leaked = [w for w in ("kayak", "harbor") if w in heard]
    assert not leaked, f"newer stream transcribed the older stream's words {leaked!r}: {heard!r}"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _speak(ctx, text: str) -> bytes:
    """16 kHz signed 16-bit little-endian mono PCM of ``text``."""
    reply = ctx.client("polly").synthesize_speech(
        Text=text, OutputFormat="pcm", SampleRate="16000", VoiceId="Matthew")
    return reply["AudioStream"].read()


def _connect(ctx, session_id: str) -> dict:
    """Open a SigV4-presigned Call Analytics WebSocket carrying ``session_id``."""
    base = urllib.parse.urlsplit(
        ctx.service_url(f"https://transcribestreaming.{ctx.region}.amazonaws.com:8443"))
    query = urllib.parse.urlencode(sorted({
        "language-code": "en-US", "media-encoding": "pcm", "sample-rate": "16000",
        "session-id": session_id}.items()), quote_via=urllib.parse.quote)
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    url = f"{base.scheme}://{base.netloc}/call-analytics-stream-transcription-websocket?{query}"
    signed = AWSRequest(method="GET", url=url)
    SigV4QueryAuth(creds, "transcribe", ctx.region, expires=300).add_auth(signed)
    ws_url = ("wss" if base.scheme == "https" else "ws") + signed.url[len(base.scheme):]
    sslopt = {"context": _ssl_context(ctx.http_verify)}
    if ctx.http_verify is False:
        sslopt["check_hostname"] = False
    ws = websocket.create_connection(ws_url, timeout=30, sslopt=sslopt)
    headers = {k.lower(): v for k, v in (ws.getheaders() or {}).items()}
    return {"ws": ws, "status": ws.getstatus(), "headers": headers,
            "session_id": headers.get("x-amzn-sessionid")}


def _frame(event_type: str, payload: bytes, content_type: str = "application/octet-stream") -> bytes:
    """One input eventstream message with string headers and both CRCs."""
    head = b""
    for name, value in ((":content-type", content_type),
                        (":event-type", event_type), (":message-type", "event")):
        head += bytes([len(name)]) + name.encode() + b"\x07"
        head += struct.pack(">H", len(value)) + value.encode()
    prelude = struct.pack(">II", 16 + len(head) + len(payload), len(head))
    body = prelude + struct.pack(">I", binascii.crc32(prelude)) + head + payload
    return body + struct.pack(">I", binascii.crc32(body))


def _send_audio(ws, pcm: bytes, *, finish: bool) -> None:
    """Stream mono ``pcm`` as the agent channel of stereo audio in 100 ms chunks, after the
    ConfigurationEvent naming both channels; ``finish`` adds the empty AudioEvent that ends input."""
    ws.send_binary(_frame("ConfigurationEvent", json.dumps({"ChannelDefinitions": [
        {"ChannelId": 0, "ParticipantRole": "AGENT"},
        {"ChannelId": 1, "ParticipantRole": "CUSTOMER"}]}).encode(), "application/json"))
    stereo = b"".join(pcm[i:i + 2] + b"\x00\x00" for i in range(0, len(pcm), 2))
    for offset in range(0, len(stereo), 6400):
        ws.send_binary(_frame("AudioEvent", stereo[offset:offset + 6400]))
        # fixed-wait: audio is paced near real time, as a live microphone delivers it.
        time.sleep(0.05)
    if finish:
        ws.send_binary(_frame("AudioEvent", b""))


def _drain(ws, budget_s: float) -> dict:
    """Read server frames until the close frame or ``budget_s``; decode each eventstream message."""
    out = {"exceptions": [], "finals": [], "closed": False, "close_code": None}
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
            elif meta.get(":event-type") == "UtteranceEvent" and body.get("IsPartial") is False:
                out["finals"].append(body.get("Transcript", ""))
    return out


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
