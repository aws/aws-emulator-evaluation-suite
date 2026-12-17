"""medical-stream-transcription-rejects-a-sample-rate-below-16000-hz."""
from __future__ import annotations

import datetime
import hashlib
import hmac
import io
import json
import re
import struct
import threading
import time
import urllib.parse
import uuid
import zlib

from awscrt import http as crt_http
from awscrt import io as crt_io
from botocore.credentials import Credentials
from botocore.eventstream import EventStreamBuffer

from behavioral_harness import tags

CHECK = "medical-stream-transcription-rejects-a-sample-rate-below-16000-hz"
GROUP = "data-plane"
SERVICES = ["transcribe-streaming"]

_RATE_MESSAGE = (
    "The domain you requested doesn't support the sample rate you've specified. Make sure the "
    "domain supports the sample rate you specify and try your request again."
)


def _settings(rate: str) -> dict:
    return {
        "x-amzn-transcribe-language-code": "en-US",
        "x-amzn-transcribe-media-encoding": "pcm",
        "x-amzn-transcribe-sample-rate": rate,
        "x-amzn-transcribe-specialty": "PRIMARYCARE",
        "x-amzn-transcribe-type": "DICTATION",
        "x-amzn-transcribe-session-id": str(uuid.uuid4()),
    }


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Medical streaming accepts 16000 Hz, the floor of its documented range, and refuses 15999 Hz
    at the start with BadRequestException and its exact message, opening no session.

    Reference: https://docs.aws.amazon.com/transcribe/latest/APIReference/API_streaming_StartMedicalStreamTranscription.html
    """
    pcm = _speech(ctx, "Blood pressure is normal today.", "Joanna")

    at_floor = _settings("16000")
    accepted = _open_stream(ctx, "/medical-stream-transcription", at_floor,
                            _audio_events(pcm, 3200))
    assert accepted["status"] == 200, (
        f"16000 Hz was refused with {accepted['status']!r}: {accepted['raw'][:400]!r}")
    assert accepted["headers"].get("x-amzn-transcribe-sample-rate") == "16000", (
        f"accepted rate echoed as {accepted['headers'].get('x-amzn-transcribe-sample-rate')!r}")
    assert accepted["headers"].get("x-amzn-transcribe-session-id") == \
        at_floor["x-amzn-transcribe-session-id"], (
        f"session id echoed as {accepted['headers'].get('x-amzn-transcribe-session-id')!r}")
    finals = [r["Alternatives"][0]["Transcript"] for m in accepted["messages"]
              if m["type"] == "TranscriptEvent"
              for r in m["body"]["Transcript"]["Results"] if not r["IsPartial"]]
    assert "pressure" in " ".join(finals).lower(), (
        f"the 16000 Hz stream returned final transcripts {finals!r}")

    below = _settings("15999")
    refused = _open_stream(ctx, "/medical-stream-transcription", below, _audio_events(pcm, 3200))
    error_type = (refused["headers"].get("x-amzn-errortype") or "").split(":")[0]
    assert (refused["status"], error_type) == (400, "BadRequestException"), (
        f"15999 Hz answered {refused['status']!r} {error_type!r}: {refused['raw'][:400]!r}")
    body = json.loads(refused["raw"] or b"{}")
    assert body == {"Message": _RATE_MESSAGE}, f"refusal body was {body!r}"
    assert "x-amzn-transcribe-session-id" not in refused["headers"], (
        f"a refused start still named session {refused['headers']['x-amzn-transcribe-session-id']!r}")
    assert refused["messages"] == [], (
        f"a refused start streamed {len(refused['messages'])} messages")


# The streaming operations are restJson1 POSTs carried over HTTP/2: the request headers hold the
# settings, the body is a chain of signed eventstream messages, and the answer is an eventstream.
_STREAMING_SHA = "STREAMING-AWS4-HMAC-SHA256-EVENTS"
_UUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"


def _es_header(name: str, value) -> bytes:
    """One eventstream header: bytes as type 6, an int as a type 8 timestamp, else a type 7 string."""
    raw = name.encode()
    head = struct.pack("!B", len(raw)) + raw
    if isinstance(value, bytes):
        return head + b"\x06" + struct.pack("!H", len(value)) + value
    if isinstance(value, int):
        return head + b"\x08" + struct.pack("!q", value)
    text = value.encode()
    return head + b"\x07" + struct.pack("!H", len(text)) + text


def _es_message(headers: list, payload: bytes) -> bytes:
    """A vnd.amazon.eventstream message with its prelude and message CRCs."""
    block = b"".join(_es_header(n, v) for n, v in headers)
    prelude = struct.pack("!II", 16 + len(block) + len(payload), len(block))
    body = prelude + struct.pack("!I", zlib.crc32(prelude)) + block + payload
    return body + struct.pack("!I", zlib.crc32(body))


def _event(event_type: str, content_type: str, payload: bytes) -> bytes:
    return _es_message([(":message-type", "event"), (":event-type", event_type),
                        (":content-type", content_type)], payload)


def _signing_key(secret: str, day: str, region: str) -> bytes:
    key = hmac.new(("AWS4" + secret).encode(), day.encode(), hashlib.sha256).digest()
    for part in (region, "transcribe", "aws4_request"):
        key = hmac.new(key, part.encode(), hashlib.sha256).digest()
    return key


def _open_stream(ctx, path: str, settings: dict, events: list[bytes]) -> dict:
    """POST ``path`` over HTTP/2, write ``events`` as signed frames, and collect the answer."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    url = urllib.parse.urlsplit(
        ctx.service_url(f"https://transcribestreaming.{ctx.region}.amazonaws.com"))
    secure = url.scheme == "https"
    port = url.port or (443 if secure else 80)
    stamp = datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    scope = f"{stamp[:8]}/{ctx.region}/transcribe/aws4_request"
    headers = {"host": url.hostname if url.port is None else f"{url.hostname}:{port}",
               "content-type": "application/vnd.amazon.eventstream",
               "x-amz-content-sha256": _STREAMING_SHA, "x-amz-date": stamp, **settings}
    if creds.token:
        headers["x-amz-security-token"] = creds.token
    signed = sorted(headers)
    canonical = "\n".join([
        "POST", path, "", "".join(f"{n}:{headers[n]}\n" for n in signed), ";".join(signed),
        _STREAMING_SHA])
    key = _signing_key(creds.secret_key, stamp[:8], ctx.region)
    seed = hmac.new(key, "\n".join([
        "AWS4-HMAC-SHA256", stamp, scope, hashlib.sha256(canonical.encode()).hexdigest()
    ]).encode(), hashlib.sha256).hexdigest()
    headers["authorization"] = (f"AWS4-HMAC-SHA256 Credential={creds.access_key}/{scope}, "
                                f"SignedHeaders={';'.join(signed)}, Signature={seed}")

    tls = None
    if secure:
        options = crt_io.TlsContextOptions()
        if isinstance(ctx.http_verify, str):
            options.override_default_trust_store_from_path(None, ctx.http_verify)
        elif ctx.http_verify is False:
            options.verify_peer = False
        options.alpn_list = ["h2"]
        tls = crt_io.ClientTlsContext(options).new_connection_options()
        tls.set_server_name(url.hostname)
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wait_s = max(10.0, min(90.0, left - 30.0))
    conn = crt_http.Http2ClientConnection.new(url.hostname, port,
                                              tls_connection_options=tls).result(wait_s)
    answer = {"status": None, "headers": {}, "raw": b"", "messages": []}
    decoder = EventStreamBuffer()
    lock = threading.Lock()

    def on_response(http_stream, status_code, headers, **kwargs):
        answer["status"] = status_code
        answer["headers"] = {name.lower(): value for name, value in headers}

    def on_body(http_stream, chunk, **kwargs):
        with lock:
            data = bytes(chunk)
            answer["raw"] += data
            if answer["headers"].get("content-type") != "application/vnd.amazon.eventstream":
                return
            decoder.add_data(data)
            for message in decoder:
                meta = dict(message.headers)
                answer["messages"].append({
                    "kind": meta.get(":message-type"),
                    "type": meta.get(":event-type") or meta.get(":exception-type"),
                    "body": json.loads(message.payload or b"{}"),
                })

    request = crt_http.HttpRequest("POST", path, crt_http.HttpHeaders(list(headers.items())))
    stream = conn.request(request, on_response, on_body, manual_write=True)
    stream.activate()
    try:
        prior = seed
        # The stream ends with one signed frame whose payload is empty.
        for payload in [*events, b""]:
            millis = int(time.time() * 1000)
            when = datetime.datetime.fromtimestamp(millis / 1000, datetime.timezone.utc)
            date_header = _es_header(":date", millis)
            to_sign = "\n".join([
                "AWS4-HMAC-SHA256-PAYLOAD", when.strftime("%Y%m%dT%H%M%SZ"), scope, prior,
                hashlib.sha256(date_header).hexdigest(), hashlib.sha256(payload).hexdigest()])
            signature = hmac.new(key, to_sign.encode(), hashlib.sha256).digest()
            prior = signature.hex()
            frame = _es_message([(":date", millis), (":chunk-signature", signature)], payload)
            stream.write_data(io.BytesIO(frame), end_stream=not payload).result(wait_s)
            # fixed-wait: audio is paced at about twice real time, as a live caller streams it.
            time.sleep(0.05)
        stream.completion_future.result(wait_s)
    finally:
        conn.close().result(wait_s)
    return answer


def _audio_events(pcm: bytes, frame_bytes: int) -> list[bytes]:
    """The PCM cut into AudioEvents of ``frame_bytes`` each, then the empty AudioEvent that ends it."""
    chunks = [pcm[i:i + frame_bytes] for i in range(0, len(pcm), frame_bytes)]
    return [_event("AudioEvent", "application/octet-stream", c) for c in [*chunks, b""]]


def _speech(ctx, text: str, voice: str) -> bytes:
    """16 kHz signed 16-bit little-endian mono PCM of ``text``."""
    reply = ctx.client("polly").synthesize_speech(
        Text=text, OutputFormat="pcm", SampleRate="16000", VoiceId=voice)
    return reply["AudioStream"].read()


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
