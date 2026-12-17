"""medical-stream-transcription-echoes-its-settings-and-transcribes-the-dictation."""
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

CHECK = "medical-stream-transcription-echoes-its-settings-and-transcribes-the-dictation"
GROUP = "data-plane"
SERVICES = ["transcribe-streaming"]

_DICTATION = "The patient reports a persistent headache and a mild fever since Monday."


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A medical stream answers 200 echoing its language, encoding, rate, specialty, type and the
    caller's session id, then streams TranscriptEvents whose final results carry the dictated
    clinical words with item times inside the audio that was sent.
    """
    pcm = _speech(ctx, _DICTATION, "Joanna")
    audio_s = len(pcm) / 32000
    session_id = str(uuid.uuid4())
    settings = {
        "x-amzn-transcribe-language-code": "en-US",
        "x-amzn-transcribe-media-encoding": "pcm",
        "x-amzn-transcribe-sample-rate": "16000",
        "x-amzn-transcribe-specialty": "PRIMARYCARE",
        "x-amzn-transcribe-type": "DICTATION",
        "x-amzn-transcribe-session-id": session_id,
    }
    answer = _open_stream(ctx, "/medical-stream-transcription", settings, _audio_events(pcm, 3200))
    assert answer["status"] == 200, (
        f"medical stream answered {answer['status']!r}: {answer['raw'][:400]!r}")
    echoed = answer["headers"]
    for name, sent in settings.items():
        assert echoed.get(name) == sent, (
            f"response header {name} was {echoed.get(name)!r}, expected the sent {sent!r}")
    assert re.fullmatch(_UUID, echoed.get("x-amzn-request-id") or ""), (
        f"x-amzn-request-id {echoed.get('x-amzn-request-id')!r} is not a UUID")
    assert echoed.get("content-type") == "application/vnd.amazon.eventstream", (
        f"content-type was {echoed.get('content-type')!r}")

    messages = answer["messages"]
    kinds = sorted({(m["kind"], m["type"]) for m in messages})
    assert kinds == [("event", "TranscriptEvent")], (
        f"the result stream carried {kinds!r}, expected only TranscriptEvent events")
    finals = [r for m in messages for r in m["body"]["Transcript"]["Results"]
              if not r["IsPartial"]]
    assert finals, f"no final result among {len(messages)} TranscriptEvents"
    heard = " ".join(r["Alternatives"][0]["Transcript"] for r in finals).lower()
    missing = [w for w in ("patient", "headache", "fever") if w not in heard]
    assert not missing, f"final transcript {heard!r} lacks the dictated words {missing!r}"
    for result in finals:
        assert 0 <= result["StartTime"] < result["EndTime"] <= audio_s + 1, (
            f"result spans {result['StartTime']!r}..{result['EndTime']!r} s, outside the "
            f"{audio_s:.2f} s of audio sent")
        words = [i for i in result["Alternatives"][0]["Items"] if i["Type"] == "pronunciation"]
        assert words, f"final result {result!r} has no pronunciation items"
        for item in words:
            assert result["StartTime"] <= item["StartTime"] <= item["EndTime"] <= result["EndTime"], (
                f"item {item!r} lies outside its result's span")
            assert 0 <= item["Confidence"] <= 1, f"item confidence {item['Confidence']!r}"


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

