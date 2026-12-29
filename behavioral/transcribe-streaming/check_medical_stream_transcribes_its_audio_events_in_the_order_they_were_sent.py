"""medical-stream-transcribes-its-audio-events-in-the-order-they-were-sent."""
from __future__ import annotations

import concurrent.futures
import datetime
import hashlib
import hmac
import io
import json
import struct
import threading
import time
import urllib.parse
import zlib

from awscrt import http as crt_http
from awscrt import io as crt_io
from botocore.credentials import Credentials
from botocore.eventstream import EventStreamBuffer

from behavioral_harness import tags

CHECK = "medical-stream-transcribes-its-audio-events-in-the-order-they-were-sent"
GROUP = "data-plane"
SERVICES = ["transcribe-streaming"]

_ROUTE = "/medical-stream-transcription"
_SETTINGS = {"x-amzn-transcribe-language-code": "en-US",
             "x-amzn-transcribe-media-encoding": "pcm",
             "x-amzn-transcribe-sample-rate": "16000",
             "x-amzn-transcribe-specialty": "PRIMARYCARE",
             "x-amzn-transcribe-type": "DICTATION"}
_COUGH = "The patient has had a dry cough for three weeks."
_DOSE = "Start ibuprofen four hundred milligrams with food."
# Half a second of 16 kHz 16-bit silence keeps the two sentences apart.
_GAP = b"\x00" * 16000


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A medical stream transcribes its AudioEvents in the order they arrive: the same two spoken
    sentences sent in swapped order come back with their words and offsets in swapped order.
    """
    cough = _polly_pcm(ctx, _COUGH, "Joanna")
    dose = _polly_pcm(ctx, _DOSE, "Matthew")

    forward = _transcribe(ctx, cough + _GAP + dose)
    backward = _transcribe(ctx, dose + _GAP + cough)

    for label, words in (("cough first", forward), ("ibuprofen first", backward)):
        spoken = [w for w, _ in words]
        assert "cough" in spoken and "ibuprofen" in spoken, (
            f"the {label} stream transcribed {spoken!r}")
        starts = [t for _, t in words]
        assert starts == sorted(starts), f"the {label} stream's item offsets were {starts!r}"

    def first_at(words, term):
        return next(t for w, t in words if w == term)

    assert first_at(forward, "cough") < first_at(forward, "ibuprofen"), (
        f"sent cough then ibuprofen, transcribed {[w for w, _ in forward]!r}")
    assert first_at(backward, "ibuprofen") < first_at(backward, "cough"), (
        f"sent ibuprofen then cough, transcribed {[w for w, _ in backward]!r}")
    assert first_at(backward, "cough") > len(dose) / 32000, (
        f"cough began at {first_at(backward, 'cough')!r} s, inside the first sentence's audio")


def _transcribe(ctx, audio: bytes) -> list[tuple[str, float]]:
    """Stream ``audio`` as 200 ms AudioEvents; return each final pronunciation and its start."""
    call = _Http2EventCall(ctx, _ROUTE, _SETTINGS)
    ctx.on_cleanup(call.shutdown)
    for piece in [*_pieces(audio, 6400), b""]:
        call.send(_frame_event("AudioEvent", "application/octet-stream", piece))
    call.end_input()
    call.await_done()
    call.shutdown()
    assert call.status == 200, f"the medical stream answered {call.status!r}: {call.raw[:400]!r}"
    faults = [(name, body.get("Message")) for kind, name, body in call.events if kind != "event"]
    assert faults == [], f"the medical stream carried exception events {faults!r}"
    words = []
    for _, name, body in call.events:
        for result in body.get("Transcript", {}).get("Results", []) if name == "TranscriptEvent" else []:
            if result.get("IsPartial"):
                continue
            for item in result["Alternatives"][0].get("Items", []):
                if item.get("Type") == "pronunciation":
                    words.append((item["Content"].lower().strip(".,"), item["StartTime"]))
    return words


def _polly_pcm(ctx, text: str, voice: str) -> bytes:
    """Mono 16 kHz 16-bit little-endian PCM of ``text`` spoken by ``voice``."""
    speech = ctx.client("polly").synthesize_speech(
        Text=text, VoiceId=voice, OutputFormat="pcm", SampleRate="16000")
    return speech["AudioStream"].read()


def _pieces(audio: bytes, size: int) -> list[bytes]:
    return [audio[at:at + size] for at in range(0, len(audio), size)]


# Event stream encoding (application/vnd.amazon.eventstream): a prelude of total and header
# lengths with its CRC, typed headers, the payload, then a CRC over everything before it.
def _wire_header(name: str, value) -> bytes:
    key = name.encode()
    if isinstance(value, bytes):
        typed = b"\x06" + struct.pack(">H", len(value)) + value
    elif isinstance(value, int):
        typed = b"\x08" + struct.pack(">q", value)
    else:
        typed = b"\x07" + struct.pack(">H", len(value.encode())) + value.encode()
    return bytes([len(key)]) + key + typed


def _wire_message(headers: list[tuple[str, object]], payload: bytes) -> bytes:
    block = b"".join(_wire_header(name, value) for name, value in headers)
    lengths = struct.pack(">II", 12 + len(block) + len(payload) + 4, len(block))
    head = lengths + struct.pack(">I", zlib.crc32(lengths) & 0xFFFFFFFF)
    return head + block + payload + struct.pack(">I", zlib.crc32(head + block + payload) & 0xFFFFFFFF)


def _frame_event(event_type: str, content_type: str, payload: bytes) -> bytes:
    return _wire_message([(":content-type", content_type), (":event-type", event_type),
                          (":message-type", "event")], payload)


class _Http2EventCall:
    """One SigV4-signed HTTP/2 POST whose body is a chain of signed event frames."""

    _PAYLOAD_HASH = "STREAMING-AWS4-HMAC-SHA256-EVENTS"

    def __init__(self, ctx, route: str, settings: dict) -> None:
        env = ctx.subprocess_env()
        self._creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                                  env.get("AWS_SESSION_TOKEN"))
        left = ctx.time_left()
        self._wait = 60.0 if left is None else max(10.0, min(60.0, left - 30.0))
        self.status = None
        self.headers: dict = {}
        self.raw = b""
        self.events: list[tuple[str, str, dict]] = []
        self._decoder = EventStreamBuffer()
        self._guard = threading.Lock()
        self._closed = False

        target = urllib.parse.urlsplit(
            ctx.service_url(f"https://transcribestreaming.{ctx.region}.amazonaws.com"))
        tls_on = target.scheme == "https"
        port = target.port or (443 if tls_on else 80)
        now = datetime.datetime.now(datetime.timezone.utc)
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        self._scope = f"{amz_date[:8]}/{ctx.region}/transcribe/aws4_request"
        self._key = self._derive_key(amz_date[:8], ctx.region)
        host = target.hostname if target.port is None else f"{target.hostname}:{port}"
        sent = {"content-type": "application/vnd.amazon.eventstream", "host": host,
                "x-amz-content-sha256": self._PAYLOAD_HASH, "x-amz-date": amz_date}
        sent.update(settings)
        if self._creds.token:
            sent["x-amz-security-token"] = self._creds.token
        names = sorted(sent)
        request_text = "\n".join(
            ["POST", route, "", *(f"{n}:{sent[n]}" for n in names), "", ";".join(names),
             self._PAYLOAD_HASH])
        to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, self._scope,
                             hashlib.sha256(request_text.encode()).hexdigest()])
        self._chain = hmac.new(self._key, to_sign.encode(), hashlib.sha256).hexdigest()
        sent["authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self._creds.access_key}/{self._scope}, "
            f"SignedHeaders={';'.join(names)}, Signature={self._chain}")

        tls = None
        if tls_on:
            opts = crt_io.TlsContextOptions()
            if ctx.http_verify is False:
                opts.verify_peer = False
            elif isinstance(ctx.http_verify, str):
                opts.override_default_trust_store_from_path(None, ctx.http_verify)
            opts.alpn_list = ["h2"]
            tls = crt_io.ClientTlsContext(opts).new_connection_options()
            tls.set_server_name(target.hostname)
        self._conn = crt_http.Http2ClientConnection.new(
            target.hostname, port, tls_connection_options=tls).result(self._wait)
        request = crt_http.HttpRequest("POST", route, crt_http.HttpHeaders(list(sent.items())))
        self._stream = self._conn.request(request, self._on_head, self._on_chunk, manual_write=True)
        self._stream.activate()

    def _derive_key(self, day: str, region: str) -> bytes:
        key = ("AWS4" + self._creds.secret_key).encode()
        for part in (day, region, "transcribe", "aws4_request"):
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        return key

    def _on_head(self, http_stream, status_code, headers, **kwargs) -> None:
        self.headers = {k.lower(): v for k, v in headers}
        self.status = status_code

    def _on_chunk(self, http_stream, chunk, **kwargs) -> None:
        with self._guard:
            data = bytes(chunk)
            self.raw += data
            if self.headers.get("content-type") != "application/vnd.amazon.eventstream":
                return
            self._decoder.add_data(data)
            for message in self._decoder:
                meta = dict(message.headers)
                name = meta.get(":event-type") or meta.get(":exception-type")
                self.events.append((meta.get(":message-type"), name,
                                    json.loads(message.payload or b"{}")))

    def _write(self, payload: bytes, last: bool) -> None:
        millis = int(time.time() * 1000)
        stamp = datetime.datetime.fromtimestamp(millis / 1000, datetime.timezone.utc)
        date_bytes = _wire_header(":date", millis)
        to_sign = "\n".join(["AWS4-HMAC-SHA256-PAYLOAD", stamp.strftime("%Y%m%dT%H%M%SZ"),
                             self._scope, self._chain, hashlib.sha256(date_bytes).hexdigest(),
                             hashlib.sha256(payload).hexdigest()])
        signature = hmac.new(self._key, to_sign.encode(), hashlib.sha256).digest()
        self._chain = signature.hex()
        frame = _wire_message([(":date", millis), (":chunk-signature", signature)], payload)
        self._stream.write_data(io.BytesIO(frame), end_stream=last).result(self._wait)

    def send(self, event: bytes) -> None:
        """Write one event, paced near real time for a 200 ms audio piece."""
        self._write(event, last=False)
        time.sleep(0.1)

    def end_input(self) -> None:
        """The empty signed frame that closes the request body."""
        self._write(b"", last=True)

    def await_done(self) -> None:
        try:
            self._stream.completion_future.result(self._wait)
        except concurrent.futures.TimeoutError as exc:
            raise AssertionError(
                f"the stream did not end within {self._wait:.0f} s; "
                f"status {self.status!r}, last messages {self.events[-3:]!r}") from exc

    def shutdown(self) -> None:
        if not self._closed:
            self._closed = True
            self._conn.close().result(self._wait)



if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
