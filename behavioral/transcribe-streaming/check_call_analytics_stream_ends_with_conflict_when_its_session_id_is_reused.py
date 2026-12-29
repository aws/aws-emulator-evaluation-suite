"""call-analytics-stream-ends-with-conflict-when-its-session-id-is-reused."""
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
import uuid
import zlib

from awscrt import http as crt_http
from awscrt import io as crt_io
from botocore.credentials import Credentials
from botocore.eventstream import EventStreamBuffer

from behavioral_harness import tags

CHECK = "call-analytics-stream-ends-with-conflict-when-its-session-id-is-reused"
GROUP = "data-plane"
SERVICES = ["transcribe-streaming"]

_ROUTE = "/call-analytics-stream-transcription"
_CONFLICT_MESSAGE = "Another stream is in progress with the same session ID."
_EARLY_LINE = "Thank you for calling, how can I help you today?"
_LATE_LINE = "My order arrived broken and I need a replacement."


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """Starting a second Call Analytics stream under a live stream's session ID ends the first
    result stream with a ConflictException event; under a different session ID both streams finish.
    """
    early = _stereo(_polly_pcm(ctx, _EARLY_LINE, "Matthew"))
    late = _stereo(_polly_pcm(ctx, _LATE_LINE, "Joanna"))

    # Control: an overlapping stream under its own session ID leaves the first one running.
    kept, neighbour = _overlap(ctx, early, late, str(uuid.uuid4()), str(uuid.uuid4()))
    kept.send(_frame_event("AudioEvent", "application/octet-stream", b""))
    kept.end_input()
    kept.await_done()
    kept_faults = [(name, body.get("Message")) for kind, name, body in kept.events
                   if kind != "event"]
    assert kept_faults == [], (
        f"a stream overlapped under another session ID carried exceptions {kept_faults!r}")
    assert "help" in _final_text(kept), f"the control stream transcribed {_final_text(kept)!r}"
    assert "replacement" in _final_text(neighbour), (
        f"the overlapping control stream transcribed {_final_text(neighbour)!r}")

    session_id = str(uuid.uuid4())
    held, taker = _overlap(ctx, early, late, session_id, session_id)
    # The first stream's input is never ended: its answer is read until an exception event lands.
    held.await_exception()
    held.shutdown()

    echoed = taker.headers.get("x-amzn-transcribe-session-id")
    assert echoed == session_id, (
        f"the second stream echoed session id {echoed!r}, expected the one it was sent")
    assert "replacement" in _final_text(taker), (
        f"the second stream transcribed {_final_text(taker)!r}")

    tail = [(kind, name, body.get("Message")) for kind, name, body in held.events[-1:]]
    assert tail == [("exception", "ConflictException", _CONFLICT_MESSAGE)], (
        f"the first stream ended with {tail!r} after {len(held.events)} message(s)")
    exceptions = [name for kind, name, _ in held.events if kind == "exception"]
    assert exceptions == ["ConflictException"], (
        f"the first stream carried exception events {exceptions!r}")
    leaked = " ".join(body.get("Transcript", "") for _, name, body in held.events
                      if name == "UtteranceEvent").lower()
    assert "replacement" not in leaked, (
        f"the first stream carried the second stream's speech: {leaked!r}")


def _overlap(ctx, early: bytes, late: bytes, first_id: str, second_id: str):
    """Open a stream under ``first_id`` and leave its input open, then run a whole stream under
    ``second_id``; return both, the second finished without exception events.
    """
    setup = _frame_event("ConfigurationEvent", "application/json", json.dumps(
        {"ChannelDefinitions": [{"ChannelId": 0, "ParticipantRole": "AGENT"},
                                {"ChannelId": 1, "ParticipantRole": "CUSTOMER"}]}).encode())
    first = _Http2EventCall(ctx, _ROUTE, _settings(first_id))
    ctx.on_cleanup(first.shutdown)
    first.send(setup)
    for piece in _pieces(early, 6400):
        first.send(_frame_event("AudioEvent", "application/octet-stream", piece))
    assert first.await_status() == 200, (
        f"the first stream answered {first.status!r}: {first.raw[:400]!r}")

    second = _Http2EventCall(ctx, _ROUTE, _settings(second_id))
    ctx.on_cleanup(second.shutdown)
    second.send(setup)
    for piece in _pieces(late, 6400):
        second.send(_frame_event("AudioEvent", "application/octet-stream", piece))
    second.send(_frame_event("AudioEvent", "application/octet-stream", b""))
    second.end_input()
    second.await_done()
    assert second.status == 200, (
        f"the second stream answered {second.status!r}: {second.raw[:400]!r}")
    faults = [(name, body.get("Message")) for kind, name, body in second.events if kind != "event"]
    assert faults == [], f"the second stream carried exception events {faults!r}"
    return first, second


def _final_text(call) -> str:
    """The lower-cased transcript of every non-partial utterance."""
    return " ".join(body.get("Transcript", "") for _, name, body in call.events
                    if name == "UtteranceEvent" and not body.get("IsPartial")).lower()


def _settings(session_id: str) -> dict:
    return {"x-amzn-transcribe-language-code": "en-US",
            "x-amzn-transcribe-media-encoding": "pcm",
            "x-amzn-transcribe-sample-rate": "16000",
            "x-amzn-transcribe-session-id": session_id}


def _polly_pcm(ctx, text: str, voice: str) -> bytes:
    """Mono 16 kHz 16-bit little-endian PCM of ``text`` spoken by ``voice``."""
    speech = ctx.client("polly").synthesize_speech(
        Text=text, VoiceId=voice, OutputFormat="pcm", SampleRate="16000")
    return speech["AudioStream"].read()


def _stereo(mono: bytes) -> bytes:
    """Two-channel PCM with ``mono`` on both channels, sample by sample."""
    samples = [mono[i:i + 2] for i in range(0, len(mono) - 1, 2)]
    return b"".join(s + s for s in samples)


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

    def await_status(self) -> int | None:
        """The response status once the service answers the request headers."""
        deadline = time.monotonic() + self._wait
        while self.status is None and time.monotonic() < deadline:
            time.sleep(0.5)
        return self.status

    def await_exception(self) -> None:
        """Wait until the answer carries an exception event."""
        deadline = time.monotonic() + self._wait
        while time.monotonic() < deadline:
            with self._guard:
                if any(kind == "exception" for kind, _, _ in self.events):
                    return
            time.sleep(0.5)
        raise AssertionError(
            f"no exception event within {self._wait:.0f} s; last messages {self.events[-3:]!r}")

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
